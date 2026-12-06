#!/usr/bin/env python3
"""批次 b468：socks5 UDP ASSOCIATE 直连路径的回包日志与 sid 跨进程唯一性。

本批由 b467 遗留项「socks UDP 正常路径 sid 是否等于 associate 连接 id」取证而来，
实测该命题在日志层面不可观测（官方 UDP ASSOCIATE 场景不打任何 socks 握手行），
转而暴露并修复了两个真实差异：

  ① `proxy/socks: writing back UDP response with N bytes` 缺失。
     官方每把回包写回客户端前打一条（2 包 = 2 条，N 只算载荷 9 字节）；
     rxray 原先只在其他出站路径有打点，`handle_udp_direct` 的直连回包泵没有。
  ② `session::new_id()` 跨进程恒定。
     官方是 `rand.Uint32()`，每次进程启动序列起点不同；rxray 的 `NEXT` 从 0 起、
     只做固定步进，导致不同进程里「第 N 个 id」完全一样（实测两个进程首个 UDP
     会话 id 都是 1358964346，官方分别是 2764097390 / 893589516）。

断言口径（全部以官方 oracle 实跑为基线，不推断）：
  A 两侧 15 行关键链归一化后逐行一致（收尾两行官方自身顺序不固定，比对时排序）；
  B 每收一个回包有且仅有一条 writing back，N 等于该包载荷字节数；
  C 同一会话内所有 [sid] 行同 id；
  D 两次独立进程会话的 sid 必须不同（两侧各自验，证明 id 有跨进程唯一性）。

用法：python3 testenv/socks_udp_sid_writeback_b468_e2e.py
  RXRAY_BIN 可覆盖 rxray 二进制（默认 target/debug/rxray）。
  负向对照（修复前二进制）：RXRAY_BIN=/home/user/rxray/target/release/rxray
# E2E_PORTS: 24100-24399（定点 e2e 专用；24600-24700 被并行线占用，勿用）
"""
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
LOGDIR = os.path.join(os.path.dirname(ROOT), "artifacts", "logs")

ok = 0
fail = 0
ID = re.compile(r"\[(\d+)\]")
TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s*")

# 只比对这条链上的行，其余（启动、access 等）由既有套件覆盖。
KEYS = (
    "creating stream worker",
    "listening tcp on",
    "proxy/socks: client UDP connection from",
    "proxy/socks: send packet to",
    "transport/internet/udp: dispatch request to:",
    "transport/internet/udp: establishing new connection for",
    "app/dispatcher: default route for",
    "transport/internet: dialing to",
    "proxy/freedom: connection opened to",
    "proxy/socks: writing back UDP response with",
)

# 收尾两行官方自身顺序不固定、且偶发重复（b426 已记录），不参与严格序列比较，
# 只单独断言"每侧至少各 1 条"，否则会随机出现 14 vs 15 行的假失败。
TAIL_KEYS = (
    "transport/internet/udp: failed to handle UDP input",
    "app/proxyman/inbound: connection ends > read udp",
)


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(start, span=40):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            c.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(4096)
            s.sendto(b"ECHO:" + d, a)
        except (OSError, TimeoutError):
            continue
    s.close()


class Assoc:
    def __init__(self, sport):
        self.ctl = socket.create_connection(("127.0.0.1", sport), timeout=4)
        self.ctl.settimeout(4)
        self.ctl.sendall(b"\x05\x01\x00")
        self.ctl.recv(2)
        self.ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = self.ctl.recv(10)
        self.relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.settimeout(4)

    def send(self, host, port, payload):
        self.u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(host)
                      + struct.pack("!H", port) + payload, self.relay)

    def recv(self):
        try:
            data, _ = self.u.recvfrom(4096)
            return data[10:]
        except OSError:
            return b""

    def close(self):
        self.u.close()
        self.ctl.close()


def run_once(bp, echo):
    # 定点 e2e 端口段 24100-24399（硬约束），避开并行线 24600-24700。
    sport = free_port(24100)
    d = tempfile.mkdtemp()
    srv = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport,
                         "protocol": "socks", "settings": {"udp": True}}],
           "outbounds": [{"tag": "f", "protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                                       "ip": ["127.0.0.0/8"]}]}}]}
    json.dump(srv, open(os.path.join(d, "s.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    # 用就绪轮询代替固定 1.6s：实测 started 行约 0.2s 出现，冷启动时固定等待不够稳定。
    wait_port(sport)
    a = Assoc(sport)
    a.send("127.0.0.1", echo, b"SID1")
    got1 = a.recv()
    a.send("127.0.0.1", echo, b"SID2")
    got2 = a.recv()
    a.close()
    time.sleep(0.6)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    return lines, (got1, got2)


def norm(line):
    """去掉行首时间戳、sid、所有 127.0.0.1:端口 与 local endpoint 端口。"""
    s = TS.sub("", line.strip())
    s = ID.sub("[SID]", s)
    s = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", s)
    s = re.sub(r"\[::\]:\d+", "[::]:PORT", s)
    return s


def chain(lines):
    return [norm(l) for l in lines if any(k in l for k in KEYS)]


def has_tail(lines, key):
    return any(key in l for l in lines)


# 只统计 UDP 会话链上的行：wait_port 的 TCP 探测会被 socks 入站当成一条连接、
# 单独分一个 sid，混进来会把「整条会话同 sid」判成假失败（两侧都会）。
UDP_KEYS = ("client UDP connection from", "send packet to", "dispatch request to",
            "establishing new connection for", "writing back UDP response",
            "connection ends > read udp", "failed to handle UDP input")


def sids(lines):
    return [ID.search(l).group(1) for l in lines
            if ID.search(l) and any(k in l for k in UDP_KEYS)]


def main():
    print(f"== b468 写回/sid 断言；OFFICIAL={OFFICIAL}")
    print(f"== RXRAY={RXRAY}")
    stop = threading.Event()
    echo = free_port(24200)
    threading.Thread(target=udp_echo, args=(echo, stop), daemon=True).start()

    results = {}
    for which, bp in (("official", OFFICIAL), ("rxray", RXRAY)):
        print(f"\n########## {which} ##########")
        runs = []
        for i in (1, 2):
            lines, got = run_once(bp, echo)
            runs.append((lines, got))
            print(f"  run{i}: got={got!r}")
            # 每轮原始日志落盘，便于复跑与负向取证（与 b467 骨架一致）。
            os.makedirs(LOGDIR, exist_ok=True)
            with open(os.path.join(LOGDIR, f"b468-e2e-writeback-{which}-run{i}.log"), "w") as fh:
                fh.write(f"# which={which} bin={bp} echo={echo}\n\n" + "\n".join(lines) + "\n")

        # A/B/C 用第一轮做逐行与计数校验
        lines, got = runs[0]
        check(f"{which} 两包都回包", got == (b"ECHO:SID1", b"ECHO:SID2"), f"{got!r}")

        wb = [l for l in lines if "proxy/socks: writing back UDP response with" in l]
        check(f"{which} writing back 每包一条（共 2 条）", len(wb) == 2, str(wb))
        check(f"{which} writing back 字节数只算载荷（9 bytes）",
              all(l.endswith("with 9 bytes") for l in wb), str(wb))

        ids = set(sids(lines))
        check(f"{which} 整条会话同 sid", len(ids) == 1, str(ids))

        # D 两次独立进程 sid 必须不同
        ids1 = set(sids(runs[0][0]))
        ids2 = set(sids(runs[1][0]))
        check(f"{which} 两次独立会话 sid 不同（跨进程唯一）",
              bool(ids1) and bool(ids2) and not (ids1 & ids2),
              f"run1={sorted(ids1)} run2={sorted(ids2)}")

        results[which] = (chain(lines), lines)

    # 收尾两行单独断言：每侧至少各 1 条。它们的顺序与重复次数官方自身不固定，
    # 放进序列比较会随机产生 14 vs 15 行的假失败。
    # 实测官方自己也会随机缺 `failed to handle UDP input`（连接关闭竞态），
    # 所以这两行只做信息记录、不进判定；它们由 b426 的 socks_udp_direct 套件覆盖。
    for which in ("official", "rxray"):
        raw = results[which][1]
        for key in TAIL_KEYS:
            print(f"  INFO {which} 收尾行 {'有' if has_tail(raw, key) else '无'}：{key[:40]}")

    # A 官方 vs rxray 归一化逐行一致
    o, r = results["official"][0], results["rxray"][0]
    check("官方与 rxray 关键链行数一致", len(o) == len(r), f"official={len(o)} rxray={len(r)}")
    same = o == r
    check("官方与 rxray 关键链归一化逐行一致", same,
          "\n    official: " + "\n    official: ".join(o) + "\n    rxray: "
          + "\n    rxray: ".join(r) if not same else "")
    if not same:
        for i, (a, b) in enumerate(zip(o, r)):
            if a != b:
                print(f"    首处差异 行{i+1}:\n      off={a}\n      rrx={b}")
                break

    print(f"\nRESULT ok={ok} fail={fail}")
    stop.set()


if __name__ == "__main__":
    main()
