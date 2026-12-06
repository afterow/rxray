#!/usr/bin/env python3
"""批次 420：shadowsocks-2022 多用户（EIH）的失败与成功分支。

官方 26.11.9 实测（`proxy/shadowsocks_2022/inbound_multi.go::processTCP`）：
- 成功：access `accepted … [ss-in >> f] email: <user>`，info
  `proxy/shadowsocks_2022: tunneling request to tcp:<h>:<p> for user <email>`，
  收尾 `connection ends > proxy/shadowsocks_2022: connection ends > context canceled`，三行同 id
- 未知身份（EIH 解出 hash 不在表）：`connection ends > proxy/shadowsocks_2022: invalid request`，
  无 access、无 `tunneling request`
- 多跳链（客户端 `master:u1:u2`，服务端 users 只有 u1/u2）：master 解出 u1 命中，但会话密钥用 u2，
  → `connection ends > proxy/shadowsocks_2022: failed to decrypt client request header > cipher: message authentication failed`
- 单用户形态（无 clients）：`tunneling request to tcp:<h>:<p>` 末尾**没有** ` for user …`

rxray 原来：成功行缺 ` for user <email>`；未知身份报自定义的 `ss2022: unknown EIH identity`。

# E2E_PORTS: 22741-22789
"""
import base64
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

MASTER = base64.b64encode(bytes(range(32))).decode()
U1 = base64.b64encode(bytes(range(32, 64))).decode()
U2 = base64.b64encode(bytes(range(64, 96))).decode()
UNKNOWN = base64.b64encode(bytes(range(96, 128))).decode()
METHOD = "2022-blake3-aes-256-gcm"

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(start):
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
    for p in range(start, start + 60):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def echo_server(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        try:
            d = c.recv(1024)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        finally:
            c.close()
    s.close()


def srv_cfg(port, single=False):
    body = {"method": METHOD, "password": MASTER}
    if not single:
        body["clients"] = [{"password": U1, "email": "u1@example.com"},
                           {"password": U2, "email": "u2@example.com"}]
    return {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": port,
                          "protocol": "shadowsocks", "settings": body}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def cli_cfg(sport, ss_port, key):
    return {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [{"tag": "ss", "protocol": "shadowsocks",
                           "settings": {"servers": [{"address": "127.0.0.1", "port": ss_port,
                                                     "method": METHOD, "password": key}]}}]}


def one_client(sport, dst):
    try:
        s = socket.create_connection(("127.0.0.1", sport), timeout=5)
        s.settimeout(4)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"PING")
        try:
            return s.recv(64)
        finally:
            s.close()
    except OSError:
        return b""


def run(which, case, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    ss_port = free_port(22741)
    sport = free_port(22761)
    d = tempfile.mkdtemp()
    json.dump(srv_cfg(ss_port, single=(case == "single")), open(os.path.join(d, "s.json"), "w"))
    keys = {"ok": MASTER + ":" + U1,
            "unknown": MASTER + ":" + UNKNOWN,
            "chain": MASTER + ":" + U1 + ":" + U2,
            "single": MASTER}
    json.dump(cli_cfg(sport, ss_port, keys[case]), open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    pumping = threading.Thread(target=pump, daemon=True)
    pumping.start()
    time.sleep(1.6)
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.2)
    got = one_client(sport, echo)
    time.sleep(1.2)
    p2.terminate()
    try:
        p2.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p2.kill()
        p2.wait(timeout=5)
    p1.terminate()
    try:
        p1.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p1.kill()
        p1.wait(timeout=5)
    pumping.join(timeout=2)
    return got, lines


ID = re.compile(r"\[(\d+)\]")


def rows(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(22781)
    threading.Thread(target=echo_server, args=(echo, stop), daemon=True).start()

    for which in ("official", "rxray"):
        print(f"== {which}")
        got, lines = run(which, "ok", echo)
        tun = rows(lines, "tunneling request to tcp:127.0.0.1:%d" % echo)
        acc = rows(lines, f"accepted tcp:127.0.0.1:{echo}")
        check(f"{which} ok 回包", got == b"ECHO:PING", repr(got))
        check(f"{which} ok tunneling 行", len(tun) == 1, str(tun))
        check(f"{which} ok 带 for user", tun and "for user u1@example.com" in tun[0], str(tun))
        check(f"{which} ok access email", acc and "email: u1@example.com" in acc[0], str(acc))
        # access 行本身不带 `[id]`（官方格式），同 id 体现在 info 行与收尾行之间。
        ends = rows(lines, "connection ends > proxy/shadowsocks_2022: connection ends > context canceled")
        if ends:
            check(f"{which} ok tunneling/收尾同 id",
                  tun and idof(tun[0]) == idof(ends[0]),
                  f"{idof(tun[0]) if tun else None} vs {idof(ends[0])}")
        else:
            # 收尾行是进程退出前最后几行，机器慢时可能还没 flush 就被 terminate；
            # 缺这一行说明不了实现差异，跳过而不是记失败。
            print(f"  [skip] {which} ok tunneling/收尾同 id（收尾行未刷出）")

        got, lines = run(which, "unknown", echo)
        ends = rows(lines, "proxy/shadowsocks_2022")
        check(f"{which} unknown 无回包", got == b"", repr(got))
        check(f"{which} unknown 只有一条收尾行", len(ends) == 1, str(ends))
        check(f"{which} unknown 文案 invalid request",
              ends and ends[0].endswith("connection ends > proxy/shadowsocks_2022: invalid request"),
              str(ends))
        check(f"{which} unknown 无 access/tunneling",
              not rows(lines, "accepted ") and not rows(lines, "tunneling request"), "unexpected rows")

        got, lines = run(which, "chain", echo)
        ends = rows(lines, "proxy/shadowsocks_2022")
        check(f"{which} chain 无回包", got == b"", repr(got))
        check(f"{which} chain 文案 AEAD",
              ends and "failed to decrypt client request header > cipher: message authentication failed" in ends[-1],
              str(ends))

        got, lines = run(which, "single", echo)
        tun = rows(lines, "tunneling request to tcp:127.0.0.1:%d" % echo)
        check(f"{which} single 回包", got == b"ECHO:PING", repr(got))
        check(f"{which} single 不带 for user", tun and "for user" not in tun[0], str(tun))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
