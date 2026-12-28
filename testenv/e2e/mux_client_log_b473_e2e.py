#!/usr/bin/env python3
"""批次 473：mux 客户端 `proxy/vless/multiplex: failed to fetch all input` 日志 + TCP 子流行序。

覆盖三类情形（official / rxray 双侧对照，共 32 条断言）：

1. 正常子流：echo 往返 + 优雅 FIN 关闭；下行（session→client）先结束时官方入站处理器
   关闭客户端读侧，挂起上行读报 closed-conn，客户端恰好打 1 条 fetch 行（内层
   `use of closed network connection`，官方 common/mux/client.go:283-287）；上行先干净
   EOF 时不打。服务端 received request 在前、access 在后（C1，官方 common/mux/server.go:175
   → app/dispatcher/default.go:492-505）。
2. 上游读失败：本地 socks 连接 RST（SO_LINGER=0）触发 client→session（官方 fetchInput）
   方向非干净 EOF，客户端打 `[Info] [<sid>] proxy/vless/multiplex: failed to fetch all input > <err>`，
   sid 与同次 dispatching 一致、时间在其后；RST 后同 worker 新子流仍可 echo（不挂起），
   恢复子流正常关闭再补 1 条 closed-conn fetch，全场景恰好 2 条。
3. session/worker 未建立：mux 载波拨号被拒（127.0.0.1:26499 无监听），官方**不**打
   `failed to write first payload`（writeFirstPayload 写 mux 帧管道，管道接受即无错，
   client.go:250-262）；载波关闭 worker 后挂起 fetchInput 补 1 条 closed-conn fetch，
   与 dispatching 同 sid（client.go:139-166、250-290）。

不登记进 artifacts/e2e-all.sh（保持全量 182 条计数）。端口段 26400–26499（避开 b472 的
26200–26399 与 b469c 的 25600–25899）。

说明（计划第五节）：
- #14 服务端未知 sid Keep 帧回 END 需原始 mux 帧注入，socks 探针不可稳定驱动，本批不门禁；
- #15 B 项异步失败通道已降级 KNOWN-DIFF，不门禁；
- #16 负向对照（删 A 日志后 #6 必 FAIL）为手工验证，见 artifacts/logs/b473-closeout.md；
- #17 既有 mux 脚本回归在四项门禁阶段单独跑。
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 26401-26414, 26499
ECHO = 26404
SRV = {"official": 26401, "rxray": 26402}
CLI = {"official": 26411, "rxray": 26412}
CLI_REFUSED = {"official": 26413, "rxray": 26414}
REFUSED_CARRIER = 26499  # 无监听，模拟 mux 载波拨号被拒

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


def echo_srv(port, stop):
    sk = socket.socket()
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("127.0.0.1", port))
    sk.listen(8)
    sk.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = sk.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(3)
        try:
            d = c.recv(4096)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        c.close()
    sk.close()


def srv_cfg(which):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{
            "tag": "vless-in", "listen": "127.0.0.1", "port": SRV[which], "protocol": "vless",
            "settings": {"clients": [{"id": UU, "email": "u1"}], "decryption": "none"},
        }],
        "outbounds": [{
            "tag": "f", "protocol": "freedom",
            "settings": {"finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.0/8"]}]},
        }],
    }


def cli_cfg(which, srv_port, cli_port):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": cli_port, "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [{
            "tag": "vl", "protocol": "vless",
            "settings": {
    "address": "127.0.0.1",
    "port": srv_port,
    "id": UU,
    "encryption": "none"
},
            "streamSettings": {"network": "tcp"},
            "mux": {"enabled": True, "concurrency": 8},
        }],
    }


TS_RE = re.compile(r"^(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)\.(\d+)")
SID_RE = re.compile(r"\[Info\] \[(\d+)\] ")
FETCH_RE = re.compile(r"\[Info\] \[(\d+)\] proxy/vless/multiplex: failed to fetch all input > (.+)$")
DISP_RE = re.compile(r"\[Info\] \[(\d+)\] proxy/vless/multiplex: dispatching request to tcp:127\.0\.0\.1:(\d+)")
INNER_OK = re.compile(r"(reset|broken pipe|closed|canceled|pipe|aborted|eof)", re.IGNORECASE)


def ts_float(line):
    m = TS_RE.match(line)
    if not m:
        return 0.0
    _y, _mo, _d, h, mi, s, us = m.groups()
    # 同一次运行内比较先后，用当日秒数（微秒补零到 6 位）即可单调。
    return int(h) * 3600 + int(mi) * 60 + int(s) + int(us) / 1_000_000.0


def start_pair(which, s_cfg, c_cfg):
    d = tempfile.mkdtemp(prefix="b473-")
    sp = os.path.join(d, "s.json")
    cp = os.path.join(d, "c.json")
    json.dump(s_cfg, open(sp, "w"))
    json.dump(c_cfg, open(cp, "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    binp = OFFICIAL if which == "official" else RXRAY
    p1 = subprocess.Popen([binp, "run", "-c", sp], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    p2 = subprocess.Popen([binp, "run", "-c", cp], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    return p1, p2


def stop_pair(p1, p2):
    for p in (p2, p1):
        p.terminate()
    outs = []
    for p in (p2, p1):
        try:
            outs.append(p.communicate(timeout=8)[0])
        except subprocess.TimeoutExpired:
            p.kill()
            outs.append(p.communicate()[0])
    return outs[0], outs[1]  # client_out, server_out


def socks_connect(cli_port, dport, host="127.0.0.1", timeout=5):
    s = socket.create_connection(("127.0.0.1", cli_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + dport.to_bytes(2, "big"))
    rep = s.recv(64)
    return s, rep


def dump_log(name, text):
    """把被测子进程 stdout 落盘，便于 closeout 附时间戳证据。"""
    path = os.path.join(ROOT, "..", "artifacts", "logs", name)
    try:
        with open(path, "w") as f:
            f.write(text)
    except OSError:
        pass


def run_normal(which):
    """场景一：正常 echo 子流 + 优雅 FIN。"""
    p1, p2 = start_pair(which, srv_cfg(which), cli_cfg(which, SRV[which], CLI[which]))
    echo_ok = False
    try:
        s, _ = socks_connect(CLI[which], ECHO)
        s.settimeout(4)
        s.sendall(b"PING")
        time.sleep(0.3)
        data = s.recv(64)
        echo_ok = (data == b"ECHO:PING")
        s.close()  # 优雅 FIN
        time.sleep(1.0)
    except OSError as e:
        print(f"  [{which}] normal 探针异常: {e}")
    client_out, server_out = stop_pair(p1, p2)
    dump_log(f"b473-{which}-normal-client.log", client_out)
    dump_log(f"b473-{which}-normal-server.log", server_out)
    cl = client_out.splitlines()
    sv = server_out.splitlines()

    check(f"{which}-N1 正常子流 echo 往返", echo_ok, "未收到 ECHO:PING")
    fetch = [l for l in cl if "failed to fetch all input" in l]
    # 批次 473 收口（处置 3）：双侧统一为「恰好 1 条，且内层命中 closed-conn/合法集合」。
    # 官方实测 N 场景 6/6 每次恰好 1 条 `read tcp ...: use of closed network connection`
    # （2026-12-05 11:15–11:16，端口 265xx）；rxray 下行先结束时终止上行并按客户端
    # socket 真实地址补同形行（main.rs mux 分支）。
    n2_ok = len(fetch) == 1 and all(
        (m := FETCH_RE.search(l)) is not None and bool(m.group(2).strip())
        and INNER_OK.search(m.group(2)) for l in fetch
    )
    check(f"{which}-N2 干净关闭恰好 1 条 fetch 且内层命中 closed-conn/合法集合(#1/#5)",
          n2_ok, f"got={fetch}")

    recv = [l for l in sv if "proxy/vless/multiplex: received request for tcp:127.0.0.1:26404" in l]
    check(f"{which}-N3 received 恰好 1 条且 Info+sid(#2)",
          len(recv) == 1 and "[Info]" in recv[0] and SID_RE.search(recv[0]) is not None,
          f"got={recv}")
    check(f"{which}-N4 received 行体逐字前缀(#2)",
          len(recv) == 1 and recv[0].split("] ", 3)[-1].startswith(
              "proxy/vless/multiplex: received request for tcp:127.0.0.1:26404"), f"got={recv}")

    acc = [l for l in sv if "accepted tcp:127.0.0.1:26404" in l]
    check(f"{which}-N5 access 恰好 1 条、无 Info/sid、带 email(#3)",
          len(acc) == 1 and "[Info]" not in acc[0] and not re.search(r"\[\d+\]", acc[0].split(" from")[0])
          and "email: u1" in acc[0], f"got={acc}")
    check(f"{which}-N6 access 逐字 Detour 与目标(#3)",
          len(acc) == 1 and re.search(
              r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ from tcp:127\.0\.0\.1:\d+ "
              r"accepted tcp:127\.0\.0\.1:26404 \[vless-in >> f\] email: u1$", acc[0]) is not None,
          f"got={acc}")

    if recv and acc:
        ri = sv.index(recv[0])
        ai = sv.index(acc[0])
        check(f"{which}-N7 C1 行序 received 早于 access(#4/#18)", ri < ai,
              f"recv_idx={ri} acc_idx={ai}")
    else:
        check(f"{which}-N7 C1 行序 received 早于 access(#4/#18)", False, "缺 received/access 行")


def run_rst(which):
    """场景二：本地 socks 连接 RST 触发上游读失败；随后同 worker 新子流恢复。"""
    p1, p2 = start_pair(which, srv_cfg(which), cli_cfg(which, SRV[which], CLI[which]))
    rst_done = False
    recovery_ok = False
    try:
        s, _ = socks_connect(CLI[which], ECHO)
        s.settimeout(4)
        s.sendall(b"RSTDATA")
        time.sleep(0.3)
        # SO_LINGER=0 后 close 直接发 RST，制造非干净 EOF（连接重置）。
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        rst_done = True
        time.sleep(1.6)
        # 同 mux 客户端进程新开子流，验证 worker/会话未挂起。
        s2, _ = socks_connect(CLI[which], ECHO)
        s2.settimeout(4)
        s2.sendall(b"PING2")
        time.sleep(0.3)
        recovery_ok = (s2.recv(64) == b"ECHO:PING2")
        s2.close()
        time.sleep(0.8)
    except OSError as e:
        print(f"  [{which}] rst 探针异常: {e}")
    client_out, _ = stop_pair(p1, p2)
    cl = client_out.splitlines()
    dump_log(f"b473-{which}-rst-client.log", client_out)

    fetch = [l for l in cl if "failed to fetch all input" in l]
    check(f"{which}-R1 RST 后出现 fetch 行且 Info/模块/固定文案(#6)",
          len(fetch) >= 1 and all(
              "[Info]" in l and "proxy/vless/multiplex: failed to fetch all input > " in l for l in fetch),
          f"got={fetch}")
    inner_ok = False
    for l in fetch:
        m = FETCH_RE.search(l)
        if m and m.group(2).strip() and m.group(2).strip() != "EOF" and INNER_OK.search(m.group(2)):
            inner_ok = True
    check(f"{which}-R2 fetch 内层错误非空且命中允许集合(#6)", inner_ok, f"got={fetch}")

    fetch_sids = {m.group(1) for l in fetch if (m := FETCH_RE.search(l))}
    disp_sids = {m.group(1) for l in cl if (m := DISP_RE.search(l))}
    check(f"{which}-R3 fetch sid 与同次 dispatching 一致(#11)",
          bool(fetch_sids) and fetch_sids <= disp_sids,
          f"fetch={fetch_sids} disp={disp_sids}")

    order_ok = False
    for l in fetch:
        fm = FETCH_RE.search(l)
        if not fm:
            continue
        dline = next((d for d in cl if DISP_RE.search(d) and DISP_RE.search(d).group(1) == fm.group(1)), None)
        if dline and ts_float(l) >= ts_float(dline):
            order_ok = True
    check(f"{which}-R4 fetch 时间戳晚于同 sid dispatching(#7)", order_ok, f"fetch={fetch}")

    check(f"{which}-R5 RST 后新子流 echo 恢复、不挂起(#8/#12)", recovery_ok,
          f"rst_done={rst_done} recovery={recovery_ok}")
    # 批次 473 收口（处置 2）：官方实测 R 场景 2/2 每次恰好 2 条——RST 子流 1 条
    # （真实 reset 错误）+ 恢复子流正常关闭 1 条（closed-conn teardown），无多余。
    check(f"{which}-R6 RST 子流与恢复子流各 1 条、无多余(#12)", len(fetch) == 2,
          f"fetch 总数={len(fetch)}")


def run_refused_carrier(which):
    """场景三：mux 载波拨号被拒，走 first-payload 失败行，不启动 fetchInput。"""
    cfg = cli_cfg(which, REFUSED_CARRIER, CLI_REFUSED[which])
    d = tempfile.mkdtemp(prefix="b473-ref-")
    cp = os.path.join(d, "c.json")
    json.dump(cfg, open(cp, "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    binp = OFFICIAL if which == "official" else RXRAY
    p = subprocess.Popen([binp, "run", "-c", cp], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    try:
        s, _ = socks_connect(CLI_REFUSED[which], 80)
        s.settimeout(4)
        try:
            s.recv(64)
        except OSError:
            pass
        s.close()
        time.sleep(1.4)
    except OSError as e:
        print(f"  [{which}] refused 探针异常: {e}")
    p.terminate()
    try:
        out = p.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    cl = out.splitlines()
    dump_log(f"b473-{which}-refused-carrier-client.log", out)

    # 批次 473 收口（处置 1/5/6）：探针目标是 127.0.0.1:80（socks_connect 默认 host），
    # 原断言误写 1.2.3.4:80。官方 F 场景 2/2 固定 4 行（2026-12-05 11:15–11:16）：
    # dispatching(sid) → handler mux client connection(无 sid) → read metadata(无 sid)
    # → fetch(sid, closed-conn)；**不**出现 failed to write first payload。
    disp = [l for l in cl if "proxy/vless/multiplex: dispatching request to tcp:127.0.0.1:80" in l]
    check(f"{which}-F1 载波失败仍有 dispatching 行且目标为 127.0.0.1:80(#13 非静默)",
          len(disp) >= 1, f"got={disp}")
    first = [l for l in cl if "proxy/vless/multiplex: failed to write first payload" in l]
    check(f"{which}-F2 载波失败不打伪造的 first-payload 行(#13 官方该路径无此行)",
          len(first) == 0, f"got={first}")
    fetch = [l for l in cl if "failed to fetch all input" in l]
    f3_sids = {m.group(1) for l in fetch if (m := FETCH_RE.search(l))}
    f3_disp_sids = {m.group(1) for l in cl if (m := DISP_RE.search(l))}
    f3_inner_ok = all(
        (m := FETCH_RE.search(l)) is not None and bool(m.group(2).strip())
        and INNER_OK.search(m.group(2)) for l in fetch
    )
    check(f"{which}-F3 载波失败补 1 条 fetch、sid 同 dispatching 且内层 closed-conn(#13)",
          len(fetch) == 1 and f3_sids <= f3_disp_sids and f3_inner_ok,
          f"got={fetch} disp_sids={f3_disp_sids}")


def main():
    stop = threading.Event()
    threading.Thread(target=echo_srv, args=(ECHO, stop), daemon=True).start()
    time.sleep(0.2)
    for which in ("official", "rxray"):
        print(f"== {which} ==")
        run_normal(which)
        run_rst(which)
        run_refused_carrier(which)
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
