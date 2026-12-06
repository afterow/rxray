#!/usr/bin/env python3
"""批次 413：vless 入站的 access accepted 行与 ctx id 贯通。

官方 26.11.9 实测（`proxy/vless/inbound/inbound.go` + `app/dispatcher`）：
- `[Info] [<id>] proxy/vless/inbound: firstLen = <n>`
- `[Info] [<id>] proxy/vless/inbound: received request for tcp:<host>:<port>`
- access：`from <peer> accepted tcp:<host>:<port> [vless-in >> f]`
- 出站失败：`[Info] [<id>] app/proxyman/outbound: … failed to process outbound traffic > …`（与上面同 id）
官方正常 relay 的 `connection ends` 行落盘时序不稳定（3s 内常常整条没有），不断言。

rxray 原来 vless 入站的 dispatch 传 `access=None`，只有 `received request` 一行。批次 413 补 accepted 行，
并让 `AccessCtx.sid` 复用入站 sid，出站失败行与 `received request` 同 id。

# E2E_PORTS: 21301-21329
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UU = "11111111-1111-1111-1111-111111111111"
ECHO_PORT = 21305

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
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not ready")


def tcp_echo(port, stop):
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

        def one(conn):
            try:
                d = conn.recv(4096)
                conn.sendall(b"ECHO:" + d)
            except OSError:
                pass
            finally:
                conn.close()
        threading.Thread(target=one, args=(c,), daemon=True).start()
    sk.close()


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+")
SID = re.compile(r"\[(\d+)\]")


def norm(line):
    return TS.sub("", line.strip())


def ids(lines, needle):
    out = []
    for ln in lines:
        if needle in ln:
            m = SID.search(ln)
            if m:
                out.append(m.group(1))
    return out


def run(which, mode):
    """mode: echo（正常 relay）/ refused（目标 127.0.0.1:1）"""
    srv = OFFICIAL if which == "official" else RXRAY
    cli = OFFICIAL  # 客户端固定官方，避免客户端差异干扰
    sport = free_port(21301)
    cport = free_port(21311)
    dst = ECHO_PORT if mode == "echo" else 1
    scfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "vless-in", "listen": "127.0.0.1", "port": sport, "protocol": "vless",
                          "settings": {"clients": [{"id": UU}], "decryption": "none"}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}
    ccfg = {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [{"tag": "vl", "protocol": "vless",
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                                   "users": [{"id": UU, "encryption": "none"}]}]},
                           "streamSettings": {"network": "tcp"}}]}
    d = tempfile.mkdtemp()
    json.dump(scfg, open(os.path.join(d, "s.json"), "w"))
    json.dump(ccfg, open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([srv, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    wait_port(sport)
    p2 = subprocess.Popen([cli, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env)
    wait_port(cport)
    got = b""
    try:
        s = socket.create_connection(("127.0.0.1", cport), timeout=4)
        s.settimeout(4)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"PING")
        time.sleep(0.4)
        try:
            got = s.recv(64)
        except OSError:
            got = b""
        s.close()
    except OSError:
        pass
    time.sleep(2.5)
    p2.terminate()
    p1.terminate()
    try:
        p1.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p1.kill()
    return got, lines


def main():
    stop = threading.Event()
    threading.Thread(target=tcp_echo, args=(ECHO_PORT, stop), daemon=True).start()

    req = f"received request for tcp:127.0.0.1:"
    acc = "accepted tcp:127.0.0.1:"
    ob = "app/proxyman/outbound: failed to process outbound traffic"

    o, ol = run("official", "echo")
    r, rl = run("rxray", "echo")
    check("official echo: 回包非空", o == b"ECHO:PING", o)
    check("rxray echo: 回包非空", r == b"ECHO:PING", r)
    check("official echo: received request 行", any(req in l for l in ol), ol[-5:])
    check("rxray echo: received request 行", any(req in l for l in rl), rl[-5:])
    check("official echo: accepted 行带 [vless-in >> f]",
          any(acc in l and "[vless-in >> f]" in l for l in ol), [l for l in ol if acc in l])
    check("official echo: accepted 行 from 与 to 正确",
          any(acc + f"{ECHO_PORT}" in l and "from 127.0.0.1:" in l for l in ol), ol[-6:])
    check("rxray echo: accepted 行带 [vless-in >> f]",
          any(acc in l and "[vless-in >> f]" in l for l in rl), [l for l in rl if acc in l])
    check("rxray echo: accepted 行 from 与 to 正确",
          any(acc + f"{ECHO_PORT}" in l and "from 127.0.0.1:" in l for l in rl), rl[-6:])
    check("echo: 官方不接受 invalid 目标", not any("tcp:127.0.0.1:1" in l for l in ol))

    o2, ol2 = run("official", "refused")
    r2, rl2 = run("rxray", "refused")
    check("official refused: received request 行", any("tcp:127.0.0.1:1" in l for l in ol2), ol2[-6:])
    check("rxray refused: received request 行", any("tcp:127.0.0.1:1" in l for l in rl2), rl2[-6:])
    check("official refused: accepted 行", any("accepted tcp:127.0.0.1:1 " in l for l in ol2), ol2[-8:])
    check("rxray refused: accepted 行", any("accepted tcp:127.0.0.1:1 " in l for l in rl2), rl2[-8:])
    check("official refused: 出站失败行", any(ob in l for l in ol2), ol2[-6:])
    check("rxray refused: 出站失败行", any(ob in l for l in rl2), rl2[-6:])
    oid = ids(ol2, req)
    rid = ids(rl2, req)
    check("official refused: 出站失败行与 received request 同 id",
          bool(ids(ol2, ob)) and ids(ol2, ob)[0] in oid, (ids(ol2, ob), oid))
    check("rxray refused: 出站失败行与 received request 同 id",
          bool(ids(rl2, ob)) and ids(rl2, ob)[0] in rid, (ids(rl2, ob), rid))

    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
