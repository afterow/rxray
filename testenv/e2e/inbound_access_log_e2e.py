#!/usr/bin/env python3
"""批次 414：trojan / vmess 入站的 access accepted 行与 ctx id 贯通。

官方 26.11.9 实测（trojan `proxy/trojan/server.go:243`、vmess `proxy/vmess/inbound/inbound.go:265`
之后由 `app/dispatcher` 打 access 行）：
- `[Info] [<id>] proxy/<pkg>: received request for tcp:<host>:<port>`
- access：`from <peer> accepted tcp:<host>:<port> [<inTag> >> f]`
- 出站失败：`[Info] [<id>] app/proxyman/outbound: … failed to process outbound traffic > …`（同 id）

rxray 原来这两个入站的 dispatch 都传 `access=None`（只有 received request 一行，vmess 的 id 还是现取的）。
批次 414 补 accepted 行并让 sid 一路贯通。

# E2E_PORTS: 21601-21639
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
PW = "tj-pass"
ECHO_PORT = 21605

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


def ids(lines, needle):
    out = []
    for ln in lines:
        if needle in ln:
            m = SID.search(ln)
            if m:
                out.append(m.group(1))
    return out


def configs(proto, sport, cport):
    if proto == "trojan":
        inbound = {"tag": "trojan-in", "listen": "127.0.0.1", "port": sport, "protocol": "trojan",
                   "settings": {"clients": [{"password": PW}]}}
        out = {"tag": "ob", "protocol": "trojan",
               "settings": {"servers": [{"address": "127.0.0.1", "port": sport, "password": PW}]},
               "streamSettings": {"network": "tcp"}}
        pkg = "proxy/trojan"
    else:
        inbound = {"tag": "vmess-in", "listen": "127.0.0.1", "port": sport, "protocol": "vmess",
                   "settings": {"clients": [{"id": UU, "alterId": 0}]}}
        out = {"tag": "ob", "protocol": "vmess",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "alterId": 0, "security": "auto"}]}]},
               "streamSettings": {"network": "tcp"}}
        pkg = "proxy/vmess/inbound"
    s = {"log": {"loglevel": "debug", "access": "", "error": ""},
         "inbounds": [inbound],
         "outbounds": [{"tag": "f", "protocol": "freedom",
                        "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                     "ip": ["127.0.0.0/8"]}]}}]}
    c = {"log": {"loglevel": "warning", "access": "none", "error": ""},
         "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                       "settings": {"udp": False}}],
         "outbounds": [out]}
    return s, c, pkg


def run(which, proto, mode):
    srv = OFFICIAL if which == "official" else RXRAY
    sport = free_port(21601)
    cport = free_port(21611)
    dst = ECHO_PORT if mode == "echo" else 1
    s_cfg, c_cfg, pkg = configs(proto, sport, cport)
    d = tempfile.mkdtemp()
    json.dump(s_cfg, open(os.path.join(d, "s.json"), "w"))
    json.dump(c_cfg, open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([srv, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    wait_port(sport)
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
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
    time.sleep(1.5)
    p2.terminate()
    p1.terminate()
    try:
        p1.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p1.kill()
    return got, lines, pkg


def main():
    stop = threading.Event()
    threading.Thread(target=tcp_echo, args=(ECHO_PORT, stop), daemon=True).start()
    ob = "app/proxyman/outbound: failed to process outbound traffic"

    for proto in ("trojan", "vmess"):
        o, ol, pkg = run("official", proto, "echo")
        r, rl, _ = run("rxray", proto, "echo")
        req = f"{pkg}: received request for tcp:127.0.0.1:"
        acc = "accepted tcp:127.0.0.1:"
        tag = f"[{proto}-in >> f]"
        check(f"{proto} echo: 官方回包", o == b"ECHO:PING", o)
        check(f"{proto} echo: rxray 回包", r == b"ECHO:PING", r)
        check(f"{proto} echo: 官方 received request", any(req in l for l in ol), ol[-5:])
        check(f"{proto} echo: rxray received request", any(req in l for l in rl), rl[-5:])
        check(f"{proto} echo: 官方 accepted 行", any(acc in l and tag in l and "from 127.0.0.1:" in l for l in ol),
              [l for l in ol if acc in l])
        check(f"{proto} echo: rxray accepted 行", any(acc in l and tag in l and "from 127.0.0.1:" in l for l in rl),
              [l for l in rl if acc in l])

        o2, ol2, _ = run("official", proto, "refused")
        r2, rl2, _ = run("rxray", proto, "refused")
        check(f"{proto} refused: 官方 accepted tcp:…:1", any("accepted tcp:127.0.0.1:1 " in l for l in ol2), ol2[-6:])
        check(f"{proto} refused: rxray accepted tcp:…:1", any("accepted tcp:127.0.0.1:1 " in l for l in rl2), rl2[-6:])
        check(f"{proto} refused: 官方出站失败行", any(ob in l for l in ol2), ol2[-5:])
        check(f"{proto} refused: rxray 出站失败行", any(ob in l for l in rl2), rl2[-5:])
        ore = f"{pkg}: received request for tcp:127.0.0.1:1"
        check(f"{proto} refused: 官方 出站失败与 received request 同 id",
              bool(ids(ol2, ob)) and ids(ol2, ob)[0] in ids(ol2, ore), (ids(ol2, ob), ids(ol2, ore)))
        check(f"{proto} refused: rxray 出站失败与 received request 同 id",
              bool(ids(rl2, ob)) and ids(rl2, ob)[0] in ids(rl2, ore), (ids(rl2, ob), ids(rl2, ore)))

    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
