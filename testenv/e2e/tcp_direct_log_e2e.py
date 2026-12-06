#!/usr/bin/env python3
"""批次 428：socks 入站 TCP 直连（freedom）的 dispatcher / transport / splice 四行。

官方 26.11.9 一次普通的 socks TCP → freedom 直连会打（同一个 ctx id）：
- `[Info] [<id>] app/dispatcher: default route for tcp:<dest>`（命中路由规则时不打）
- `[Info] [<id>] transport/internet/tcp: dialing TCP to tcp:<dest>`
- `[Debug] [<id>] transport/internet: dialing to tcp:<dest>`
- access `from tcp:<peer> accepted tcp:<dest> [<inTag> >> <outTag>]`（无 id）
- `[Info] [<id>] proxy/freedom: connection opened to tcp:<dest>, local endpoint <l>, remote endpoint <d>`
- `[Debug] [<id>] proxy: CopyRawConn splice`

rxray 原来只打 access 与 opened 两行。

# E2E_PORTS: 23041-23049
"""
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

ok = 0
fail = 0
ID = re.compile(r"\[(\d+)\]")


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(start, span=9):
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


def tcp_echo(port, stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    srv.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except OSError:
            continue

        def hold(s=c):
            try:
                s.recv(4096)
                s.sendall(b"ECHO!")
            finally:
                s.close()

        threading.Thread(target=hold, daemon=True).start()
    srv.close()


def run(which, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(23041)
    cfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport, "protocol": "socks",
                         "settings": {"udp": False}}],
           "outbounds": [{"tag": "f", "protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                       "ip": ["127.0.0.0/8"]}]}}]}
    d = tempfile.mkdtemp()
    json.dump(cfg, open(os.path.join(d, "s.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.6)
    s = socket.create_connection(("127.0.0.1", sport), timeout=4)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo.to_bytes(2, "big"))
    s.recv(10)
    peer_port = s.getsockname()[1]
    s.sendall(b"HI")
    s.settimeout(4)
    got = s.recv(100)
    s.close()
    time.sleep(1.2)
    p.terminate()
    try:
        p.wait(timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
    return got, peer_port, lines


def one(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(23049, 1)
    threading.Thread(target=tcp_echo, args=(echo, stop), daemon=True).start()
    dest = f"tcp:127.0.0.1:{echo}"

    for which in ("official", "rxray"):
        got, peer_port, lines = run(which, echo)
        route = one(lines, "app/dispatcher: default route for")
        dial_tcp = one(lines, "transport/internet/tcp: dialing TCP to")
        dial = one(lines, "transport/internet: dialing to")
        acc = one(lines, f"from tcp:127.0.0.1:{peer_port} accepted {dest}")
        opened = one(lines, "proxy/freedom: connection opened to")
        splice = one(lines, "proxy: CopyRawConn splice")

        check(f"{which} 回包", got == b"ECHO!", repr(got))
        check(f"{which} default route 行", len(route) == 1 and "[Info]" in route[0]
              and route[0].endswith(f"for {dest}"), str(route))
        check(f"{which} dialing TCP 行", len(dial_tcp) == 1 and "[Info]" in dial_tcp[0]
              and dial_tcp[0].endswith(f"to {dest}"), str(dial_tcp))
        check(f"{which} dialing 行", len(dial) == 1 and "[Debug]" in dial[0]
              and dial[0].endswith(f"to {dest}"), str(dial))
        check(f"{which} access 行", len(acc) == 1 and acc[0].endswith("[in >> f]"), str(acc))
        check(f"{which} freedom opened 文案", len(opened) == 1
              and "local endpoint 127.0.0.1:" in opened[0]
              and opened[0].endswith(f"remote endpoint 127.0.0.1:{echo}"), str(opened))
        check(f"{which} splice 行", len(splice) == 1 and "[Debug]" in splice[0]
              and splice[0].endswith("proxy: CopyRawConn splice"), str(splice))
        ids = {idof(l) for l in route + dial_tcp + dial + opened + splice}
        check(f"{which} 五行同 id", len(ids) == 1, str(ids))
        check(f"{which} access 无 id", idof(acc[0]) is None if acc else False, str(acc))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
