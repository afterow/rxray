#!/usr/bin/env python3
"""mux 子流的 access 行（批次 372）。

官方 `common/mux/server.go::handleStatusNew`：
  `AccessMessage{From: inbound.Source（带 tcp: 前缀）, To: meta.Target, Email: user.Email}`，
  Detour 由 dispatcher 补 `<inTag> >> <outTag>`。

断言：
  1. socks CONNECT 经 mux 建流成功（响应 REP=0）；
  2. access 行逐字匹配
     `from tcp:127.0.0.1:<port> accepted tcp:127.0.0.1:18381 [vless-in >> direct] email: u1`；
  3. 一次子流只产生一行。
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
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET", os.path.join(ROOT, "bin"))

ECHO, SRV, SOCKS = 18381, 18382, 18383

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


def start_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def handle(c):
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    c.sendall(d)
                c.close()

            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(cfg):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    return f.name


def main():
    acc = tempfile.mktemp(prefix="mux-acc-")
    echo = start_echo(ECHO)
    srv_cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": SRV,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": "11111111-1111-1111-1111-111111111111", "email": "u1"}],
                    "decryption": "none",
                },
            }
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }
    cli_cfg = {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": SOCKS,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": SRV,
                            "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}],
                        }
                    ]
                },
                "mux": {"enabled": True, "concurrency": 8},
            }
        ],
    }
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    procs = [
        subprocess.Popen([BIN, "run", "-c", write_cfg(c)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        for c in (srv_cfg, cli_cfg)
    ]
    time.sleep(2.0)
    try:
        c = socket.create_connection(("127.0.0.1", SOCKS))
        c.settimeout(8)
        c.sendall(bytes.fromhex("050100"))
        time.sleep(0.2)
        c.recv(10)
        c.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + ECHO.to_bytes(2, "big"))
        rep = c.recv(10)
        check("mux-connect-ok", len(rep) >= 2 and rep[1] == 0, rep)
        c.sendall(b"hello-mux")
        c.close()
        time.sleep(0.8)
        text = open(acc).read() if os.path.exists(acc) else ""
        pat = (
            r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} from tcp:127\.0\.0\.1:\d+ "
            r"accepted tcp:127\.0\.0\.1:18381 \[vless-in >> direct\] email: u1$"
        )
        check("mux-access-line", re.search(pat, text, re.M) is not None, text)
        check("mux-access-single-line", len([l for l in text.splitlines() if l.strip()]) == 1, text)
    finally:
        for p in procs:
            p.terminate()
        echo.close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
