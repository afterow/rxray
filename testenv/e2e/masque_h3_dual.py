#!/usr/bin/env python3
"""masque 入站双栈（ALPN = h2 + h3）：同一端口上 TCP h2 与 UDP h3 并存。

官方 `serverVersions`：`h2 = 含 h2`、`h3 = 含 h3 或 不含 h2`，
所以 `alpn:["h2","h3"]` 会同时起两套监听；两个出站客户端分别用 h2 / h3 都能取回正文。
"""

import functools
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
MPORT = 12561
H2UP = 12562
H3UP = 12563
WEB = 12564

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


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def fetch(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    data = b""
    s.settimeout(10)
    while True:
        try:
            chunk = s.recv(4096)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    s.close()
    return data


def client(port, alpn):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": alpn},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}],
    }


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("dual-stack-probe\n")
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2", "h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    files = {}
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w")); files["s"] = sp
    for key, port, alpn in (("h2", H2UP, ["h2"]), ("h3", H3UP, ["h3"])):
        p = os.path.join(d, f"client-{key}.json")
        json.dump(client(port, alpn), open(p, "w"))
        files[key] = p

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    procs = [subprocess.Popen([BIN, "run", "-c", p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for p in files.values()]
    try:
        if not wait_port(H2UP) or not wait_port(H3UP):
            check("监听", False)
            return 1
        time.sleep(1.5)
        data = fetch(H2UP, "127.0.0.1", WEB)
        check("双栈入站：h2 出站取回正文", b"dual-stack-probe" in data, f"data={data[:80]!r}")
        data = fetch(H3UP, "127.0.0.1", WEB)
        check("双栈入站：h3 出站取回正文", b"dual-stack-probe" in data, f"data={data[:80]!r}")
    finally:
        for p in procs:
            p.kill(); p.wait()
        jet.shutdown()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
