#!/usr/bin/env python3
"""masque 入站 mtu 缺省（官方 `NewServer`：`mtu == 0` → `masque.MinPacketSize = 1280`）。

rxray 之前把 0 原样传进数据面（`compose_downlink`/smoltcp 的分片阈值都按 mtu 算），
不带 `mtu` 的 masque 配置能 `-test` 通过，但隧道跑不起来。

用例：服务端 `settings` 不写 `mtu`，客户端 socks → masque → 取回 HTTP 正文。
"""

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
MPORT = 12533
WEB = 12534
UP = 12535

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


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("default-mtu-probe\n")
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            # 故意不写 mtu
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}]},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": UP, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h2"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}],
    }
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w"))
    cp = os.path.join(d, "client.json"); json.dump(client, open(cp, "w"))

    import http.server
    import functools
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(MPORT) or not wait_port(UP):
            check("监听", False)
            return 1
        data = fetch(UP, "127.0.0.1", WEB)
        check("无 mtu 配置下行取回正文", b"default-mtu-probe" in data, f"data={data[:80]!r}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        jet.shutdown()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
