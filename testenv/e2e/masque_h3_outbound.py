#!/usr/bin/env python3
"""masque 出站 h3（官方 `usesHTTP2`：ALPN 不含 h3 才算 h2，否则走 QUIC h3）。

用例：
1) socks → masque h3 出站 → rxray h3 入站 → 取回 HTTP 正文（TCP 数据面）；
2) socks UDP ASSOCIATE → 同一条 h3 隧道 → 本机 UDP echo 往返（QUIC DATAGRAM）。
"""

import functools
import http.server
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
MPORT = 12557
UP = 12558
WEB = 12559
ECHO = 12560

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


def socks_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, host, port):
    s = socks_connect(socks_port, host, port)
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


def udp_echo(socks_port, dport, payload):
    t = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
    t.sendall(b"\x05\x01\x00")
    if t.recv(2) != b"\x05\x00":
        raise RuntimeError("noauth")
    t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + struct.pack("!H", 0))
    rep = t.recv(10)
    if rep[0] != 5 or rep[1] != 0:
        raise RuntimeError(f"UDP ASSOCIATE {rep}")
    relay = (struct.unpack("!H", rep[8:10])[0], socket.inet_ntoa(rep[4:8]))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(8)
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dport) + payload,
             (relay[1], relay[0]))
    data, _ = u.recvfrom(65535)
    t.close()
    return data


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("h3-outbound-probe\n")
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": UP, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}],
    }
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w"))
    cp = os.path.join(d, "client.json"); json.dump(client, open(cp, "w"))

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(("127.0.0.1", ECHO))

    def serve():
        while True:
            try:
                data, addr = echo.recvfrom(65535)
            except OSError:
                return
            echo.sendto(data, addr)

    threading.Thread(target=serve, daemon=True).start()

    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # 服务端是纯 UDP（QUIC），TCP wait_port 探不到，只等 socks 入站再补一点时间。
        if not wait_port(UP):
            check("监听", False)
            return 1
        time.sleep(1.5)
        data = fetch(UP, "127.0.0.1", WEB)
        check("h3 出站取回 HTTP 正文", b"h3-outbound-probe" in data, f"data={data[:80]!r}")
        reply = udp_echo(UP, ECHO, b"hi-h3-outbound")
        check("h3 出站 UDP 往返", reply.endswith(b"hi-h3-outbound"), f"reply={reply[:40]!r}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        jet.shutdown()
        echo.close()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
