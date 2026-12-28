#!/usr/bin/env python3
"""masque 入站只配 v6 地址池（`fd00::1/64`，没有 v4）时的 TCP 目标。

官方是 gVisor，v6-only 池照样能用；rxray 原来没有 v4 地址就根本不起栈，这里必须能接住
任意 v6 目标（进栈前把目的地址改写成接口 v6 地址，出栈再由 NAT 改回真实目标）。

用例：h2 入站同时分配 10.0.0.1/24 与 fd00::1/64；socks 客户端请求 [::1]:WEB 的 IPv6 目标，
经隧道取回正文（连接级 NAT 的端口/地址改写、TCP 校验和都要按 v6 伪首部算）。
"""

import functools
import http.server
import json
import os
import socket
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _ipv6_required import check as _ipv6_required; _ipv6_required()
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
MPORT = 12595
UP = 12596
WEB = 12597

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


def socks_connect_v6(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch_v6(socks_port, host, port):
    s = socks_connect_v6(socks_port, host, port)
    s.sendall(b"GET / HTTP/1.1\r\nHost: v6\r\nConnection: close\r\n\r\n")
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


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


class V6Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("masque-v6-only-probe\n")
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["fd00::1/64"],
                         "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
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

    handler = functools.partial(Quiet, directory=d)
    jet = V6Server(("::1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(MPORT) or not wait_port(UP):
            check("监听", False)
            return 1
        data = fetch_v6(UP, "::1", WEB)
        check("v6 目标取回 HTTP 正文", b"masque-v6-only-probe" in data, f"data={data[:80]!r}")
        data = fetch_v6(UP, "::1", WEB)
        check("v6 目标第二次连接（短连接复用）", b"masque-v6-only-probe" in data, f"data={data[:80]!r}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        jet.shutdown()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
