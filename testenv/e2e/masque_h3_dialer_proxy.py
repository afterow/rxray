#!/usr/bin/env python3
"""masque h3 的 `sockopt.dialerProxy`：QUIC 承载走 SOCKS 出站的 UDP ASSOCIATE。

拓扑：客户端 socks-in → masque(h3) 出站（sockopt.dialerProxy=hop）→ 本地 socks 服务端
（UDP ASSOCIATE）→ masque h3 服务端 → 目标。
断言：TCP 正文能取回、UDP datagram 往返正常（证明 QUIC 的每个报文都套了 SOCKS5 UDP 头）。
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

# 避开内核临时端口段（12346-60999）：E2E_PORTS: 25850-25856
HOP = 25850
M_IN = 25851
UP_RX = 25852
WEB = 25853
UECHO = 25854
CLI = 25855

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


def wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def hop_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "hop-in", "listen": "127.0.0.1", "port": HOP, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def server_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": M_IN,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": CLI, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [
            {"tag": "hop", "protocol": "socks",
             "settings": {"address": "127.0.0.1", "port": HOP}},
            {"tag": "m", "protocol": "masque",
             "settings": {"address": "127.0.0.1", "port": M_IN, "host": "localhost",
                          "path": "/.well-known/masque/ip/*/*/"},
             "streamSettings": {"network": "masque", "security": "tls",
                                "tlsSettings": {"alpn": ["h3"], "pinnedPeerCertSha256": PIN},
                                "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                "sockopt": {"dialerProxy": "hop"}}},
        ],
        "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "m"}]},
    }


def socks_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=20)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(host, port, needle, tries=3):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(CLI, host, port)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(12)
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            s.close()
            last = data
            if needle in data:
                return data
        except Exception:
            time.sleep(0.5)
    return last


def udp_echo(payload):
    t = socket.create_connection(("127.0.0.1", CLI), timeout=12)
    t.sendall(b"\x05\x01\x00")
    if t.recv(2) != b"\x05\x00":
        raise RuntimeError("noauth")
    t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + struct.pack("!H", 0))
    rep = t.recv(10)
    if rep[0] != 5 or rep[1] != 0:
        raise RuntimeError(f"UDP ASSOCIATE {rep}")
    relay = (struct.unpack("!H", rep[8:10])[0], socket.inet_ntoa(rep[4:8]))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(10)
    if relay[1] == "0.0.0.0":
        relay = ("127.0.0.1", relay[0])
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", UECHO) + payload,
             (relay[1], relay[0]))
    data, _ = u.recvfrom(65535)
    t.close()
    return data


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("masque-dialer-proxy-probe\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()
    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(("127.0.0.1", UECHO))

    def serve():
        while True:
            try:
                data, addr = echo.recvfrom(65535)
            except OSError:
                return
            echo.sendto(data, addr)

    threading.Thread(target=serve, daemon=True).start()
    procs = []
    logs = []
    try:
        for name, cfg in (("hop", hop_cfg()), ("srv", server_cfg()), ("cli", client_cfg())):
            log = open(f"/tmp/masque-dialer-{name}.log", "wb")
            logs.append(log)
            procs.append(subprocess.Popen([BIN, "run", "-c", write_cfg(cfg)],
                                          stdout=log, stderr=subprocess.STDOUT))
        check("hop socks 监听", wait_port(HOP))
        check("client socks 监听", wait_port(CLI))
        time.sleep(1.0)
        data = fetch("127.0.0.1", WEB, b"masque-dialer-proxy-probe")
        check("经 dialerProxy 的 masque 取回正文", b"masque-dialer-proxy-probe" in data, f"data={data[:80]!r}")
        try:
            reply = udp_echo(b"dp-udp-probe")
            check("经 dialerProxy 的 UDP datagram 往返", reply.endswith(b"dp-udp-probe"), f"reply={reply[:40]!r}")
        except Exception as e:  # noqa: BLE001
            check("经 dialerProxy 的 UDP datagram 往返", False, repr(e))
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        for log in logs:
            log.close()
    print(f"{ok} passed / {fail} failed / {ok + fail} total")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
