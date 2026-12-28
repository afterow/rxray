#!/usr/bin/env python3
"""9-209 masque h3 **入站** 的 `quicParams` 落地（官方 `hub.go:96-113`）。

官方入站 h3 的 `quic.Config` 与出站同源：`MaxIdleTimeout`、`KeepAlivePeriod`、
收发窗口、`MaxIncomingStreams` 都取自同一份 `quicParams`。此前 rxray 的入站只落了
`congestion`，空闲超时写死 30s、保活/窗口/流数全按 quinn 缺省——配置期通过、运行期不生效。

判别方式：服务端 `maxIdleTimeout=3`，客户端把 `hKeepAlivePeriod` 设成 -1（不发保活），
空闲 6s 后再取一次正文，看服务端隧道计数：
A. 服务端再配 `keepAlivePeriod=2` → 服务端自己保活，连接不该被 idle 关掉 → 复用，计数 1；
B. 服务端不配 `keepAlivePeriod` → 3s 后服务端必然关连接 → 客户端重拨，计数 >= 2。
两条合起来同时钉住「入站 idle 生效」和「入站 keepalive 生效」。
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


def fetch(socks_port, host, port, needle):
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


def run_case(label, mport, uport, needl_count):
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("h3-quicparams-srv-probe\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()
    server = {
        "log": {"loglevel": "info"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": mport,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "quicParams": QUIC_SRV,
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    client = {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1",
                                                             "xmux": {"hKeepAlivePeriod": -1}}}}],
    }
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w"))
    cp = os.path.join(d, "client.json"); json.dump(client, open(cp, "w"))
    slog_path = os.path.join(d, "server.log")
    slog = open(slog_path, "w")
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=slog, stderr=subprocess.STDOUT,
                           env=dict(os.environ, RXRAY_MASQUE_DEBUG="1"))
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(uport):
            check(f"[{label}] client socks 监听", False)
            return
        time.sleep(1.2)
        data = fetch(uport, "127.0.0.1", WEB, b"h3-quicparams-srv-probe")
        check(f"[{label}] 首包取回正文", b"h3-quicparams-srv-probe" in data, f"data={data[:80]!r}")
        time.sleep(6)
        data = fetch(uport, "127.0.0.1", WEB, b"h3-quicparams-srv-probe")
        check(f"[{label}] 空闲 6s 后仍取回正文", b"h3-quicparams-srv-probe" in data, f"data={data[:80]!r}")
        count = open(slog_path).read().count("masque tunnel addrs")
        if needl_count == 1:
            check(f"[{label}] 入站保活生效（复用同一条 QUIC 连接）", count == 1, f"count={count}")
        else:
            check(f"[{label}] 入站 idle 生效（3s 后关连接并重拨）", count >= 2, f"count={count}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        slog.close()
        jet.shutdown()
        time.sleep(0.2)


QUIC_SRV = {}
WEB = 12503


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    global QUIC_SRV, WEB
    WEB = 12515
    print("== A. 入站 maxIdleTimeout=3 + keepAlivePeriod=2（保活应吊住连接） ==")
    QUIC_SRV = {"maxIdleTimeout": 3, "keepAlivePeriod": 2}
    run_case("keepalive", 12512, 12513, 1)
    print("== B. 入站 maxIdleTimeout=3，不给 keepAlivePeriod（应 3s 关连接、客户端重拨） ==")
    QUIC_SRV = {"maxIdleTimeout": 3}
    run_case("idle", 12514, 12516, 2)
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
