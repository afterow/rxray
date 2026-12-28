"""masque 出站 h3 的断链重拨：隧道被 QUIC idle（30s）关掉后，下一次请求必须自动重拨。

用例：h3 出站配 `hKeepAlivePeriod: -1`（关闭保活）→ 空闲 40s 后 QUIC 连接必然被 idle 关闭；
再取一次正文仍要 200，且服务端隧道计数 >= 2（说明是新拨的隧道，而不是一条假活的旧隧道）。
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
MPORT = 12585
UP = 12586
WEB = 12587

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


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("h3-quicparams-probe\n")
    server = {
        "log": {"loglevel": "info"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "quicParams": {"congestion": "bbr"},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    client = {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": UP, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"]},
                                          "quicParams": {"maxIdleTimeout": 2, "keepAlivePeriod": -1, "congestion": "bbr"},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}],
    }
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w"))
    cp = os.path.join(d, "client.json"); json.dump(client, open(cp, "w"))

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    slog_path = os.path.join(d, "server.log")
    slog = open(slog_path, "w")
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=slog, stderr=subprocess.STDOUT,
                           env=dict(os.environ, RXRAY_MASQUE_DEBUG="1"))
    clog_path = os.path.join(d, "client.log")
    clog = open(clog_path, "w")
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=clog, stderr=subprocess.STDOUT)
    try:
        # 服务端是纯 UDP（QUIC），TCP wait_port 探不到，只等 socks 入站再补一点时间。
        if not wait_port(UP):
            check("监听", False)
            return 1
        time.sleep(1.5)
        data = fetch(UP, "127.0.0.1", WEB)
        check("首包取回正文", b"h3-quicparams-probe" in data, f"data={data[:80]!r}")
        print("  ... 空闲 6s（quicParams.maxIdleTimeout=2s，保活已关闭）")
        time.sleep(6)
        data = fetch(UP, "127.0.0.1", WEB)
        check("空闲 6s 后自动重拨仍可用", b"h3-quicparams-probe" in data, f"data={data[:80]!r}")
        assigned = open(slog_path).read().count("masque tunnel addrs")
        check("服务端隧道计数>=2（确实重拨）", assigned >= 2, f"count={assigned}")
        # quicParams.congestion=bbr 在两端都要真的落到 quinn 上（不是只过配置期校验）。
        slog_text = open(slog_path).read()
        clog_text = open(clog_path).read()
        check("入站 h3 落地 bbr", "masque h3 入站: 拥塞控制 bbr" in slog_text, f"log={slog_text[-60:]!r}")
        check("出站 h3 落地 bbr", "masque h3 出站: 拥塞控制 bbr" in clog_text, f"log={clog_text[-60:]!r}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        slog.close()
        clog.close()
        jet.shutdown()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
