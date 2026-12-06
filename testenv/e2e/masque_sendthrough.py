#!/usr/bin/env python3
"""9-211 masque 出站的 `sendThrough`（官方 `SenderConfig.Via` → `DialSystem` 的 `src`）。

官方 `OutboundDetourConfig.Build` 把 `sendThrough` 变成 `SenderConfig.Via`，
masque dialer 再把它当 `DialSystem(src, dest, ...)` 的本地地址：h2 是 TCP 源地址、
h3 是 QUIC 的 UDP 源地址。rxray 之前 `via_for_conn` 取的是**入站** tag（隧道型出站全错位），
而且 masque 的 dial 根本不接这个值。

判别方式：masque 服务端前面放一个只转发、不改包的探针（TCP/UDP 各一），
探针记录对端地址——`sendThrough` 生效就对端变成 127.0.0.2，没生效仍是 127.0.0.1。
用 `RXRAY_BIN=testenv/bin/xray` 跑官方做同口径对照。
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
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

WEB = 12536
SRV_H2 = 12537
SRV_H3 = 12538
PRX_H2 = 12539
PRX_H3 = 12540
SRV_H2B = 12545
PRX_H2B = 12546
SRV_H3B = 12547
PRX_H3B = 12548
HOST = [a for a in subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
        if not a.startswith("127.")]
HOST = HOST[0] if HOST else "127.0.0.1"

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, alpn):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": [alpn], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        # 官方 masque 的 netstack 会丢 loopback 目标，探针拿到的目标是非 loopback。
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport, alpn, send_through):
    out = {
        "tag": "m", "protocol": "masque",
        "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                     "path": "/.well-known/masque/ip/*/*/"},
        "streamSettings": {"network": "masque", "security": "tls",
                           "tlsSettings": {"alpn": [alpn], "pinnedPeerCertSha256": PIN},
                           "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}},
    }
    if send_through:
        out["sendThrough"] = send_through
    if alpn == "h3":
        out["streamSettings"]["quicParams"] = {"maxIdleTimeout": 8}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [out],
    }


def socks_connect(socks_port, host, port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, needle, tries=3, timeout=20):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(socks_port, HOST, WEB, timeout)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(timeout)
            while True:
                try:
                    chunk = s.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            s.close()
            last = data
            if needle in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.3)
    return last


class TcpProbe:
    """单连接转发 + 记下对端地址（只用于观察，不改包）。"""

    def __init__(self, listen, upstream):
        self.peers = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen))
        self.sock.listen(8)
        threading.Thread(target=self._accept, daemon=True).start()
        self.upstream = upstream

    def _accept(self):
        while True:
            try:
                c, peer = self.sock.accept()
            except OSError:
                return
            self.peers.append(peer[0])
            u = socket.create_connection(self.upstream)

            def pipe(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass
                finally:
                    try:
                        b.close()
                    except OSError:
                        pass

            threading.Thread(target=pipe, args=(c, u), daemon=True).start()
            threading.Thread(target=pipe, args=(u, c), daemon=True).start()

    def close(self):
        self.sock.close()


class UdpProbe:
    """单客户端 UDP 转发：记住第一个对端，之后双向搬运。"""

    def __init__(self, listen, upstream):
        self.peers = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", listen))
        self.upstream = upstream
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        peer = None
        # 必须另开一个 socket 连上游：`dup()` 只是同一个 fd 的引用，
        # 收发仍然落在同一个本地端口上，回包就永远绕不回来。
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.connect(self.upstream)
        import select

        while True:
            try:
                r, _, _ = select.select([self.sock, up], [], [], 1.0)
            except OSError:
                return
            if self.sock in r:
                try:
                    d, a = self.sock.recvfrom(65536)
                except OSError:
                    return
                if peer is None:
                    peer = a
                    self.peers.append(a[0])
                try:
                    up.send(d)
                except OSError:
                    return
            if up in r:
                try:
                    back = up.recv(65536)
                except OSError:
                    return
                if peer is not None:
                    self.sock.sendto(back, peer)

    def close(self):
        self.sock.close()


def run_case(label, alpn, mport, prx_port, uport, send_through, expect_peer):
    probe = TcpProbe(prx_port, ("127.0.0.1", mport)) if alpn == "h2" else UdpProbe(prx_port, ("127.0.0.1", mport))
    srv_log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(mport, alpn))],
                           stdout=open(srv_log, "w"), stderr=subprocess.STDOUT)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, prx_port, alpn, send_through))],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(uport):
            check(f"[{label}] rxray 起监听", False, srv_log)
            return
        time.sleep(0.6)
        got = fetch(uport, b"200 OK")
        check(f"[{label}] 通过 masque 取回正文", b"200 OK" in got, f"data={got[:120]!r}")
        peer = probe.peers[0] if probe.peers else None
        check(f"[{label}] 服务端看到的源地址是 {expect_peer}", peer == expect_peer, f"peer={peer}")
    finally:
        for p in (cli, srv):
            p.terminate()
        time.sleep(0.3)
        for p in (cli, srv):
            try:
                p.kill()
            except OSError:
                pass
        probe.close()


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    web.allow_reuse_address = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print("== A. h2 出站 sendThrough=127.0.0.2 ==")
        run_case("h2-via", "h2", SRV_H2, PRX_H2, 12541, "127.0.0.2", "127.0.0.2")
        print("== B. h2 出站不写 sendThrough（对照：源地址仍是 127.0.0.1） ==")
        run_case("h2-plain", "h2", SRV_H2B, PRX_H2B, 12542, None, "127.0.0.1")
        print("== C. h3 出站 sendThrough=127.0.0.2 ==")
        run_case("h3-via", "h3", SRV_H3, PRX_H3, 12543, "127.0.0.2", "127.0.0.2")
        print("== D. h3 出站不写 sendThrough（对照） ==")
        run_case("h3-plain", "h3", SRV_H3B, PRX_H3B, 12544, None, "127.0.0.1")
    finally:
        web.shutdown()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
