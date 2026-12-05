#!/usr/bin/env python3
"""9-212 masque 入站 h2 的 `sockopt`（官方 `hub.go` 的 `ListenTCP(..., SocketSettings)`）。

官方 masque h2 监听走 `internet.ListenTCP`，listener 本身吃 `sockopt`；
`acceptProxyProtocol` 由 inbound 的统一包装先吃掉 PROXY 头再交给 TLS。
rxray 之前是裸 `TcpListener::bind`，listener 上的 mark/interface 不生效，
带 PROXY 头的客户端也一律握手失败。

A. 入站 `sockopt.interface=lo` + listen 127.0.0.1 → 起得来、数据面通；
B. 入站 `sockopt.mark=1234`（容器无 `CAP_NET_ADMIN`）→ 监听照常起来：官方 `getControlFunc` 对 inbound
   的 socket 选项失败只记日志（非致命）——和 outbound 的 mark 口径一致，但和「listener 完全忽略选项」不同；
   判别靠 rxray 侧日志里出现 `sockopt mark 1234`（官方 Info 级默认不打，该断言只对本地二进制生效）；
C. 入站 `acceptProxyProtocol=true`，客户端经「先说 PROXY v1 再转发」的旁路 → 通；
D. 同 C 但服务端不开 acceptProxyProtocol → 必须失败（反证 C 不是白过）；
E. 入站把 `applyInboundSocketOptions` 的其余 TCP 项全写一遍（keepalive idle/interval、
   `tcpCongestion`（故意写成不存在的算法）、`tcpWindowClamp`、`tcpUserTimeout`、`tcpMaxSeg`）
   → 监听照常、数据面通，说明这些失败都非致命；日志里能看到 `tcpCongestion` 那一行。
`RXRAY_BIN=testenv/bin/xray` 可用官方二进制做同口径对照。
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

WEB = 39700
SRV_A = 39701
SRV_B = 39702
SRV_C = 39703
SHIM_C = 39704
SRV_D = 39705
SHIM_D = 39706
SRV_E = 39707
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


def server_cfg(port, sockopt):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
                "sockopt": sockopt,
            },
        }],
        # 官方 netstack 会丢 loopback 目标，探针/正文都走非 loopback。
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{
            "tag": "m", "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                         "path": "/.well-known/masque/ip/*/*/"},
            "streamSettings": {"network": "masque", "security": "tls",
                               "tlsSettings": {"alpn": ["h2"], "pinnedPeerCertSha256": PIN},
                               "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}},
        }],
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


class ProxyShim:
    """先发一行 PROXY v1，再把客户端字节原样转发给 masque 服务端。"""

    def __init__(self, listen, upstream, send_header=True):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen))
        self.sock.listen(8)
        self.upstream = upstream
        self.send_header = send_header
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            u = socket.create_connection(self.upstream)
            if self.send_header:
                u.sendall(f"PROXY TCP4 203.0.113.9 198.51.100.7 50000 443\r\n".encode())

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


def start(srv_port, sockopt, uport, mport, shim_port=None, shim_header=True, expect_start=True,
          fetch_timeout=20, fetch_tries=3):
    shim = ProxyShim(shim_port, ("127.0.0.1", srv_port), shim_header) if shim_port else None
    srv_log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(srv_port, sockopt))],
                           stdout=open(srv_log, "w"), stderr=subprocess.STDOUT)
    if not expect_start:
        time.sleep(2.0)
        up = srv.poll() is None
        srv.terminate()
        if shim:
            shim.close()
        return up, srv_log
    # 这里原来先 wait_port(uport)，但客户端进程还没启动，uport 必然无监听，
    # 每个场景白等满 20s（5 场景 = 100s，占本套件 108s 的绝大部分）。已删除。
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, mport if not shim else shim_port))],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait_port(uport):
        check("rxray 客户端起监听", False)
    time.sleep(0.6)
    data = fetch(uport, b"200 OK", tries=fetch_tries, timeout=fetch_timeout)
    for p in (cli, srv):
        p.terminate()
    time.sleep(0.3)
    for p in (cli, srv):
        try:
            p.kill()
        except OSError:
            pass
    if shim:
        shim.close()
    return data, srv_log


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print("== A. 入站 sockopt.interface=不存在的网卡（官方 listener 不设 interface，应正常起来） ==")
        data, _ = start(SRV_A, {"interface": "rxray-no-such-if0"}, 39710, SRV_A)
        check("[in-lo] 监听起得来且数据面通", b"200 OK" in data, f"data={data[:120]!r}")

        print("== B. 入站 sockopt.mark=1234（无 CAP_NET_ADMIN，官方只记日志） ==")
        data, log = start(SRV_B, {"mark": 1234}, 39711, SRV_B)
        check("[in-mark] 选项失败不影响监听与数据面", b"200 OK" in data, f"data={data[:120]!r}")
        if "target/debug/rxray" in os.path.abspath(BIN):
            text = open(log).read()
            check("[in-mark] 日志里能看到「sockopt mark 1234」", "sockopt mark 1234" in text, f"log={text[-160:]!r}")

        print("== C. 入站 acceptProxyProtocol=true，客户端经 PROXY v1 旁路 ==")
        data, _ = start(SRV_C, {"acceptProxyProtocol": True}, 39712, SRV_C, shim_port=SHIM_C)
        check("[in-proxy] 吃掉 PROXY 头后数据面通", b"200 OK" in data, f"data={data[:120]!r}")

        print("== E. 入站其余 TCP 项（含一个必然失败的 congestion 值） ==")
        data, log = start(SRV_E, {
            "tcpKeepAliveIdle": 30,
            "tcpKeepAliveInterval": 10,
            "tcpCongestion": "rxray-no-such-cong",
            "tcpWindowClamp": 65535,
            "tcpUserTimeout": 60000,
            "tcpMaxSeg": 1400,
        }, 39714, SRV_E)
        check("[in-tcp-opts] 选项失败不影响监听与数据面", b"200 OK" in data, f"data={data[:120]!r}")
        if "target/debug/rxray" in os.path.abspath(BIN):
            text = open(log).read()
            check("[in-tcp-opts] 日志里能看到 congestion 设置失败", "sockopt tcpCongestion rxray-no-such-cong" in text,
                  f"log={text[-200:]!r}")

        print("== D. 同 C 但服务端不开 acceptProxyProtocol（应失败） ==")
        # 本场景是「预期失败」：只需确认拿不到 200 OK，不必等满 3×20s 的默认重试窗口。
        data, _ = start(SRV_D, {}, 39713, SRV_D, shim_port=SHIM_D, fetch_timeout=3, fetch_tries=2)
        check("[in-proxy-off] 多出来的 PROXY 头让握手失败", b"200 OK" not in data, f"data={data[:120]!r}")
    finally:
        web.shutdown()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
