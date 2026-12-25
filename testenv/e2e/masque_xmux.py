#!/usr/bin/env python3
"""9-213 masque 的 `xmux.hMaxRequestTimes` / `hMaxReusableSecs` 口径。

官方 26.11.9 的 masque 出站**确实**用 `splithttp.NewXmuxManager`（`proxy/masque/client.go:97-100`
把整个 `transportConfig.Xmux` 传进去），但两条上限一条生效、一条不生效：
`hMaxReusableSecs` 落到 `XmuxClient.UnreusableAt`，`getXmuxClient` 到点淘汰，**真的生效**
（显式配 `"1-1"` 时每次请求都换新连接）；`hMaxRequestTimes` 落到 `LeftRequests`，而 masque 的
`getTunnel` 从不递减它（只有 splithttp 的 dialer 与 xdrive 会 `LeftRequests.Add(-1)`），配了不生效。

rxray 按同一口径：`hMaxReusableSecs` 接进运行期（默认 1800–3000s 随机），`hMaxRequestTimes` 只校验写法。
`Int32Range` 的写法是 `123` 或 `"100-200"`，对象写法两边都拒绝。

判别方式：masque 服务端前放一个只转发的 TCP 探针，数它 accept 了几条连接（即几条 h2 TLS 连接）。
- `hMaxRequestTimes: "1-1"`：连做 3 次 socks 请求 → 仍复用 1 条连接（与官方一致）；
- `hMaxRequestTimes: 1`（整数写法）：同样 1 条；
- `{"from":1,"to":1}` 对象写法：两边都必须拒绝（官方 `Int32Range` 不接受对象）。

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
# 服务端固定用官方二进制：这里测的是**客户端**的连接复用/到期上限，服务端只用官方参照实现。
# 顺带避开已知的 rxray 客户端 ↔ rxray 服务端长会话问题（第 3 条流会重建 h2 连接，见台账 B32），
# 免得两件事混在一个断言里。
SRV_BIN = os.environ.get("RXRAY_SRV_BIN") or os.path.join(ROOT, "bin", "xray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

WEB = 12568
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


def server_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        # 官方 masque 的 netstack 会丢 loopback 目标，探针拿到的目标是非 loopback。
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport, xmux):
    ms = {"allowSelfSigned": True, "user": "u1", "pass": "p1"}
    if xmux is not None:
        ms["xmux"] = xmux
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
                               "masqueSettings": ms},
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


# 每条重试都会新开一条 socks/masque 连接，会真实抬高探针的 accept 次数；
# 计数断言要把它加上，否则 CI 上偶发一次重试就会把「复用次数」判成失败。
RETRIES = {"n": 0}


def fetch(socks_port, needle, tries=3, timeout=20):
    last = b""
    for attempt in range(tries):
        if attempt:
            RETRIES["n"] += 1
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
    """单连接转发，只记录 accept 次数。"""

    def __init__(self, listen, upstream):
        self.accepts = 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen))
        self.sock.listen(8)
        threading.Thread(target=self._accept, daemon=True).start()
        self.upstream = upstream

    def _accept(self):
        while True:
            try:
                c, _peer = self.sock.accept()
            except OSError:
                return
            self.accepts += 1
            try:
                u = socket.create_connection(self.upstream)
            except OSError:
                c.close()
                continue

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


def run_case(label, ports, xmux, steps, expect):
    """steps: [(等待秒数, 请求次数)]，返回探针 accept 次数。"""
    srv_port, prx_port, uport = ports
    probe = TcpProbe(prx_port, ("127.0.0.1", srv_port))
    srv_log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([SRV_BIN, "run", "-c", write_cfg(server_cfg(srv_port))],
                           stdout=open(srv_log, "w"), stderr=subprocess.STDOUT)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, prx_port, xmux))],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(uport):
            check(f"[{label}] 起监听", False, srv_log)
            return None
        time.sleep(0.6)
        RETRIES["n"] = 0
        for wait, n in steps:
            if wait:
                time.sleep(wait)
            for _ in range(n):
                got = fetch(uport, b"200 OK")
                check(f"[{label}] 请求成功", b"200 OK" in got, f"data={got[:120]!r}")
        time.sleep(0.5)
        got_count = probe.accepts
        retries = RETRIES["n"]
        if isinstance(expect, tuple):
            lo, hi = expect[0], expect[1] + retries
            check(f"[{label}] h2 连接数 {lo}–{hi}", lo <= got_count <= hi,
                  f"accepts={got_count} retries={retries}")
        else:
            want = expect + retries
            check(f"[{label}] h2 连接数 {want}", got_count == want,
                  f"accepts={got_count} retries={retries}")
        return got_count
    finally:
        for p in (cli, srv):
            p.terminate()
            try:
                p.wait(timeout=6)
            except subprocess.TimeoutExpired:
                p.kill()
        probe.close()


def run_cfg_case(label, ports, xmux, expect_conns=None, expect_start=True, steps=None):
    srv_port, prx_port, uport = ports
    probe = TcpProbe(prx_port, ("127.0.0.1", srv_port))
    srv_log = tempfile.NamedTemporaryFile("w", delete=False).name
    cli_log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([SRV_BIN, "run", "-c", write_cfg(server_cfg(srv_port))],
                           stdout=open(srv_log, "w"), stderr=subprocess.STDOUT)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, prx_port, xmux))],
                           stdout=open(cli_log, "w"), stderr=subprocess.STDOUT)
    try:
        started = wait_port(uport, timeout=10 if expect_start else 6)
        if not expect_start:
            time.sleep(0.5)
            cli.poll()
            text = open(cli_log).read()
            check(f"[{label}] 拒绝 {json.dumps(xmux)}", cli.returncode not in (None, 0),
                  f"rc={cli.returncode} log={text[-160:]}")
            return
        if not started:
            check(f"[{label}] 起监听", False, open(cli_log).read()[-200:])
            return
        if steps is None:
            steps = [(0.0, 3)]
        RETRIES["n"] = 0
        for wait, n in steps:
            if wait:
                time.sleep(wait)
            for _ in range(n):
                got = fetch(uport, b"200 OK")
                check(f"[{label}] 请求成功", b"200 OK" in got, f"data={got[:120]!r}")
        time.sleep(0.5)
        # 官方 26.11.9 与 rxray 逐项对照（两边跑的是同一份脚本，二进制由 RXRAY_BIN 指定）。
        expect_total = expect_conns + RETRIES["n"]
        check(f"[{label}] h2 连接数 {expect_total}", probe.accepts == expect_total,
              f"accepts={probe.accepts} retries={RETRIES['n']}")
    finally:
        for p in (cli, srv):
            p.terminate()
            try:
                p.wait(timeout=6)
            except subprocess.TimeoutExpired:
                p.kill()
        probe.close()


def main():
    # 目录选仓库根：`testenv` 目录列表页会被 masque 数据面丢包，正文永远回不来。
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    web.allow_reuse_address = True
    threading.Thread(target=web.serve_forever, daemon=True).start()

    print(f"== {BIN} ==")
    try:
        # 请求次数：官方 `LeftRequests` 在 masque 里从不递减，配 1 也还是复用同一条。
        run_cfg_case("请求次数不生效", (12569, 12570, 12571), {"hMaxRequestTimes": "1-1"}, 1)
        run_cfg_case("整数写法不生效", (12572, 12573, 12574), {"hMaxRequestTimes": 1}, 1)
        # 复用秒数：官方到点换连接，每条请求间隔 1.4s > 1s，所以 3 次请求 3 条连接。
        run_cfg_case("复用秒数生效", (12575, 12576, 12577), {"hMaxReusableSecs": "1-1"}, 3,
                     steps=[(0.0, 1), (1.4, 1), (1.4, 1)])
        run_cfg_case("对象写法拒绝", (12579, 12580, 12581),
                     {"hMaxRequestTimes": {"from": 1, "to": 1}}, expect_start=False)
    finally:
        web.shutdown()
        web.server_close()

    print(f"XSUM ok={ok} fail={fail}")
    sys.exit(0 if fail == 0 and ok > 0 else 1)


if __name__ == "__main__":
    main()
