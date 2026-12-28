#!/usr/bin/env python3
"""批次 477：VLESS 反向代理 + `flow: xtls-rprx-vision` 的反向通道。

官方 `proxy/vless/inbound/inbound.go` 对 `RequestCommandRvs` 也走
`case vless.XRV` 分支（`CanSpliceCopy=3` → `NewVisionReader` →
`EncodeBodyAddons` → `GetReverse().NewMux`），即 vision 的填充/解填充同样
施加在 rvs 连接上。本用例跑通 rxray 两端的这条链路：

    socks → portal(TLS 入站 + vision 客户端) → reverse-out
        → rvs 连接（vision 填充）→ bridge(vision 出站) → mux 子流 → echo

断言：通道建立、往返数据完整、连续多包顺序一致、bridge 侧按 vision
解码出 mux 请求（而不是把填充字节当帧头）。

# E2E_PORTS: 12730-12750
"""
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

UUID = "ac04551d-6ebf-4685-86e2-17c12491f7f4"
FLOW = "xtls-rprx-vision"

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()


def make_cert(tmpdir):
    """自签 EC 证书（CN/SAN 都是 localhost）。"""
    crt, key = os.path.join(tmpdir, "server.crt"), os.path.join(tmpdir, "server.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "2", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
            "-keyout", key, "-out", crt,
        ],
        check=True,
        capture_output=True,
    )
    der = subprocess.run(
        ["openssl", "x509", "-in", crt, "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return crt, key, hashlib.sha256(der).hexdigest()


def launch(cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"rvs-vis-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logpath = f"/tmp/vless_reverse_vision-{name}.log"
    log = open(logpath, "wb")
    proc = subprocess.Popen(
        [RXRAY, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, logpath


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def read_log(path):
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return f.read()


def socks_connect(port, host, dport):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + dport.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    return s


def recv_exact(s, n, timeout=6.0):
    s.settimeout(timeout)
    got = b""
    while len(got) < n:
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    return got


def main():
    tmpdir = tempfile.mkdtemp(prefix="rvs-vis-certs-")
    crt, key, pin = make_cert(tmpdir)
    echo = Echo()
    vless_port, socks_port, noop_port = free_port(), free_port(), free_port()

    portal = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {
                    "decryption": "none",
                    "clients": [
                        {"id": UUID, "flow": FLOW, "reverse": {"tag": "reverse-out"}}
                    ],
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": crt, "keyFile": key}]
                    },
                },
            },
            {
                "tag": "portal",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            },
        ],
        "outbounds": [{"protocol": "freedom"}],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["portal"], "outboundTag": "reverse-out"}
            ]
        },
    }
    bridge = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "noop",
                "listen": "127.0.0.1",
                "port": noop_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": 1},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {
                "protocol": "vless",
                "tag": "to-portal",
                "settings": {
                    "address": "127.0.0.1",
                    "port": vless_port,
                    "id": UUID,
                    "encryption": "none",
                    "flow": FLOW,
                    "reverse": {"tag": "reverse-in"},
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pin,
                    },
                },
            },
        ],
    }

    pp, pcfg, plog = launch(portal, "portal")
    try:
        check("portal 起来", wait_port(socks_port))
        bp, bcfg, blog = launch(bridge, "bridge")
        try:
            check("bridge 起来", wait_port(noop_port))
            deadline = time.time() + 10
            while time.time() < deadline:
                if "portal worker established" in read_log(plog):
                    break
                time.sleep(0.1)
            check(
                "vision 反向通道建立",
                "portal worker established for tag reverse-out" in read_log(plog),
                read_log(plog)[-400:],
            )

            s = socks_connect(socks_port, "127.0.0.1", echo.port)
            check("socks 连接经 vision 反向通道建立", s is not None)
            if s:
                payload = b"hello-through-vision-reverse"
                s.sendall(payload)
                got = recv_exact(s, len(payload))
                check("vision 通道回程数据完整", got == payload, repr(got))

                seq = b"".join(b"packet-%03d;" % i for i in range(40))
                s.sendall(seq)
                got = recv_exact(s, len(seq))
                check("连续 40 包顺序一致", got == seq, f"len={len(got)}/{len(seq)}")
                s.close()

            plog_text = read_log(plog)
            blog_text = read_log(blog)
            check(
                "portal 落了 vision 协商日志",
                "negotiated TLS 1.3" in plog_text,
                plog_text[-300:],
            )
            check(
                "portal 落派发行",
                "app/reverse: dispatching request to tcp:127.0.0.1" in plog_text,
            )
            check(
                "bridge 落 mux 子流行",
                "proxy/vless/multiplex: received request for tcp:127.0.0.1:%d" % echo.port in blog_text,
                blog_text[-300:],
            )
        finally:
            bp.terminate()
            try:
                bp.wait(5)
            except subprocess.TimeoutExpired:
                bp.kill()
            os.unlink(bcfg)
    finally:
        pp.terminate()
        try:
            pp.wait(5)
        except subprocess.TimeoutExpired:
            pp.kill()
        os.unlink(pcfg)
        echo.stop = True
        echo.sock.close()

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())