#!/usr/bin/env python3
"""批次 476：VLESS 反向代理数据面（portal / bridge 两端）端到端。

拓扑（全部 127.0.0.1）：

    socks 客户端 → portal(socks 入站) → reverse-out（运行期出站）
        → 反向通道（mux，一条 VLESS rvs 连接）
        → bridge(内网侧) → mux 子流 → echo 服务

断言：经反向通道的往返数据完整、连续多包不乱序；portal 侧日志出现通道建立与
派发行，bridge 侧出现 `common/mux: received request`。

# E2E_PORTS: 12710-12730
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

UUID = "ac04551d-6ebf-4685-86e2-17c12491f7f4"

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


def launch(cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"rvs-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logpath = f"/tmp/vless_reverse-{name}.log"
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


def main():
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
                    "clients": [{"id": UUID, "reverse": {"tag": "reverse-out"}}],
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
                    "reverse": {"tag": "reverse-in"},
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
            # bridge 每 2 秒重连一次，给通道留一点建立时间。
            deadline = time.time() + 8
            while time.time() < deadline:
                if "portal worker established" in read_log(plog):
                    break
                time.sleep(0.1)
            check("反向通道建立", "portal worker established for tag reverse-out" in read_log(plog))

            s = socks_connect(socks_port, "127.0.0.1", echo.port)
            check("socks 连接经反向通道建立", s is not None)
            if s:
                payload = b"hello-through-reverse"
                s.sendall(payload)
                s.settimeout(6)
                got = b""
                while len(got) < len(payload):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    got += chunk
                check("回程数据完整", got == payload, repr(got))

                # 连续多包：验证子流上的分片与顺序。
                seq = b"".join(b"packet-%03d;" % i for i in range(40))
                s.sendall(seq)
                got = b""
                while len(got) < len(seq):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                check("连续 40 包顺序一致", got == seq, f"len={len(got)}/{len(seq)}")
                s.close()

            plog_text = read_log(plog)
            blog_text = read_log(blog)
            check(
                "portal 落派发行",
                "app/reverse: dispatching request to tcp:127.0.0.1" in plog_text,
            )
            check(
                "bridge 落 mux 子流行",
                "common/mux: received request for tcp:127.0.0.1:%d" % echo.port in blog_text,
            )
            check(
                "bridge 未按普通出站拨号",
                "proxy/vless/outbound" not in blog_text or "v1.rvs.cool" in plog_text,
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