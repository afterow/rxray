#!/usr/bin/env python3
"""`XRAY_RAY_BUFFER_SIZE` / `policy.levels.*.bufferSize` 的数据面接线（清单第 6 项）。

官方把这两个值算成 `policy.Buffer.PerConnection`，再经
`transport/pipe.OptionsFromContext` 变成 link 管道的大小上限
（`>= 0` 用 `WithSizeLimit`，`< 0` 用 `WithoutSizeLimit`）。
rxray 的 link 是 `tokio::io::duplex`，容量取同一个值：正数原样、0 → 1、
负数 → 16MB 上界。管道很小时最容易暴露死锁，所以这里用 1KB 上限跑 512KB 往返，
另外覆盖「不限」这条路。

链路：socks → vmess 出站 → vmess 入站 → freedom → echo。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
PAYLOAD = bytes(range(256)) * 2048  # 512KB，内容可校验
fail = 0


def check(name, ok, detail=""):
    global fail
    if ok:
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
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()


def launch(cfg, name, env_extra):
    fd, path = tempfile.mkstemp(prefix=f"buf-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/ray_buffer_size-{name}.log", "wb")
    proc = subprocess.Popen(
        [BIN, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET, **env_extra},
    )
    return proc, path, log


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def roundtrip(socks_port, dst_port):
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst_port.to_bytes(2, "big"))
    rep = s.recv(10)
    assert len(rep) >= 2 and rep[1] == 0, rep
    got = bytearray()
    sender = threading.Thread(target=lambda: s.sendall(PAYLOAD), daemon=True)
    sender.start()
    s.settimeout(20)
    while len(got) < len(PAYLOAD):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    s.close()
    return bytes(got)


def scenario(name, env_extra, policy):
    echo = Echo()
    vmess_port, socks_port = free_port(), free_port()
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "port": vmess_port,
                "protocol": "vmess",
                "settings": {"clients": [{"id": UUID, "email": "a@b"}]},
            }
        ],
        # 官方 freedom 默认 finalrule 会拦回环地址，这里显式放行。
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "direct",
                "settings": {"finalRules": [{"action": "allow"}]},
            }
        ],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vmess",
                "tag": "vmess-out",
                "settings": {
                    "address": "127.0.0.1",
                    "port": vmess_port,
                    "id": UUID,
                    "security": "auto",
                },
            }
        ],
    }
    if policy is not None:
        server["policy"] = {"levels": {"0": {"bufferSize": policy}}}
        client["policy"] = {"levels": {"0": {"bufferSize": policy}}}
    sp, spath, _ = launch(server, f"server-{name}", env_extra)
    cp, cpath, _ = launch(client, f"client-{name}", env_extra)
    try:
        assert wait_port(vmess_port), f"{name}: vmess 入站没起来"
        assert wait_port(socks_port), f"{name}: socks 入站没起来"
        got = roundtrip(socks_port, echo.port)
        check(f"{name} 512KB 往返完整", got == PAYLOAD, f"{len(got)}/{len(PAYLOAD)}")
    finally:
        for p in (cp, sp):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        for f in (spath, cpath):
            os.unlink(f)
        echo.s.close()


def main():
    # 默认：x86_64 上是 512KB。
    scenario("default", {}, None)
    # 1KB 上限：管道最小，最容易卡死。
    scenario("tiny-1k", {}, 1)
    # `XRAY_RAY_BUFFER_SIZE=0` → 官方 -1（pipe 不限）。
    scenario("unlimited", {"XRAY_RAY_BUFFER_SIZE": "0"}, None)
    # `XRAY_RAY_BUFFER_SIZE=1`（MB）→ 1MB，覆盖环境变量的正数分支。
    scenario("env-1mb", {"XRAY_RAY_BUFFER_SIZE": "1"}, None)
    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
