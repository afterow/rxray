#!/usr/bin/env python3
"""trojan 入站的 kcp 传输（`network: kcp`，UDP 可靠流）。

官方 trojan 入站与其它入站共用 `transport/internet`，`streamSettings.network`
写 kcp 时直接起 UDP 监听（`transport/internet/kcp: listening on ...`），每条
KcpStream 是一条可靠字节流，还原后交给 `proxy/trojan`。rxray 之前在
`src/app/inbounds.rs` 直接拒绝（`transport kcp not supported yet`）。

链路：socks → trojan 出站（network kcp）→ trojan 入站（network kcp，UDP）→ freedom → echo。
必跑：rxray↔rxray、官方↔官方；另跑双向交叉作为互认参考。

注意：kcp 是 UDP，服务端就绪不能用 TCP connect 探测，改查 /proc/net/udp。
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
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
PW = "pa55word"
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


def wait_tcp_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def wait_udp_port(port, timeout=12.0):
    """kcp 服务端是 UDP：查 /proc/net/udp 是否出现该本地端口（十六进制）。"""
    hexs = f"{port:04X}"
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open("/proc/net/udp") as f:
                for line in f.read().splitlines()[1:]:
                    local = line.split()[1]
                    if local.endswith(":" + hexs):
                        return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def launch(cfg, name, binary):
    fd, path = tempfile.mkstemp(prefix=f"tj-kcp-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/trojan_inbound_kcp-{name}.log", "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, log


def roundtrip(socks_port, dst_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    s.settimeout(15)
    s.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    s.close()
    return got


def stream_settings():
    return {"network": "kcp", "security": "none", "kcpSettings": {}}


def scenario(srv_bin, cli_bin, tag, required=True):
    echo = Echo()
    srv_port, socks_port = free_port(), free_port()
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": srv_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
                "streamSettings": stream_settings(),
            }
        ],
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
                "protocol": "trojan",
                "tag": "tj-out",
                "settings": {
                    "address": "127.0.0.1",
                    "port": srv_port,
                    "password": PW
                },
                "streamSettings": stream_settings(),
            }
        ],
    }
    sp, spath, slog = launch(server, f"server-{tag}", srv_bin)
    cp, cpath, _ = launch(client, f"client-{tag}", cli_bin)
    try:
        srv_up = wait_udp_port(srv_port)
        cli_up = wait_tcp_port(socks_port)
        if not (srv_up and cli_up):
            check(f"{tag} kcp 启动", False, f"srv_udp={srv_up} cli_tcp={cli_up}")
            if not required:
                return
        else:
            check(f"{tag} kcp 启动", True)
        payload = f"hello-kcp-{tag}".encode() * 64
        got = roundtrip(socks_port, echo.port, payload)
        check(f"{tag} kcp 往返", got == payload, f"{got!r}")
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
    # 验收硬门槛：rxray↔rxray 与官方↔官方各至少 1 项。
    scenario(BIN, BIN, "rxray-rxray")
    if os.path.exists(OFFICIAL):
        scenario(OFFICIAL, OFFICIAL, "official-official")
        # 交叉互认参考（kcp 为自研实现，交叉失败不影响硬门槛，单独标注）。
        scenario(OFFICIAL, BIN, "rxray-client-official-server", required=False)
        scenario(BIN, OFFICIAL, "official-client-rxray-server", required=False)
    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
