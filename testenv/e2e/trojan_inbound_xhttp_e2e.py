#!/usr/bin/env python3
"""trojan 入站的 xhttp 传输（`network: xhttp`，stream-one / HTTP/1.1 明文）。

官方 trojan 入站与其它入站共用 `transport/internet`，`streamSettings.network`
写 xhttp（旧名 splithttp）时，HTTP 握手后把双向 XhttpStream 交给 `proxy/trojan`。
rxray 之前在 `src/app/inbounds.rs` 直接拒绝（`transport xhttp not supported yet`）。

链路：socks → trojan 出站（network xhttp）→ trojan 入站（network xhttp）→ freedom → echo。
四个组合各校验一次往返：rxray↔rxray、官方↔官方、rxray 客户端→官方服务端、
官方客户端→rxray 服务端。

注：本用例固定 stream-one 模式（单条 POST 双向流）；packet-up/stream-up 的多请求
会话由 XhttpHub 承载，trojan 入站暂未接入，见回传遗留问题。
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
PATH = "/tjx"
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


def wait_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch(cfg, name, binary):
    fd, path = tempfile.mkstemp(prefix=f"tj-xhttp-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/trojan_inbound_xhttp-{name}.log", "wb")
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
    s.settimeout(12)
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
    return {
        "network": "xhttp",
        "security": "none",
        "xhttpSettings": {"path": PATH, "mode": "stream-one"},
    }


def scenario(srv_bin, cli_bin, tag):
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
    sp, spath, _ = launch(server, f"server-{tag}", srv_bin)
    cp, cpath, _ = launch(client, f"client-{tag}", cli_bin)
    try:
        assert wait_port(srv_port), f"{tag}: 服务端没起来"
        assert wait_port(socks_port), f"{tag}: 客户端没起来"
        payload = f"hello-xhttp-{tag}".encode() * 64
        got = roundtrip(socks_port, echo.port, payload)
        check(f"{tag} xhttp 往返", got == payload, f"{got!r}")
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
    scenario(BIN, BIN, "rxray-rxray")
    if os.path.exists(OFFICIAL):
        scenario(OFFICIAL, OFFICIAL, "official-official")
        scenario(OFFICIAL, BIN, "rxray-client-official-server")
        scenario(BIN, OFFICIAL, "official-client-rxray-server")
    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
