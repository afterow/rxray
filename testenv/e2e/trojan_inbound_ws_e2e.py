#!/usr/bin/env python3
"""trojan 入站的非 tcp 传输：`network: ws` 与 `network: httpupgrade`。

官方 trojan 入站与其它入站共用 `transport/internet`，`streamSettings.network`
写 ws / httpupgrade 时，TLS（或明文）之后先还原传输层，再把还原后的流交给
`proxy/trojan`。rxray 之前直接拒绝（`trojan inbound: transport {x} not supported yet`）。

链路：socks → trojan 出站（network ws / httpupgrade）→ trojan 入站 → freedom → echo。
两个场景各校验一次往返，并和官方二进制对照。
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


def wait_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch(cfg, name, binary):
    fd, path = tempfile.mkstemp(prefix=f"tj-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/trojan_inbound_ws-{name}.log", "wb")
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
    s.settimeout(10)
    s.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    s.close()
    return got


def scenario(network, srv_bin, cli_bin, tag):
    echo = Echo()
    srv_port, socks_port = free_port(), free_port()
    path = "/tj-ws"
    ws_in = {"path": path}
    up_in = {"path": path}
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": srv_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
                "streamSettings": {
                    "network": network,
                    "security": "none",
                    ("wsSettings" if network == "ws" else "httpupgradeSettings"): (
                        ws_in if network == "ws" else up_in
                    ),
                },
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
                "streamSettings": {
                    "network": network,
                    "security": "none",
                    ("wsSettings" if network == "ws" else "httpupgradeSettings"): (
                        ws_in if network == "ws" else up_in
                    ),
                },
            }
        ],
    }
    sp, spath, _ = launch(server, f"server-{tag}", srv_bin)
    cp, cpath, _ = launch(client, f"client-{tag}", cli_bin)
    try:
        assert wait_port(srv_port), f"{tag}: 服务端没起来"
        assert wait_port(socks_port), f"{tag}: 客户端没起来"
        payload = f"hello-{network}-{tag}".encode() * 64
        got = roundtrip(socks_port, echo.port, payload)
        check(f"{tag} {network} 往返", got == payload, f"{got!r}")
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


def rejection_check():
    """未接入 trojan 的网络仍要报同一句（不能因为放宽白名单而静默接受）。

    grpc/xhttp/kcp/hysteria 已在各自定向用例落地，这里用 masque：官方配置层就
    只允许 masque 入站使用，断言这种组合在启动阶段被拒绝，而不是静默接受。
    """
    srv_port = free_port()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": srv_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
                "streamSettings": {"network": "masque"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    proc, path, log = launch(cfg, "reject", BIN)
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(5)
    log.close()
    os.unlink(path)
    with open("/tmp/trojan_inbound_ws-reject.log", "r", errors="replace") as f:
        text = f.read()
    check(
        "masque 组合仍在启动阶段被拒绝",
        "the masque transport can only be used by the masque inbound" in text,
        text[-300:],
    )


def main():
    for network in ("ws", "httpupgrade"):
        scenario(network, BIN, BIN, "rxray-rxray")
    if os.path.exists(OFFICIAL):
        for network in ("ws", "httpupgrade"):
            scenario(network, OFFICIAL, OFFICIAL, "official-official")
        # 交叉：两边的传输层实现要能互认（不只是自家配自家）。
        scenario("ws", OFFICIAL, BIN, "rxray-client-official-server")
        scenario("ws", BIN, OFFICIAL, "official-client-rxray-server")
    rejection_check()
    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
