#!/usr/bin/env python3
"""服务端路径 UDP → socks 出站（清单 B18）。

官方 VLESS/VMess/Trojan 入站收到的 UDP 目标一样进 dispatcher：按 `routing`
选出站，出站是 socks 时按 `proxy/socks/client.go` 自动切 `cmd=3`
（UDP ASSOCIATE）转发。rxray 之前 `UdpRouter::by_tag` 只认
vless/vmess/trojan/shadowsocks 四类出站，socks 出站落到 `Drop(tag)` 直接丢弃，
只在日志里留一句 `not supported in server path`。

链路：python socks5-UDP 客户端 → A(socks in + trojan out)
      → B(trojan in, routing → socks 出站) → C(socks in udp:true + freedom) → UDP echo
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


class UdpEcho:
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                d, a = self.s.recvfrom(65536)
            except OSError:
                return
            self.s.sendto(b"echo:" + d, a)


def wait_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch(cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"sp-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/udp_server_path_socks-{name}.log", "wb")
    proc = subprocess.Popen(
        [BIN, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, log


def socks5_udp_probe(socks_port, dst_host, dst_port, payload, timeout=8.0):
    """建 UDP associate，发一包，等回包。"""
    tcp = socket.create_connection(("127.0.0.1", socks_port), 5)
    tcp.sendall(b"\x05\x01\x00")
    if tcp.recv(2) != b"\x05\x00":
        return None
    tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + (0).to_bytes(2, "big"))
    rep = tcp.recv(10)
    if len(rep) < 10 or rep[1] != 0:
        return None
    bnd = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    if bnd[0] == "0.0.0.0":
        bnd = ("127.0.0.1", bnd[1])
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(timeout)
    udp.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dst_host) + dst_port.to_bytes(2, "big") + payload, bnd)
    try:
        data, _ = udp.recvfrom(65536)
    except socket.timeout:
        udp.close()
        tcp.close()
        return None
    udp.close()
    tcp.close()
    # 去掉 socks5 UDP 头：RSV(2) FRAG(1) ATYP(1) ADDR PORT
    off = 4
    atyp = data[3]
    off += 4 if atyp == 1 else (16 if atyp == 4 else 1 + data[4])
    off += 2
    return data[off:]


def main():
    echo = UdpEcho()
    c_port, b_port, a_port = free_port(), free_port(), free_port()

    # C：socks 入站（udp:true）+ freedom，作为 B 的 socks 上游。
    c_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-c",
                "listen": "127.0.0.1",
                "port": c_port,
                "protocol": "socks",
                "settings": {"udp": True},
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
    # B：trojan 入站，UDP 目标按 routing 交给 socks 出站。
    b_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": b_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
            }
        ],
        "outbounds": [
            {
                "protocol": "socks",
                "tag": "socks-out",
                "settings": {"servers": [{"address": "127.0.0.1", "port": c_port}]},
            },
            {"protocol": "freedom", "tag": "direct"},
        ],
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["tj-in"], "outboundTag": "socks-out"}]
        },
    }
    # A：socks 入站（udp:true）+ trojan 出站（UDP 走 trojan 的 cmd=3）。
    a_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-a",
                "listen": "127.0.0.1",
                "port": a_port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "trojan",
                "tag": "tj-out",
                "settings": {"servers": [{"address": "127.0.0.1", "port": b_port, "password": PW}]},
            }
        ],
    }

    procs = []
    try:
        for cfg, name, port in (
            (c_cfg, "c", c_port),
            (b_cfg, "b", b_port),
            (a_cfg, "a", a_port),
        ):
            p, path, _ = launch(cfg, name)
            procs.append((p, path))
            assert wait_port(port), f"{name} 没起来"
        payload = b"udp-through-socks-out"
        got = socks5_udp_probe(a_port, "127.0.0.1", echo.port, payload)
        check("服务端路径 UDP 经 socks 出站往返", got == b"echo:" + payload, repr(got))
        # 日志里不应再出现「不支持」的丢弃告警。
        text = open("/tmp/udp_server_path_socks-b.log", "r", errors="replace").read()
        check(
            "不再报 not supported in server path",
            "not supported in server path" not in text,
            text[-300:],
        )
    finally:
        for p, path in procs:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
            os.unlink(path)
        echo.s.close()
    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
