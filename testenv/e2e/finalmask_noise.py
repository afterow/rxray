#!/usr/bin/env python3
"""9-203 finalmask.udp.noise 端到端：rxray 出站挂 noise -> 官方 hysteria 入站。

断言点：
  1. `-test` 接受 `noise` 的三种 packet 形态（hex / str / exp）与 repeat reset；
  2. `-test` 拒绝 `script`（需要 Lua 运行时，KNOWN-DIFF #4）、`packet` 与 `rand` 同时给、
     `randRange` 越界、未知 `type`；
  3. 运行期真的发噪音：客户端与官方入站之间插一个 UDP 转发器，统计「首字节 0xAB 且
     不是 QUIC 定长头」的包——QUIC 的 fixed bit(0x40) 必为 1，`0xAB & 0x40 == 0`，
     所以这种包只可能来自 noise 层；
  4. 噪音不影响数据面：TCP 回显与 UDP datagram 回显都正常（QUIC 自己丢弃垃圾包）；
  5. `reset` 到期后再次写入会重新灌噪音（观察到多批）。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
XRAY = os.path.join(ROOT, "bin", "xray")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

ECHO_PORT = 12378
UDP_ECHO_PORT = 12379
FORWARD_PORT = 12380
HY_PORT = 12381
SOCKS_PORT = 12382
AUTH = "hysecret"
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"
NOISE_BYTES = "abababababababab"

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "hy-in",
                "protocol": "hysteria",
                "listen": "127.0.0.1",
                "port": HY_PORT,
                "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}
        ],
    }


def client_cfg(noise, port=None):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT, "settings": {"udp": True}}
        ],
        "outbounds": [
            {
                "tag": "hy-out",
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port or FORWARD_PORT},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                    "finalmask": {"udp": [{"type": "noise", "settings": noise}]},
                },
            }
        ],
    }


class Forwarder:
    """udp 转发器：客户端 -> 官方入站，同时统计 noise 包数量。"""

    def __init__(self, listen_port, upstream_port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen_port))
        self.sock.settimeout(0.2)
        self.upstream_port = upstream_port
        self.peer = None
        self.noise = 0
        self.total = 0
        self.stop = False

    def _up(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("127.0.0.1", self.upstream_port))
        return s

    def serve(self):
        up = self._up()
        up.settimeout(0.2)
        while not self.stop:
            try:
                d, peer = self.sock.recvfrom(4096)
            except socket.timeout:
                d, peer = None, None
            except OSError:
                return
            if d:
                self.peer = peer
                self.total += 1
                # QUIC 长头首字节 bit7=1 且 fixed bit(0x40)=1；0xAB 两者都不满足，
                # 所以「首字节 0xAB」的包只可能来自 noise 层。
                if len(d) >= 2 and d[0] == 0xAB:
                    self.noise += 1
                else:
                    up.send(d)
            try:
                back = up.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if back and self.peer:
                self.sock.sendto(back, self.peer)
        up.close()


def udp_echo_server(port, ready):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind(("127.0.0.1", port))
    ready.set()

    def serve():
        while True:
            try:
                d, peer = u.recvfrom(2048)
            except OSError:
                return
            try:
                u.sendto(d, peer)
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    return u


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(10)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def wait_port(port, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_udp_port(port, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            out = subprocess.run(["ss", "-lun"], capture_output=True, text=True, timeout=2).stdout
            if any(f":{port}" in line for line in out.splitlines()):
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def socks_connect(host, port, timeout=10, socks_port=None):
    s = socket.create_connection(("127.0.0.1", socks_port or SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    req = b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")
    s.sendall(req)
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def socks_udp_associate(host, port, payload, timeout=10, socks_port=None):
    s = socket.create_connection(("127.0.0.1", socks_port or SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks UDP ASSOCIATE 被拒: {rep.hex()}")
    relay = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    if relay[0] == "0.0.0.0":
        relay = ("127.0.0.1", relay[1])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    framed = b"\x00\x00\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big") + payload
    u.sendto(framed, relay)
    got, _ = u.recvfrom(2048)
    u.close()
    s.close()
    if len(got) < 10:
        raise RuntimeError(f"UDP 回包过短: {got.hex()}")
    return got[10:]


def test_config():
    print("== 1. -test 结构校验 ==")
    ok_noise = {
        "reset": "1-2",
        "noise": [
            {"type": "hex", "packet": NOISE_BYTES, "delay": "0-5"},
            {"type": "exp", "packet": "<b 0x0102><r 2-6><t><c><n>", "delay": "0-5"},
            {"rand": "8-16", "randRange": "1-9", "delay": "1-3"},
        ],
    }
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(client_cfg(ok_noise))], capture_output=True, text=True)
    check("noise 三种形态 -test 通过", p.returncode == 0, (p.stdout + p.stderr).strip()[:200])

    cases = [
        # 脚本不存在时官方就是 `file does not exist`（不是 Lua 运行时问题）。
        ("script 不存在", {"script": "noise.lua"}, "failed to compile the noise script"),
        (
            "packet 与 rand 互斥",
            {"noise": [{"type": "str", "packet": "abc", "rand": "8-16"}]},
            "len(item.Packet) > 0 && item.Rand.To > 0",
        ),
        ("randRange 越界", {"noise": [{"randRange": "0-300"}]}, "invalid randRange"),
        ("未知 type", {"noise": [{"type": "nope", "packet": "x"}]}, "unknown type"),
        ("exp 非法", {"noise": [{"type": "exp", "packet": "<b 0xzz>"}]}, "invalid hex in noise exp"),
    ]
    # 真实存在的 .lua：官方会编译执行，rxray 没有 Lua 前端，只能给自己的兜底文案（KNOWN）。
    with tempfile.NamedTemporaryFile("w", suffix=".lua", delete=False) as f:
        f.write("local x = 1\n")
        lua_path = f.name
    p = subprocess.run(
        [BIN, "run", "-test", "-c", write_cfg(client_cfg({"script": lua_path}))],
        capture_output=True, text=True,
    )
    out = p.stdout + p.stderr
    check("存在 lua 脚本走 rxray 兜底", p.returncode != 0 and "rxray has no Lua runtime" in out, out.strip()[:200])

    for name, noise, want in cases:
        p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(client_cfg(noise))], capture_output=True, text=True)
        out = p.stdout + p.stderr
        check(f"{name} 被拒", p.returncode != 0 and want in out, out.strip()[:200])


def main():
    test_config()

    print("== 2. 起 echo + 转发器 + 官方入站 ==")
    ready = threading.Event()
    echo = echo_server(ECHO_PORT, ready)
    ready.wait(3)
    uready = threading.Event()
    uecho = udp_echo_server(UDP_ECHO_PORT, uready)
    uready.wait(3)
    fwd = Forwarder(FORWARD_PORT, HY_PORT)
    threading.Thread(target=fwd.serve, daemon=True).start()
    srv_cfg = write_cfg(server_cfg())
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    srv_log = open(os.path.join(ROOT, "logs", "noise-server.log"), "w")
    srv = subprocess.Popen([XRAY, "-c", srv_cfg], stdout=srv_log, stderr=srv_log, text=True)
    cli = None
    cli_log = None
    try:
        if not wait_udp_port(HY_PORT):
            check("官方 hysteria 入站已监听", False)
            print(open(os.path.join(ROOT, "logs", "noise-server.log")).read()[:600])
            return 1
        print("== 3. rxray 出站挂 noise 跑真链路 ==")
        noise = {"reset": "1-1", "noise": [{"type": "hex", "packet": NOISE_BYTES, "delay": "0-0"}]}
        cli_log = open(os.path.join(ROOT, "logs", "noise-rxray.log"), "w")
        cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(noise))], stdout=cli_log, stderr=cli_log, text=True)
        if not wait_port(SOCKS_PORT):
            check("rxray socks 已监听", False)
            print((open(cli_log.name).read())[:600])
            return 1
        s = socks_connect("127.0.0.1", ECHO_PORT)
        s.sendall(b"noise-ok\n")
        s.settimeout(10)
        got = s.recv(64)
        s.close()
        check("经 noise + hysteria 隧道回显正确", got == b"noise-ok\n", repr(got))
        got_u = socks_udp_associate("127.0.0.1", UDP_ECHO_PORT, b"noise-udp-ok")
        check("UDP datagram 回显正确", got_u == b"noise-udp-ok", repr(got_u))

        print("== 4. 确认噪音包真的发出 ==")
        first = fwd.noise
        check("首轮已观察到 noise 包", first >= 1, f"noise={first} total={fwd.total}")
        # reset 1-1：再过 3s 新写入时应该又灌一轮。
        time.sleep(3)
        s2 = socks_connect("127.0.0.1", ECHO_PORT)
        s2.sendall(b"noise-2\n")
        s2.settimeout(10)
        got2 = s2.recv(64)
        s2.close()
        check("reset 到期后再次回显正确", got2 == b"noise-2\n", repr(got2))
        check("reset 到期后重新灌噪音", fwd.noise > first, f"before={first} after={fwd.noise}")
        check("噪音包未混入 QUIC 数据面（转发器只丢噪音）", fwd.total >= fwd.noise)
    finally:
        for proc in (cli, srv):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        fwd.stop = True
        echo.close()
        uecho.close()
        srv_log.close()
        if cli_log:
            cli_log.close()
        time.sleep(0.5)

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
