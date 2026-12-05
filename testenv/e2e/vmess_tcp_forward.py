#!/usr/bin/env python3
"""9-311 vmess 入站 TCP 的 routing 出站转发（批次 294）。

官方 vmess 入站 TCP 走 `dispatcher.DispatchLink`。rxray 的 `vmess_server` 原先读完全部
chunk 自己拨号；批次 294 用一对 `duplex` 把 chunk 帧翻译成裸流后改走 `dispatch_stream`，
出站转发生效。

链路：socks(官方客户端) → 中游 vmess(39991) → 出站 vmess(39996，官方服务端) → echo(39973)。
A. 中游 rxray、出站 vless → 有回声；
B. 中游官方二进制、同配置 → 有回声（对照）。

端口：中游 vmess 39991、下游 vmess 39996、socks 39992、TCP echo 39973。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
MID_PORT, DOWN_PORT, SOCKS_PORT, ECHO_PORT = 39991, 39996, 39992, 39973

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def local_ip():
    out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "eth0"]).decode()
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1)


IP = local_ip()


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(20)

    def loop():
        while True:
            c, _ = srv.accept()

            def h(c=c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(b"echo:" + d)
                except OSError:
                    pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def server_inbound(port, tag):
    return {"protocol": "vmess", "port": port, "listen": "0.0.0.0", "tag": tag,
            "settings": {"clients": [{"id": UUID, "email": "a@b"}]}}


MID = {
    "log": {"loglevel": "warning"},
    "inbounds": [server_inbound(MID_PORT, "vin")],
    "outbounds": [
        {"protocol": "vmess", "tag": "proxy", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": DOWN_PORT,
             "users": [{"id": UUID, "security": "auto"}]}]},
         "streamSettings": {"network": "tcp"}},
        {"protocol": "freedom", "tag": "direct"},
    ],
    "routing": {"rules": [{"type": "field", "inboundTag": ["vin"], "outboundTag": "proxy"}]},
}

DOWN = {
    "log": {"loglevel": "warning"},
    "inbounds": [server_inbound(DOWN_PORT, "din")],
    "outbounds": [{"protocol": "freedom", "tag": "direct",
                   "settings": {"finalRules": [{"action": "allow"}]}}],
}

CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [{"protocol": "vmess", "settings": {"vnext": [
        {"address": "127.0.0.1", "port": MID_PORT, "users": [{"id": UUID, "security": "auto"}]}]},
        "streamSettings": {"network": "tcp"}}],
}


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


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


def trial(timeout=6):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks auth"
        s.sendall(b"\x05\x01\x00\x01" + bytes(map(int, IP.split("."))) + bytes([ECHO_PORT >> 8, ECHO_PORT & 255]))
        h = s.recv(4)
        ln = 4 if h[3] == 1 else (16 if h[3] == 4 else 0)
        if ln:
            s.recv(ln + 2)
        if h[1] != 0:
            return b"", f"rep={h!r}"
        s.sendall(b"hi")
        s.settimeout(timeout)
        try:
            return s.recv(64), ""
        except OSError as e:
            return b"", f"recv {e}"
    finally:
        s.close()


def run_case(name, mid_bin):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    for cfg, binary in ((DOWN, OFFICIAL), (MID, mid_bin), (CLI, OFFICIAL)):
        procs.append(subprocess.Popen([binary, "run", "-c", write_cfg(cfg)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(SOCKS_PORT) and wait_port(MID_PORT) and wait_port(DOWN_PORT)
    data, err = trial() if up else (b"", "port not up")
    killall()
    check(name, b"echo:" in data, f"data={data[:40]!r} {err}")


def main():
    echo = tcp_echo(ECHO_PORT)
    try:
        print("== A. 中游 rxray → vmess 出站 → 下游官方 vmess ==")
        run_case("[mid-rxray] 有回声", BIN)
        print("== B. 官方中游对照 ==")
        run_case("[mid-official] 有回声", OFFICIAL)
    finally:
        killall()
        echo.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
