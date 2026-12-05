#!/usr/bin/env python3
"""9-306 shadowsocks 入站 TCP 的 `user`(email) 路由接线（批次 289）。

官方 `routing.Context` 的 `GetUser` 来自入站账号的 email：shadowsocks 单密码形态用
`settings.email`、多用户形态用 `clients[].email`。rxray 的 ss 入站 TCP 分发走
`dispatch_stream`，批次 289 给它加了 `user` 参数后，`user` 规则在 ss TCP 上生效。

A. 规则 user:["a@b"]（= 服务端 email）→ block，无回声；
B. 规则 user:["x@y"] → 不命中，正常回声；
C/D 同 A/B，用官方二进制对照。

端口：ss 39991、socks 39992、TCP echo 39972。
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

SS_PORT, SOCKS_PORT, ECHO_PORT = 22609, 22610, 22611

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


def srv_cfg(rules):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "shadowsocks", "port": SS_PORT, "listen": "0.0.0.0",
                      "tag": "sin",
                      "settings": {"method": "aes-256-gcm", "password": "pw", "email": "a@b"}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"rules": rules},
    }


CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [{"protocol": "shadowsocks", "settings": {"servers": [
        {"address": "127.0.0.1", "port": SS_PORT, "method": "aes-256-gcm", "password": "pw"}]}}],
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


def run_case(rules, name, expect_echo, srv_bin=None):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    procs.append(subprocess.Popen([srv_bin or BIN, "run", "-c", write_cfg(srv_cfg(rules))],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    procs.append(subprocess.Popen([OFFICIAL, "run", "-c", write_cfg(CLI)],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(SOCKS_PORT) and wait_port(SS_PORT)
    data, err = trial() if up else (b"", "port not up")
    killall()
    check(name, (b"echo:" in data) == expect_echo, f"data={data[:40]!r} {err}")


def main():
    echo = tcp_echo(ECHO_PORT)
    try:
        print('== A. user:["a@b"] 命中 → block ==')
        run_case([{"type": "field", "user": ["a@b"], "outboundTag": "block"}],
                 "[ss-user-hit] 无回声", False)
        print('== B. user:["x@y"] 不命中 → direct ==')
        run_case([{"type": "field", "user": ["x@y"], "outboundTag": "block"}],
                 "[ss-user-miss] 有回声", True)
        print("== C/D. 官方服务端对照 ==")
        run_case([{"type": "field", "user": ["a@b"], "outboundTag": "block"}],
                 "[official-user-hit] 无回声", False, srv_bin=OFFICIAL)
        run_case([{"type": "field", "user": ["x@y"], "outboundTag": "block"}],
                 "[official-user-miss] 有回声", True, srv_bin=OFFICIAL)
    finally:
        killall()
        echo.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
