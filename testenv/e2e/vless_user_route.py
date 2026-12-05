#!/usr/bin/env python3
"""9-307 vless 入站 TCP 的 `user`(email) 路由判定（批次 290）。

官方 vless 入站 TCP 也把 `routing.Context`（`GetSourceIPs`/`GetUser`）交给规则。
rxray 原先在 `handle_request` 里直接拨号，规则完全不生效；批次 290 在拨号前加
`route_with(.., "tcp", tag, &RouteMeta{source,user})` 的 `block` 判定。

A. user:["a@b"]（= clients[].email）→ block，无回声；
B. user:["x@y"] → 不命中，正常回声；
C/D 同 A/B，用官方二进制对照。

端口：vless 39985、socks 39986、TCP echo 39976（避开 `trojan_user_route` 的 39981/39982/39972，两个用例并行时不再抢端口）。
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
VLESS_PORT, SOCKS_PORT, ECHO_PORT = 39985, 39986, 39976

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
        "inbounds": [{"protocol": "vless", "port": VLESS_PORT, "listen": "0.0.0.0", "tag": "vin",
                      "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"rules": rules},
    }


CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [{"protocol": "vless", "settings": {"vnext": [
        {"address": "127.0.0.1", "port": VLESS_PORT, "users": [{"id": UUID, "encryption": "none"}]}]},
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


def run_case(rules, name, expect_echo, srv_bin=None):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    procs.append(subprocess.Popen([srv_bin or BIN, "run", "-c", write_cfg(srv_cfg(rules))],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    procs.append(subprocess.Popen([OFFICIAL, "run", "-c", write_cfg(CLI)],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(SOCKS_PORT) and wait_port(VLESS_PORT)
    data, err = trial() if up else (b"", "port not up")
    killall()
    check(name, (b"echo:" in data) == expect_echo, f"data={data[:40]!r} {err}")


def main():
    echo = tcp_echo(ECHO_PORT)
    try:
        print('== A. user:["a@b"] 命中 → block ==')
        run_case([{"type": "field", "user": ["a@b"], "outboundTag": "block"}],
                 "[vless-user-hit] 无回声", False)
        print('== B. user:["x@y"] 不命中 → direct ==')
        run_case([{"type": "field", "user": ["x@y"], "outboundTag": "block"}],
                 "[vless-user-miss] 有回声", True)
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
