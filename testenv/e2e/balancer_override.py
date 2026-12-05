#!/usr/bin/env python3
"""9-313 `xray api router bo`（OverrideBalancerTarget）运行期生效（批次 297）。

官方把 override 写进 balancer 的 `override` 字段，下一次 `SelectOutbound` 直接用它，
优先于 selector/strategy。rxray 原来只在 API 侧记录（`GetBalancerInfo` 能看到），
选路不读，批次 297 补上运行期读取。

链路：socks(官方客户端) → 中游 vless(39991) → balancer b1 → p1(vless 39987 可用)
/ p2(vless 10.255.255.1:39999 不可达) → echo(39973)。

A. override → p1：请求有回声；
B. override → p2：请求无回声；
C/D 同 A/B，用官方二进制对照。

端口：中游 vless 39991、下游 vless 39987、socks 39992、api 39997、echo 39973。
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
MID_PORT, DOWN_PORT, SOCKS_PORT, API_PORT, ECHO_PORT = 39991, 39987, 39992, 39997, 39973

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
    return re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out).group(1)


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


def vless_out(port, addr="127.0.0.1", tag=None):
    o = {"protocol": "vless", "settings": {"vnext": [
        {"address": addr, "port": port, "users": [{"id": UUID, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp"}}
    if tag:
        o["tag"] = tag
    return o


MID = {
    "log": {"loglevel": "warning"},
    "api": {"tag": "api", "listen": f"127.0.0.1:{API_PORT}", "services": ["RoutingService"]},
    "inbounds": [
        {"protocol": "vless", "port": MID_PORT, "listen": "0.0.0.0", "tag": "vin",
         "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}},
        {"protocol": "dokodemo-door", "port": API_PORT + 1, "listen": "127.0.0.1", "tag": "api-in",
         "settings": {"address": "127.0.0.1", "port": API_PORT, "network": "tcp"}},
    ],
    "outbounds": [
        vless_out(DOWN_PORT, tag="p1"),
        vless_out(39999, "10.255.255.1", tag="p2"),
        {"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [{"action": "allow"}]}},
        {"protocol": "blackhole", "tag": "block"},
    ],
    "routing": {
        "rules": [
            {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
            {"type": "field", "inboundTag": ["vin"], "balancerTag": "b1"},
        ],
        "balancers": [{"tag": "b1", "selector": ["p1", "p2"]}],
    },
}

DOWN = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "vless", "port": DOWN_PORT, "listen": "0.0.0.0", "tag": "din",
                  "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}}],
    "outbounds": [{"protocol": "freedom", "tag": "direct",
                   "settings": {"finalRules": [{"action": "allow"}]}}],
}

CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [vless_out(MID_PORT)],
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
    time.sleep(1.5)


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


def trial(timeout=8):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks auth"
        s.sendall(b"\x05\x01\x00\x01" + bytes(map(int, IP.split("."))) + bytes([ECHO_PORT >> 8, ECHO_PORT & 255]))
        h = s.recv(4)
        if len(h) < 4:
            return b"", "short reply"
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


def override(cli_bin, target):
    out = subprocess.run([cli_bin, "api", "bo", "-s", f"127.0.0.1:{API_PORT}", "-b", "b1", target],
                         capture_output=True, text=True, timeout=15)
    return out.returncode, (out.stdout + out.stderr).strip()


def run_case(server_bin, name_ok, name_block):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    for cfg, binary in ((DOWN, OFFICIAL), (MID, server_bin), (CLI, OFFICIAL)):
        procs.append(subprocess.Popen([binary, "run", "-c", write_cfg(cfg)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(SOCKS_PORT) and wait_port(MID_PORT) and wait_port(DOWN_PORT) and wait_port(API_PORT)
    if not up:
        killall()
        check(name_ok, False, "port not up")
        check(name_block, False, "port not up")
        return
    rc, msg = override(OFFICIAL, "p1")
    data, err = trial()
    check(name_ok, rc == 0 and b"echo:" in data, f"rc={rc} {msg} data={data[:32]!r} {err}")
    rc, msg = override(OFFICIAL, "p2")
    data, err = trial()
    check(name_block, rc == 0 and b"echo:" not in data, f"rc={rc} {msg} data={data[:32]!r} {err}")
    killall()


def main():
    echo = tcp_echo(ECHO_PORT)
    try:
        print("== A/B. 中游 rxray：override p1 通、p2 不通 ==")
        run_case(BIN, "[rxray-override-p1] 有回声", "[rxray-override-p2] 无回声")
        print("== C/D. 官方中游对照 ==")
        run_case(OFFICIAL, "[official-override-p1] 有回声", "[official-override-p2] 无回声")
    finally:
        killall()
        echo.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
