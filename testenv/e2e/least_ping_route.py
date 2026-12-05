#!/usr/bin/env python3
"""9-312 observatory + balancer `leastPing`（批次 296）。

官方 `strategyLeastPing` 取 observatory 探测到的成员时延最小值。rxray 用 TCP
connect 时延近似 ping，启动后立刻观测一轮，`leastPing` 据此择小。

链路：socks(官方客户端) → 中游 vless(39991) → balancer(leastPing) →
p1(vless 39987 可用) / p2(vless 10.255.255.1:39999 不可达) → echo(39973)。

可用的 p1 时延毫秒级，p2 直接超时（记为 u32::MAX），所以 5 次请求应全部走 p1。
A. 中游 rxray；B. 中游官方二进制（对照）。

端口：中游 vless 39991、下游 vless 39987、socks 39992、TCP echo 39973。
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
MID_PORT, DOWN_PORT, SOCKS_PORT, ECHO_PORT = 39991, 39987, 39992, 39973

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


def vless_out(port, addr="127.0.0.1"):
    return {"protocol": "vless", "settings": {"vnext": [
        {"address": addr, "port": port, "users": [{"id": UUID, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp"}}


MID = {
    "log": {"loglevel": "warning"},
    "observatory": {"subjectSelector": ["p1", "p2"], "probeURL": "http://127.0.0.1:1/",
                    "probeInterval": "2s"},
    "inbounds": [{"protocol": "vless", "port": MID_PORT, "listen": "0.0.0.0", "tag": "vin",
                  "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}}],
    "outbounds": [
        dict(vless_out(DOWN_PORT), tag="p1"),
        dict(vless_out(39999, "10.255.255.1"), tag="p2"),
        {"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [{"action": "allow"}]}},
    ],
    "routing": {
        "balancers": [{"tag": "b1", "selector": ["p1", "p2"], "strategy": {"type": "leastPing"}}],
        "rules": [{"type": "field", "inboundTag": ["vin"], "balancerTag": "b1"}],
    },
}

DOWN = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "vless", "port": DOWN_PORT, "listen": "0.0.0.0", "tag": "din",
                  "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}}],
    "outbounds": [{"protocol": "freedom", "tag": "direct",
                   "settings": {"finalRules": [{"action": "allow"}]}}],
    "routing": {"rules": [{"type": "field", "inboundTag": ["din"], "outboundTag": "direct"}]},
}

CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [dict(vless_out(MID_PORT))],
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


def run_case(name, mid_bin, mid_cfg=None):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    for cfg, binary in ((DOWN, OFFICIAL), (mid_cfg or MID, mid_bin), (CLI, OFFICIAL)):
        procs.append(subprocess.Popen([binary, "run", "-c", write_cfg(cfg)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(SOCKS_PORT) and wait_port(MID_PORT) and wait_port(DOWN_PORT)
    # 首轮观测在启动时立刻跑，p2 会等 2s 超时；留足时间让 leastPing 拿到数据。
    time.sleep(3)
    hits = 0
    detail = ""
    if up:
        for _ in range(5):
            data, err = trial()
            if b"echo:" in data:
                hits += 1
            else:
                detail = f"data={data[:32]!r} {err}"
    else:
        detail = "port not up"
    killall()
    check(name, hits == 5, f"hits={hits}/5 {detail}")


def swapped_mid():
    """把可用/不可达对调：p1 不可达、p2 可用。若 leastPing 真按 RTT 选，5 次仍全通。"""
    c = json.loads(json.dumps(MID))
    c["outbounds"][0] = dict(vless_out(39999, "10.255.255.1"), tag="p1")
    c["outbounds"][1] = dict(vless_out(DOWN_PORT), tag="p2")
    return c


def main():
    echo = tcp_echo(ECHO_PORT)
    try:
        print("== A. 中游 rxray + leastPing ==")
        run_case("[mid-rxray] 5 次全走可用成员", BIN)
        print("== B. 官方中游对照 ==")
        run_case("[mid-official] 5 次全走可用成员", OFFICIAL)
        print("== C. 可用性对调（验证确实按时延选，而不是固定选第一个）==")
        run_case("[mid-rxray-swapped] 5 次全走可用成员", BIN, swapped_mid())
    finally:
        killall()
        echo.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
