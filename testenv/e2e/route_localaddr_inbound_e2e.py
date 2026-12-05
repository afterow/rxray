#!/usr/bin/env python3
"""批次 350：trojan / vless / vmess 入站的 `localIP` / `localPort` 回填（routing.Context 本地地址）。

官方 `routing.Context` 的本地地址来自入站连接 `LocalAddr()`：
- TCP：已 accept 的 socket 的真实本地端点（监听 0.0.0.0 时是实际网卡地址，连 127.0.0.1 即 127.0.0.1）；
- UDP：监听 socket 的本地地址。
rxray 此前只有 socks / ss 回填，trojan / vless / vmess 传 `(None, 0)`，导致 `localIP` / `localPort`
规则永不命中。本脚本用「规则命中 block 则无回声、不命中走 freedom 则回声」来观测。

链路：官方客户端(socks 39411) → 中游入站(trojan/vless/vmess，39410) → freedom → echo(39412)。
每个场景都跑 rxray 中游与官方中游，要求两边结果一致且等于预期。

端口：中游 39410、socks 39411、echo 39412。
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
PW = "sekret"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
MID_PORT, SOCKS_PORT, ECHO_PORT = 39410, 39411, 39412
LOCAL_OTHER = "203.0.113.9"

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


def inbound(proto, port, tag):
    if proto == "trojan":
        return {"protocol": "trojan", "port": port, "listen": "0.0.0.0", "tag": tag,
                "settings": {"clients": [{"password": PW, "email": "a@b"}]}}
    if proto == "vless":
        return {"protocol": "vless", "port": port, "listen": "0.0.0.0", "tag": tag,
                "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}}
    return {"protocol": "vmess", "port": port, "listen": "0.0.0.0", "tag": tag,
            "settings": {"clients": [{"id": UUID, "alterId": 0, "email": "a@b"}]}}


def client_outbound(proto):
    if proto == "trojan":
        return {"protocol": "trojan", "settings": {"servers": [
            {"address": "127.0.0.1", "port": MID_PORT, "password": PW}]}}
    if proto == "vless":
        return {"protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": MID_PORT,
             "users": [{"id": UUID, "encryption": "none"}]}]}}
    return {"protocol": "vmess", "settings": {"vnext": [
        {"address": "127.0.0.1", "port": MID_PORT,
         "users": [{"id": UUID, "alterId": 0, "security": "auto"}]}]}}


def mid_config(proto, rule):
    routing = {"rules": []}
    if rule is not None:
        routing = {"rules": [dict(rule, type="field", inboundTag=["vin"], outboundTag="block")]}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [inbound(proto, MID_PORT, "vin")],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct",
             "settings": {"finalRules": [{"action": "allow"}]}},
            {"protocol": "blackhole", "tag": "block"},
        ],
        "routing": routing,
    }


def client_config(proto):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
        "outbounds": [client_outbound(proto)],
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


def probe(timeout=6):
    """socks 握手 → 连 echo，返回 (data, err)。"""
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks auth"
        s.sendall(b"\x05\x01\x00\x01" + bytes(map(int, IP.split("."))) +
                  bytes([ECHO_PORT >> 8, ECHO_PORT & 255]))
        h = s.recv(4)
        if len(h) < 4:
            return b"", f"short reply {h!r}"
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


def run_case(proto, mid_bin):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    cfg_mid = MID_CONFIG[proto]
    procs.append(subprocess.Popen([mid_bin, "run", "-c", write_cfg(cfg_mid)], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    procs.append(subprocess.Popen([OFFICIAL, "run", "-c", write_cfg(client_config(proto))], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(SOCKS_PORT) and wait_port(MID_PORT)
    data, err = probe() if up else (b"", "port not up")
    killall()
    return b"echo:" in data, f"data={data[:40]!r} {err}"


SCENARIOS = [
    # name, routing rule（除 type/inboundTag/outboundTag 外的字段）, 期望有回声
    ("localIP=127.0.0.1 命中 block", {"localIP": ["127.0.0.1"]}, False),
    (f"localIP={LOCAL_OTHER} 不命中 direct", {"localIP": [LOCAL_OTHER]}, True),
    (f"localIP 含网段 127.0.0.0/8 命中 block", {"localIP": ["127.0.0.0/8"]}, False),
    (f"localPort={MID_PORT} 命中 block", {"localPort": str(MID_PORT)}, False),
    ("localPort=1 不命中 direct", {"localPort": "1"}, True),
    ("localPort 区间 39400-39420 命中 block", {"localPort": "39400-39420"}, False),
    ("无 routing 规则 direct", None, True),
]

MID_CONFIG = {}
procs_lock = threading.Lock()


def main():
    echo = tcp_echo(ECHO_PORT)
    try:
        for proto in ("trojan", "vless", "vmess"):
            print(f"== {proto} 入站 ==")
            for name, rule, expect in SCENARIOS:
                MID_CONFIG[proto] = mid_config(proto, rule)
                got, detail = run_case(proto, BIN)
                check(f"[{proto}] rxray：{name} → {'回声' if expect else '无回声'}", got == expect, detail)
                off, odetail = run_case(proto, OFFICIAL)
                check(f"[{proto}] 官方：{name} → {'回声' if expect else '无回声'}", off == expect, odetail)
                check(f"[{proto}] rxray 与官方一致：{name}", got == off, f"rxray={got} official={off}")
    finally:
        killall()
        echo.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
