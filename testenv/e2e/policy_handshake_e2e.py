#!/usr/bin/env python3
"""`policy.levels.0.handshake` 真的会掐掉「连上但不发字节」的入站连接。

官方 26.11.9 的行为（实测）：vless / trojan / http / shadowsocks 四个入站在读请求头
之前都设了 `Handshake` 读 deadline，`handshake: 1` 时 1.0s 就把空闲连接关掉；socks
入站不受影响（官方 socks 服务端没这道 deadline），一直挂着。

另外用 `levels.0.handshake: 60` + `levels.1.handshake: 1` + 用户 `level: 1` 验证过：
官方仍然是 60s 才断 —— 握手发生在认证之前、拿不到用户 level，用的是 level 0。

所以 rxray 这边同样只按 level 0 卡这四个协议，socks 与官方一样不卡。

# E2E_PORTS: 23261-23289
"""
import json
import os
import select
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

VLESS_ID = "b831381d-6324-4d53-ad4f-8cda48b30811"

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def inbound(port, proto):
    inb = {"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": proto}
    if proto == "vless":
        inb["settings"] = {"clients": [{"id": VLESS_ID}], "decryption": "none"}
    elif proto == "trojan":
        inb["settings"] = {"clients": [{"password": "pw"}]}
    elif proto == "shadowsocks":
        inb["settings"] = {"method": "aes-128-gcm", "password": "pw", "network": "tcp"}
    elif proto == "socks":
        inb["settings"] = {"auth": "noauth", "udp": False}
    else:
        inb["settings"] = {}
    return inb


def idle_for(port, patch, limit=4.0):
    """连上后不发任何字节，返回连接被服务端关闭的时刻（秒）；挂满 limit 返回 None。"""
    s = socket.socket()
    s.connect(("127.0.0.1", port))
    t0 = time.time()
    try:
        while time.time() - t0 < limit:
            r, _, _ = select.select([s], [], [], 0.1)
            if r:
                if s.recv(1) == b"":
                    return round(time.time() - t0, 2)
                # 服务端主动发数据（不该发生），继续等
        return None
    finally:
        s.close()


def run(binary, proto, policy):
    port = free_port()
    d = tempfile.mkdtemp(prefix="policy-hs-")
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [inbound(port, proto)],
        "outbounds": [{"protocol": "freedom"}],
    }
    if policy:
        cfg["policy"] = policy
    json.dump(cfg, open(os.path.join(d, "c.json"), "w"))
    p = subprocess.Popen(
        [binary, "run", "-c", os.path.join(d, "c.json")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    time.sleep(1.5)
    try:
        return idle_for(port, policy)
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()


HANDSHAKE_1 = {"levels": {"0": {"handshake": 1}}}
FAST = ("vless", "trojan", "shadowsocks", "http")

def main():
    for proto in FAST + ("socks",):
        ref = run(OFFICIAL, proto, HANDSHAKE_1)
        mine = run(RXRAY, proto, HANDSHAKE_1)
        if proto in FAST:
            check(f"{proto}: 官方 handshake=1 时 1s 左右断开",
                  ref is not None and ref <= 3.0, f"official={ref}")
            check(f"{proto}: rxray 同样 1s 左右断开",
                  mine is not None and mine <= 3.0, f"rxray={mine}")
        else:
            check(f"{proto}: 官方不受 handshake 影响（4s 仍挂着）", ref is None, f"official={ref}")
            check(f"{proto}: rxray 与官方一致（4s 仍挂着）", mine is None, f"rxray={mine}")
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
