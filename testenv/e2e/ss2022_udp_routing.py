#!/usr/bin/env python3
"""9-251 shadowsocks-2022 入站 UDP 接入 routing（批次 235）。

官方 shadowsocks 入站的 UDP 解包后同样进 `dispatcher`：`routing` 决定 block / direct /
交给某个出站。legacy ss 已在 9-250 接上，本批补 2022（SIP022）这一支。

断言（客户端用 rxray 的 socks → ss(udp) 出站，python 走 SOCKS5 UDP associate）：
  A. 目标端口命中 `block` → 无回声；
  B. 未命中规则 → 直连回声 `echo:hi`；
  C. 判给 vless 出站（下游官方 vless 服务端）→ 回声（`Forward` 分支）；
  D. 服务端仍能正常起监听（tcp+udp 同端口）。

用法：python3 testenv/ss2022_udp_routing.py
端口：ss2022 12648、UDP echo 12649、被 block 的 12650、走出站的 12651、客户端 socks 12652、
      下游 vless 12653。
"""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CLIENT = os.path.join(ROOT, "..", "target", "debug", "rxray")

SS_PORT = 12648
UDP_ECHO = 12649
UDP_BLOCKED = 12650
UDP_VIA_OUT = 12651
SOCKS_CLIENT = 12652
DOWNSTREAM = 12653
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
# 2022 的 password 是 base64 的 16 字节 PSK（aes-128-gcm）。
PASSWORD = base64.b64encode(b"rxray-ss2022-k16").decode()
METHOD = "2022-blake3-aes-128-gcm"


def _local_ip(iface="eth0"):
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", iface]).decode()
        for tok in out.split():
            if tok.count(".") == 3 and tok[0].isdigit():
                return tok.split("/")[0]
    except Exception:
        pass
    return "127.0.0.1"


TARGET_IP = os.environ.get("SS2022_UDP_TARGET_IP") or _local_ip()
# CI / 容器的 eth0 往往也是私网，freedom 默认阻断私网目标，显式放行后再测 routing。
ECHO_ALLOW = {"finalRules": [{"action": "allow", "ip": [
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fd00::/8", "fe80::/10"]}]}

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


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((TARGET_IP, port))

    def loop():
        while True:
            try:
                d, addr = s.recvfrom(4096)
            except OSError:
                return
            try:
                s.sendto(b"echo:" + d, addr)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return s


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def read_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise OSError("eof")
        buf += d
    return buf


def socks_udp(port, target, dport, payload, wait=2.0):
    s = socket.create_connection(("127.0.0.1", port), 1.5)
    s.settimeout(wait)
    s.sendall(b"\x05\x01\x00")
    read_exact(s, 2)
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    read_exact(s, 3)
    atyp = read_exact(s, 1)[0]
    if atyp == 1:
        read_exact(s, 4)
    elif atyp == 4:
        read_exact(s, 16)
    rport = struct.unpack(">H", read_exact(s, 2))[0]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(wait)
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton(target) + struct.pack(">H", dport) + payload
    u.sendto(pkt, ("127.0.0.1", rport))
    try:
        data = u.recv(4096)
    except OSError:
        data = b""
    u.close()
    s.close()
    if not data:
        return None
    off = 4
    if data[3] == 1:
        off += 4
    elif data[3] == 4:
        off += 16
    else:
        off += 1 + data[off]
    off += 2
    return data[off:]


def start_downstream(cfg_dir):
    official = os.path.join(ROOT, "bin", "xray")
    if not os.path.exists(official):
        return False
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": DOWNSTREAM,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": ECHO_ALLOW}],
    }
    path = os.path.join(cfg_dir, "downstream.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen(
        [official, "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    procs.append(p)
    return wait_port(DOWNSTREAM)


def start_client(cfg_dir, downstream_ok):
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS_CLIENT,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": "127.0.0.1",
                            "port": SS_PORT,
                            "method": METHOD,
                            "password": PASSWORD,
                        }
                    ]
                },
            }
        ],
    }
    path = os.path.join(cfg_dir, "client.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen(
        [CLIENT, "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    procs.append(p)
    return wait_port(SOCKS_CLIENT)


def server_cfg(downstream_ok):
    outbounds = [
        {"tag": "direct", "protocol": "freedom", "settings": ECHO_ALLOW},
        {"tag": "block", "protocol": "blackhole"},
    ]
    rules = [{"type": "field", "network": "udp", "port": str(UDP_BLOCKED), "outboundTag": "block"}]
    if downstream_ok:
        outbounds.append(
            {
                "tag": "vl",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": DOWNSTREAM,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
            }
        )
        rules.append(
            {
                "type": "field",
                "network": "udp",
                "port": str(UDP_VIA_OUT),
                "outboundTag": "vl",
            }
        )
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SS_PORT,
                "protocol": "shadowsocks",
                "settings": {
                    "method": METHOD,
                    "password": PASSWORD,
                    "network": "tcp,udp",
                },
            }
        ],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def run_case(bin_path, tag, downstream_ok):
    start_procs = len(procs)
    dir_ = tempfile.mkdtemp()
    srv = os.path.join(dir_, "srv.json")
    with open(srv, "w") as f:
        json.dump(server_cfg(downstream_ok), f)
    ps = subprocess.Popen(
        [bin_path, "-c", srv], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    procs.append(ps)
    if not (wait_port(SS_PORT) and start_client(dir_, downstream_ok)):
        check(f"{tag}: 监听", False)
        return
    check(f"{tag}: 监听", True)

    got = socks_udp(SOCKS_CLIENT, TARGET_IP, UDP_BLOCKED, b"hi")
    check(f"{tag}: ss UDP 命中 block 丢包", got is None, f"got={got!r}")

    got = socks_udp(SOCKS_CLIENT, TARGET_IP, UDP_ECHO, b"hi")
    check(f"{tag}: ss UDP 直连回声", got == b"echo:hi", f"got={got!r}")

    if downstream_ok:
        got = socks_udp(SOCKS_CLIENT, TARGET_IP, UDP_VIA_OUT, b"hi", wait=3.0)
        check(f"{tag}: ss UDP 判给 vless 出站后回包", got == b"echo:hi", f"got={got!r}")

    for q in procs[start_procs:]:
        if q.poll() is None:
            q.terminate()
    for q in procs[start_procs:]:
        try:
            q.wait(5)
        except subprocess.TimeoutExpired:
            q.kill()


def main():
    echos = [udp_echo(UDP_ECHO), udp_echo(UDP_BLOCKED), udp_echo(UDP_VIA_OUT)]
    dst_ok = start_downstream(tempfile.mkdtemp())
    try:
        run_case(BIN, "target", dst_ok)
        official = os.path.join(ROOT, "bin", "xray")
        if os.path.exists(official) and os.environ.get("SKIP_OFFICIAL") != "1":
            run_case(official, "official", dst_ok)
    finally:
        for s in echos:
            s.close()
        for p in procs:
            if p.poll() is None:
                p.terminate()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
