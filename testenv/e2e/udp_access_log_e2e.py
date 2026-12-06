#!/usr/bin/env python3
"""批次 417：vless / vmess / trojan 入站 UDP 的访问日志。

官方 26.11.9 实测（`proxy/trojan/server.go::requestDone`、`common/mux/server.go::handleStatusNew`
+ `app/dispatcher`）：
- vless / vmess 的 UDP 由客户端 mux（xudp）承载，服务端先打
  `[Info] [<id>] common/mux: received request for udp:<host>:<port>`，
  再由 dispatcher 打 `from tcp:<peer> accepted udp:<host>:<port> [<inTag> >> <outTag>]`。
- trojan 原生 UDP 不打 `received request`，而是**每个包**先 access accepted（同上格式），
  再 `[Info] [<id>] proxy/trojan: tunnelling request to udp:<host>:<port>`。
- Detour 的 out tag 是 dispatcher 实际选中的出站（默认出站 = 配置首个 outbound，这里是 `f`），
  不是写死的 `direct`。

rxray 原来：mux 子流 access 写死 `direct`、vmess 的 in_tag 为空、无 `received request for udp`
行；trojan UDP 打了错误的 `received request for udp` 且完全没有 access 行。

# E2E_PORTS: 22321-22359
"""
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UU = "11111111-1111-1111-1111-111111111111"
PW = "tj-pass"
UDP_ECHO = 22326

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


def free_port(start):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not ready")


def udp_echo(port, stop):
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind(("127.0.0.1", port))
    sk.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = sk.recvfrom(4096)
            sk.sendto(b"ECHO:" + d, a)
        except (OSError, TimeoutError):
            continue
    sk.close()


def udp_roundtrip(cport):
    s = socket.create_connection(("127.0.0.1", cport), timeout=6)
    s.settimeout(6)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(10)
    relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(4)
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", UDP_ECHO)
    u.sendto(hdr + b"PING", relay)
    try:
        data, _ = u.recvfrom(65535)
    except OSError:
        data = b""
    u.close()
    s.close()
    return data


def configs(proto, sport, cport):
    if proto == "vless":
        inbound = {"tag": "vless-in", "listen": "127.0.0.1", "port": sport, "protocol": "vless",
                   "settings": {"clients": [{"id": UU}], "decryption": "none"}}
        out = {"tag": "ob", "protocol": "vless",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "encryption": "none"}]}]},
               "streamSettings": {"network": "tcp"}}
    elif proto == "vmess":
        inbound = {"tag": "vmess-in", "listen": "127.0.0.1", "port": sport, "protocol": "vmess",
                   "settings": {"clients": [{"id": UU, "alterId": 0}]}}
        out = {"tag": "ob", "protocol": "vmess",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "alterId": 0, "security": "auto"}]}]},
               "streamSettings": {"network": "tcp"}}
    else:
        inbound = {"tag": "trojan-in", "listen": "127.0.0.1", "port": sport, "protocol": "trojan",
                   "settings": {"clients": [{"password": PW}]}}
        out = {"tag": "ob", "protocol": "trojan",
               "settings": {"servers": [{"address": "127.0.0.1", "port": sport, "password": PW}]},
               "streamSettings": {"network": "tcp"}}
    s = {"log": {"loglevel": "debug", "access": "", "error": ""},
         "inbounds": [inbound],
         "outbounds": [{"tag": "f", "protocol": "freedom",
                        "settings": {"finalRules": [{"action": "allow"}]}}]}
    c = {"log": {"loglevel": "warning", "access": "none", "error": ""},
         "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                       "settings": {"udp": True, "auth": "noauth"}}],
         "outbounds": [out]}
    return s, c


def run(which, proto):
    srv = OFFICIAL if which == "official" else RXRAY
    sport = free_port(22321)
    cport = free_port(22331)
    s_cfg, c_cfg = configs(proto, sport, cport)
    import tempfile
    d = tempfile.mkdtemp()
    json.dump(s_cfg, open(os.path.join(d, "s.json"), "w"))
    json.dump(c_cfg, open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([srv, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    wait_port(sport)
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env)
    wait_port(cport)
    got = b""
    try:
        got = udp_roundtrip(cport)
    except OSError:
        got = b""
    time.sleep(1.6)
    p2.terminate()
    p1.terminate()
    try:
        p1.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p1.kill()
    return got, lines


def main():
    stop = threading.Event()
    threading.Thread(target=udp_echo, args=(UDP_ECHO, stop), daemon=True).start()
    dst = f"udp:127.0.0.1:{UDP_ECHO}"

    for proto in ("vless", "vmess", "trojan"):
        o, ol = run("official", proto)
        r, rl = run("rxray", proto)
        tag = f"[{proto}-in >> f]"
        check(f"{proto}: 官方 UDP 回包", b"ECHO:PING" in o, o)
        check(f"{proto}: rxray UDP 回包", b"ECHO:PING" in r, r)
        check(f"{proto}: 官方 accepted 行", any("accepted " + dst in l and tag in l for l in ol),
              [l for l in ol if "accepted " in l])
        check(f"{proto}: rxray accepted 行", any("accepted " + dst in l and tag in l for l in rl),
              [l for l in rl if "accepted " in l])
        check(f"{proto}: access 行的 From 带 tcp:",
              any(re.search(r"from tcp:127\.0\.0\.1:\d+ accepted " + re.escape(dst), l) for l in rl),
              [l for l in rl if "accepted " in l])
        if proto == "trojan":
            tun = f"proxy/trojan: tunnelling request to {dst}"
            check("trojan: 官方 tunnelling 行", any(tun in l for l in ol), ol[-6:])
            check("trojan: rxray tunnelling 行", any(tun in l for l in rl), rl[-6:])
            check("trojan: 官方不打 received request for udp",
                  not any("received request for udp:" in l for l in ol), ol[-6:])
            check("trojan: rxray 不打 received request for udp",
                  not any("received request for udp:" in l for l in rl), rl[-6:])
            check("trojan: rxray 无 tunnelling 之外的包级重复",
                  sum(1 for l in rl if "tunnelling request to" in l) >= 1, rl[-6:])
        else:
            recv = f"common/mux: received request for {dst}"
            check(f"{proto}: 官方 received request for udp", any(recv in l for l in ol), ol[-8:])
            check(f"{proto}: rxray received request for udp", any(recv in l for l in rl), rl[-8:])
            check(f"{proto}: 官方不走 trojan tunnelling", not any("tunnelling request" in l for l in ol), ol[-6:])
            check(f"{proto}: rxray 不走 trojan tunnelling", not any("tunnelling request" in l for l in rl), rl[-6:])
        # 只发了一个 UDP 包：access 行应当只有一行（官方每包一行、子流每 New 一行）
        check(f"{proto}: rxray access 只一行",
              sum(1 for l in rl if "accepted " + dst in l) == 1, [l for l in rl if "accepted " in l])

    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
