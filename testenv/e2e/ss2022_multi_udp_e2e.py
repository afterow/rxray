#!/usr/bin/env python3
"""批次 422：shadowsocks-2022 多用户（EIH）UDP。

官方 26.11.9（`proxy/shadowsocks_2022/inbound_multi.go::processUDP` + `packet.go`）：
- 每包 16 字节头用 **master** PSK 的 AES-ECB 加密，解出 sessionID(8)+packetID(8)；后跟 16 字节 EIH
  （`DecryptUDPEIH(masterBlock, rawHeader, eih)` = `AES-dec(master, eih) ^ rawHeader`），按 pskHash 反查 user；
- body（从 32 字节起）用命中的 **user PSK** 与 sessionID 派生子密钥，nonce = `rawHeader[4:16]`；
- 会话首次包定身份（`sessionItem.User`），之后即使 EIH 缺失也按该 user 解；
- 回包头用 **user PSK** 加密、body 用 user PSK + 服务端 sessionID 派生；
- 未知身份直接丢包，**无** access 行、**无** `tunneling request`，客户端收不到回包。

rxray 原来：`ss2022_udp::serve` 只支持单用户（`open_packet(method, psk, …)`），多用户配置下每包都解不开。

# E2E_PORTS: 22901-22949
"""
import base64
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

MASTER = base64.b64encode(bytes(range(32))).decode()
U1 = base64.b64encode(bytes(range(32, 64))).decode()
U2 = base64.b64encode(bytes(range(64, 96))).decode()
UNKNOWN = base64.b64encode(bytes(range(96, 128))).decode()
METHOD = "2022-blake3-aes-256-gcm"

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
    for p in range(start, start + 60):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(4096)
            s.sendto(b"ECHO:" + d, a)
        except (OSError, TimeoutError):
            continue
    s.close()


def srv_cfg(port, single=False):
    body = {"method": METHOD, "password": MASTER, "network": "udp"}
    if not single:
        body["clients"] = [{"password": U1, "email": "u1@example.com"},
                           {"password": U2, "email": "u2@example.com"}]
    return {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": port,
                          "protocol": "shadowsocks", "settings": body}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def cli_cfg(sport, ss_port, key):
    return {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport, "protocol": "socks",
                          "settings": {"udp": True}}],
            "outbounds": [{"tag": "ss", "protocol": "shadowsocks",
                           "settings": {"servers": [{"address": "127.0.0.1", "port": ss_port,
                                                     "method": METHOD, "password": key}]}}]}


def socks_udp_once(sport, echo):
    """SOCKS5 UDP ASSOCIATE 发一个 datagram，返回去掉 UDP 头的载荷。"""
    try:
        s = socket.create_connection(("127.0.0.1", sport), timeout=5)
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = s.recv(10)
        if len(rep) < 10:
            s.close()
            return b""
        relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(4)
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo)
        u.sendto(hdr + b"ping", relay)
        try:
            data, _ = u.recvfrom(65535)
        except OSError:
            data = b""
        u.close()
        s.close()
        return data[10:] if len(data) >= 10 else data
    except OSError:
        return b""


def run(which, case, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    ss_port = free_port(22901)
    sport = free_port(22921)
    d = tempfile.mkdtemp()
    json.dump(srv_cfg(ss_port, single=(case == "single")), open(os.path.join(d, "s.json"), "w"))
    keys = {"ok1": MASTER + ":" + U1,
            "ok2": MASTER + ":" + U2,
            "unknown": MASTER + ":" + UNKNOWN,
            "single": MASTER}
    json.dump(cli_cfg(sport, ss_port, keys[case]), open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    time.sleep(1.6)
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.2)
    got = socks_udp_once(sport, echo)
    time.sleep(0.6)
    p2.terminate()
    p1.terminate()
    try:
        p1.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p1.kill()
    return got, lines


def main():
    stop = threading.Event()
    echo = free_port(22941)
    threading.Thread(target=udp_echo, args=(echo, stop), daemon=True).start()

    for which in ("official", "rxray"):
        print(f"== {which}")
        # 第一个客户端用户：EIH 反查 u1 → body/回包都用 u1 的 PSK
        got, lines = run(which, "ok1", echo)
        check(f"{which} ok1 回包", got == b"ECHO:ping", repr(got))
        # 第二个客户端用户：同一条链路上必须按 EIH 选中 u2（若错选 u1，body 解不开、无回包）
        got, lines = run(which, "ok2", echo)
        check(f"{which} ok2 回包", got == b"ECHO:ping", repr(got))
        # 未知身份：静默丢包
        got, lines = run(which, "unknown", echo)
        check(f"{which} unknown 无回包", got == b"", repr(got))
        # 单用户形态（无 clients）：头用自身 PSK 加密、无 EIH
        got, lines = run(which, "single", echo)
        check(f"{which} single 回包", got == b"ECHO:ping", repr(got))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
