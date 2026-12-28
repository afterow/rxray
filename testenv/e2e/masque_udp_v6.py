#!/usr/bin/env python3
"""masque 出站 UDP 到 IPv6 目标（h3 隧道）：客户端要把 v6 的 UDP 包封装成 IPv6+UDP 送进隧道，
回程再按 dport 投回本机 UDP 会话。走一遍 v6 的构造与解析（build/parse_ipv6_udp）。

改前：每条 UDP datagram 都新建一个本机 socket、只等第一个回包 5s，然后 socket 丢弃；
对端在稍后补发的第二个回包就永远收不到（DNS 重试、QUIC 握手、游戏心跳都会踩到）。
改后：按 (源 IP, 目的 IP, 源端口, 目的端口) 建会话，一条 socket 持续读回包，
空闲 60s 才退出；同一五元组后续 datagram 复用同一条 socket，对端多个回包都能回隧道。

用例：
  1. socks UDP associate 发 1 个 datagram 到 echo（echo 先回 "pong#1"，200ms 后再回 "pong#2"）；
  2. 两个回包都要收到（证明会话一直活着、第二个回包没被丢）；
  3. 再发 1 个 datagram（复用同一会话），仍能收到第一个回包。
"""

import json
import os
import socket
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _ipv6_required import check as _ipv6_required; _ipv6_required()
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
MPORT = 12598
SOCKS = 12599
ECHO = 12600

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


def socks_udp_associate(port):
    ctl = socket.create_connection(("127.0.0.1", port), timeout=10)
    ctl.sendall(b"\x05\x01\x00")
    if ctl.recv(2) != b"\x05\x00":
        return None, None
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = ctl.recv(10)
    if len(rep) < 10 or rep[1] != 0:
        return None, None
    relay = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(5)
    return ctl, (udp, relay)


def main():
    d = tempfile.mkdtemp()
    sp = os.path.join(d, "server.json")
    cp = os.path.join(d, "client.json")
    json.dump({
        "log": {"loglevel": "info"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/24", "fd00::1/64"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {"network": "masque", "security": "tls",
                               "tlsSettings": {"alpn": ["h3"],
                                               "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                               "masqueSettings": {}},
        }],
        "outbounds": [{"protocol": "freedom"}],
    }, open(sp, "w"))
    json.dump({
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}],
    }, open(cp, "w"))

    # echo：每条请求回两包，间隔 200ms
    es = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    es.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    es.bind(("::1", ECHO))

    def echo_loop():
        while True:
            try:
                data, addr = es.recvfrom(65535)
            except OSError:
                return
            es.sendto(b"pong#1:" + data, addr)
            time.sleep(0.2)
            es.sendto(b"pong#2:" + data, addr)

    threading.Thread(target=echo_loop, daemon=True).start()

    slog = open(os.path.join(d, "server.log"), "w")
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=slog, stderr=subprocess.STDOUT)
    clog = open(os.path.join(d, "client.log"), "w")
    cli = None
    ctl = None
    udp = None
    try:
        cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=clog, stderr=subprocess.STDOUT)
        if not wait_port(SOCKS):
            check("socks listen", False)
            return 1
        # h3 入站只听 UDP，等 socks 起来再补一点时间给 QUIC 握手。
        time.sleep(1.5)
        ctl, (udp, relay) = socks_udp_associate(SOCKS)
        check("socks UDP associate 成功", ctl is not None and udp is not None)
        if udp is None:
            return 1
        # socks5 UDP 头：RSV(2)+FRAG(1)+ATYP(1)+DST
        # ATYP=4（IPv6 目标）：::1
        hdr = b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + ECHO.to_bytes(2, "big")
        udp.sendto(hdr + b"ping-a", relay)
        got = []
        end = time.time() + 5
        while time.time() < end and len(got) < 2:
            try:
                data, _ = udp.recvfrom(65535)
            except socket.timeout:
                break
            got.append(data)
        payloads = [g[g.find(b"pong"):] for g in got if b"pong" in g]
        check("v6 目标收到第 1 个回包", any(p.startswith(b"pong#1") for p in payloads), f"{payloads}")
        check("v6 目标 200ms 后补发的第 2 个回包也收到", any(p.startswith(b"pong#2") for p in payloads), f"{payloads}")
        # 复用会话再发一包
        udp.sendto(hdr + b"ping-b", relay)
        second = []
        end = time.time() + 5
        while time.time() < end and not second:
            try:
                data, _ = udp.recvfrom(65535)
            except socket.timeout:
                break
            if b"pong" in data:
                second.append(data)
        check("v6 目标会话复用后再次请求成功", bool(second), "没有回包")
    finally:
        if udp:
            udp.close()
        if ctl:
            ctl.close()
        if cli:
            cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        es.close()
        clog.close()
        slog.close()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
