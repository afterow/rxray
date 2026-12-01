#!/usr/bin/env python3
"""批次 343 验收：`dns.clientIp` / `servers[].clientIp` 的 EDNS0 Client Subnet。

官方 `genEDNS0Options`（`app/dns/dnscommon.go`）：客户端 IP 非空时，查询报文尾部挂一条
OPT（UDP 载荷 1350、TTL `e0 00 80 00`），里面只放 ECS：IPv4 family=1 前缀 24（3 字节
地址）、IPv6 family=2 前缀 96（12 字节地址）；为空时完全不带 OPT（ARCOUNT=0）。
`servers[].clientIp` 覆盖顶层 `dns.clientIp`；`::ffff:1.2.3.4` 会被归一成 IPv4。

用法：python3 testenv/dns_clientip_e2e.py [binary]
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_outbound as base  # noqa: E402

ROOT = base.ROOT
BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 39110
DNS_PORT = 15374

ECS_V4 = "00 00 29 05 46 e0 00 80 00 00 0b 00 08 00 07 00 01 18 00 01 02 03"
ECS_V6 = ("00 00 29 05 46 e0 00 80 00 00 14 00 08 00 10 00 02 60 00 "
          "20 01 0d b8 12 34 56 78 00 00 00 00")
ECS_SERVER = "00 00 29 05 46 e0 00 80 00 00 0b 00 08 00 07 00 01 18 00 09 09 09"
ECS_V4IN6 = "00 00 29 05 46 e0 00 80 00 00 0b 00 08 00 07 00 01 18 00 01 02 03"

results = []
seen = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def serve():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", DNS_PORT))
    while True:
        data, peer = sock.recvfrom(2048)
        seen.append(data)
        off = question_end(data, 12)
        question = data[12:off + 4]
        hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
        sock.sendto(hdr + question + ans, peer)


def config(dns):
    dns = dict(dns)
    dns.setdefault("servers", [{"address": "127.0.0.1", "port": DNS_PORT}])
    return {
        "log": {"loglevel": "warning"},
        "dns": dns,
        "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "dns-out", "protocol": "dns",
                       "settings": {"address": "127.0.0.1", "port": DNS_PORT},
                       "streamSettings": {"sockopt": {"dialerProxy": "direct"}}}],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "network": "udp", "port": "53",
                               "outboundTag": "dns-out"}]},
    }


def ask():
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        return base.udp_query(relay, ("8.8.8.8", 53), base.build_query("a.example.com", 1, 0x4444), timeout=6)
    finally:
        ctl.close()


def tail(rep):
    """报文尾部（问题段之后的 OPT 部分），空格分隔的小写 hex。"""
    off = question_end(rep, 12) + 4
    return rep[off:].hex(" ")


def run_case(workdir, name, dns, expect_tail, expect_answer=True):
    seen.clear()
    path = os.path.join(workdir, f"{name}.json")
    with open(path, "w") as f:
        json.dump(config(dns), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{name}] -test 通过", p.returncode == 0, f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:100]}")
    if p.returncode != 0:
        return
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        check(f"[{name}] socks 起监听", base.wait_port(SOCKS_PORT))
        try:
            rep = ask()
            ok = True
        except Exception as e:  # noqa: BLE001
            rep, ok = b"", False
            check(f"[{name}] 收到应答", False, repr(e))
        if ok:
            _qid, _flags, rcode, answers = base.parse_reply(rep)
            check(f"[{name}] 应答 127.0.0.1", answers == ["127.0.0.1"] and rcode == 0,
                  f"rcode={rcode} answers={answers}")
        time.sleep(0.3)
        got = tail(seen[-1]) if seen else "<没收到查询>"
        check(f"[{name}] 上游查询尾段", got == expect_tail, got)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_reject(workdir, name, dns, expect):
    path = os.path.join(workdir, f"{name}.json")
    with open(path, "w") as f:
        json.dump(config(dns), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    out = (p.stdout + p.stderr).strip()
    check(f"[{name}] 启动被拒 rc=23", p.returncode == 23, f"rc={p.returncode}")
    check(f"[{name}] 错误文案", expect in out, out.splitlines()[-1][:160] if out else "")


def main():
    threading.Thread(target=serve, daemon=True).start()
    time.sleep(0.3)
    workdir = tempfile.mkdtemp(prefix="dns-clientip-")
    print(f"== rxray: {BIN}")

    run_case(workdir, "v4", {"clientIp": "1.2.3.4"}, ECS_V4)
    run_case(workdir, "v6", {"clientIp": "2001:db8:1234:5678::1"}, ECS_V6)
    run_case(workdir, "server-override", {"clientIp": "1.2.3.4",
                                          "servers": [{"address": "127.0.0.1", "port": DNS_PORT,
                                                       "clientIp": "9.9.9.9"}]}, ECS_SERVER)
    run_case(workdir, "off", {}, "")
    run_case(workdir, "v4-in-v6", {"clientIp": "::ffff:1.2.3.4"}, ECS_V4IN6)

    run_reject(workdir, "bad-top", {"clientIp": "abc"},
               "infra/conf: failed to build DNS configuration > infra/conf: not an IP address:abc")
    run_reject(workdir, "bad-top-upper", {"clientIP": "abc"},
               "infra/conf: failed to build DNS configuration > infra/conf: not an IP address:abc")
    run_reject(workdir, "bad-server",
               {"servers": [{"address": "127.0.0.1", "port": DNS_PORT, "clientIp": "abc"}]},
               "infra/conf: failed to build DNS configuration > infra/conf: failed to build nameserver"
               " > infra/conf: not an IP address:abc")

    ok = sum(1 for _n, o, _d in results if o)
    print(f"\nRESULT ok={ok} fail={len(results) - ok}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
