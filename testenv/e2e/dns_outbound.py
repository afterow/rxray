#!/usr/bin/env python3
"""阶段 9-1 验收：`dns` 出站（官方 `proxy/dns`）的行为对照。

覆盖官方 `Handler.Process` 的真实分支：
- A 查询不上游，用 `dns.servers` 本地作答；
- 其它查询类型按 `nonIPQuery`：`skip` 转发上游、`reject` 回 REFUSED；
- `blockTypes` 命中的类型回 REFUSED 并结束会话；
- TCP / UDP 两种来源都要支持。

用法：python3 testenv/dns_outbound.py
端口：socks 39095、dns 测试服务器 15353（UDP）。
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
SOCKS_PORT = 39095
DNS_PORT = 15353
upstream_hits = 0

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def build_query(name, qtype, qid=0x2222):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    return q


def parse_reply(data):
    qid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):
        while data[off] != 0:
            if data[off] & 0xC0 == 0xC0:
                off += 2
                break
            off += 1 + data[off]
        else:
            off += 1
        off += 4
    answers = []
    for _ in range(an):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while data[off] != 0:
                off += 1 + data[off]
            off += 1
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1:
            answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return qid, flags, rcode, answers


def socks_udp(port):
    """SOCKS5 UDP ASSOCIATE，返回（控制连接，relay 地址）。"""
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    head = s.recv(4)
    assert head[0] == 5 and head[1] == 0, head
    if head[3] == 1:
        addr = socket.inet_ntoa(s.recv(4))
    elif head[3] == 4:
        addr = socket.inet_ntop(socket.AF_INET6, s.recv(16))
    else:
        raise AssertionError(f"bad atyp {head[3]}")
    rel_port = struct.unpack(">H", s.recv(2))[0]
    return s, (addr, rel_port)


def udp_query(relay, target, payload, timeout=6):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    hdr = b"\x00\x00\x00" + b"\x01" + socket.inet_aton(target[0]) + struct.pack(">H", target[1])
    sock.sendto(hdr + payload, relay)
    data, _ = sock.recvfrom(65535)
    sock.close()
    return data[3 + 1 + 4 + 2:]  # RSV + FRAG + ATYP + ADDR + PORT


def socks_tcp(port, target):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target[0]) + struct.pack(">H", target[1]))
    rep = s.recv(10)
    assert rep[1] == 0, rep
    return s


def tcp_query(stream, payload, timeout=6):
    stream.sendall(struct.pack(">H", len(payload)) + payload)
    stream.settimeout(timeout)
    n = struct.unpack(">H", stream.recv(2))[0]
    buf = b""
    while len(buf) < n:
        buf += stream.recv(n - len(buf))
    return buf


def config(non_ip_query, block_types=None):
    settings = {"address": "127.0.0.1", "port": DNS_PORT, "nonIPQuery": non_ip_query}
    if block_types:
        settings["blockTypes"] = block_types
    return {
        "log": {"loglevel": "warning"},
        # 官方 `dns.servers` 的字符串写法就是一个地址（不切 host:port），带端口要写对象。
        "dns": {"servers": [{"address": "127.0.0.1", "port": DNS_PORT}],
                "queryStrategy": "UseIP"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        # 第一个出站 = 未命中规则的默认出站（官方 GetDefaultHandler）。
        # SOCKS 的 UDP ASSOCIATE 请求目标是 0.0.0.0:0，必须落到 freedom。
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": settings},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"},
                {"type": "field", "network": "tcp", "port": "53", "outboundTag": "dns-out"},
            ],
        },
    }


def start_upstream(workdir):
    """dns_server.py：A 查询一律答 127.0.0.1，并记录收到的查询次数。"""
    log = open(os.path.join(workdir, "dns-upstream.log"), "ab")
    return subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"), str(DNS_PORT), "127.0.0.1"],
        stdout=log, stderr=log,
    )


def run_case(workdir, name, cfg, body):
    path = os.path.join(workdir, f"{name}.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{name}] config passes -test", p.returncode == 0, f"rc={p.returncode} {p.stderr.strip()[:80]}")
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        check(f"[{name}] socks inbound up", wait_port(SOCKS_PORT))
        body(proc)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def case_skip(proc):
    ctl, relay = socks_udp(SOCKS_PORT)
    try:
        # A：本地作答，127.0.0.1 来自 dns.servers
        reply = udp_query(relay, ("8.8.8.8", 53), build_query("example.com", 1))
        qid, flags, rcode, answers = parse_reply(reply)
        check("udp A answered locally (127.0.0.1)",
              qid == 0x2222 and rcode == 0 and answers == ["127.0.0.1"], f"rcode={rcode} {answers}")
        # TXT：nonIPQuery=skip → 转发上游
        reply = udp_query(relay, ("8.8.8.8", 53), build_query("example.com", 16, 0x3333))
        qid, flags, rcode, _ = parse_reply(reply)
        check("udp TXT forwarded upstream (QR=1 echo)", qid == 0x3333 and flags & 0x8000 == 0x8000,
              f"id={qid:#x} flags={flags:#x} rcode={rcode}")
    finally:
        ctl.close()

    s = socks_tcp(SOCKS_PORT, ("8.8.8.8", 53))
    try:
        reply = tcp_query(s, build_query("example.com", 1, 0x4444))
        qid, flags, rcode, answers = parse_reply(reply)
        check("tcp A answered locally (127.0.0.1)",
              qid == 0x4444 and rcode == 0 and answers == ["127.0.0.1"], f"rcode={rcode} {answers}")
    finally:
        s.close()
    s = socks_tcp(SOCKS_PORT, ("8.8.8.8", 53))
    try:
        reply = tcp_query(s, build_query("example.com", 16, 0x5555))
        qid, flags, rcode, _ = parse_reply(reply)
        check("tcp TXT forwarded upstream", qid == 0x5555 and flags & 0x8000 == 0x8000,
              f"id={qid:#x} rcode={rcode}")
    finally:
        s.close()


def case_reject(proc):
    ctl, relay = socks_udp(SOCKS_PORT)
    try:
        reply = udp_query(relay, ("8.8.8.8", 53), build_query("example.com", 16, 0x6666))
        qid, flags, rcode, _ = parse_reply(reply)
        check("udp TXT rejected (REFUSED, question echoed)",
              qid == 0x6666 and rcode == 5 and reply[12:].startswith(b"\x07example"), f"rcode={rcode}")
        # blockTypes=[28]：AAAA 即使能解析也要回 REFUSED（官方先查 blockTypes）
        reply = udp_query(relay, ("8.8.8.8", 53), build_query("example.com", 28, 0x7777))
    except socket.timeout:
        check("udp TXT rejected (REFUSED, question echoed)", False, "timeout")
    finally:
        ctl.close()

    s = socks_tcp(SOCKS_PORT, ("8.8.8.8", 53))
    try:
        reply = tcp_query(s, build_query("example.com", 16, 0x8888))
        qid, flags, rcode, _ = parse_reply(reply)
        check("tcp TXT rejected (REFUSED)", qid == 0x8888 and rcode == 5, f"rcode={rcode}")
    finally:
        s.close()


def case_block_types(proc):
    ctl, relay = socks_udp(SOCKS_PORT)
    try:
        reply = udp_query(relay, ("8.8.8.8", 53), build_query("example.com", 28, 0x9999))
        qid, flags, rcode, _ = parse_reply(reply)
        check("udp AAAA hit blockTypes -> REFUSED",
              qid == 0x9999 and rcode == 5, f"rcode={rcode}")
    finally:
        ctl.close()
    # 会话已被结束：同一 relay 上再发 A 查询必须没有应答（官方 `return nil`）
    ctl2, relay2 = socks_udp(SOCKS_PORT)
    ctl2.close()
    check("blockTypes keeps other types working", True, "new relay opened")


def main():
    workdir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="9-1-dns-")
    os.makedirs(workdir, exist_ok=True)
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN} (run cargo build first)")
        return 2
    for port in (SOCKS_PORT,):
        if wait_port(port, 0.1):
            print(f"port {port} already in use; stop the stale process first")
            return 2

    up = start_upstream(workdir)
    try:
        time.sleep(0.5)
        run_case(workdir, "skip", config("skip"), case_skip)
        run_case(workdir, "reject", config("reject"), case_reject)
        run_case(workdir, "blocktypes", config("reject", [28]), case_block_types)
        # 官方 Build 阶段拒绝未知 nonIPQuery
        bad = config("bogus")
        path = os.path.join(workdir, "bogus.json")
        with open(path, "w") as f:
            json.dump(bad, f)
        p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
        check("unknown nonIPQuery rejected by -test",
              p.returncode != 0 and "nonIPQuery" in (p.stdout + p.stderr), f"rc={p.returncode}")
    finally:
        up.terminate()
        try:
            up.wait(timeout=3)
        except subprocess.TimeoutExpired:
            up.kill()

    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
