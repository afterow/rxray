#!/usr/bin/env python3
"""Tiny DNS server for the routing tests: every A query answers 127.0.0.1."""
import os, socket, struct, sys, time

BIND = ("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 15353)
ANSWER = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
# 第三个参数：应答前延迟多少秒（批次 341 用来测 timeoutMs / 并行查询）。
DELAY = float(sys.argv[3]) if len(sys.argv) > 3 else 0.0
# 第四种参数走环境变量（批次 369 用来测 serveStale 的 OPTIMISTE 分支）。
TTL = int(os.environ.get("DNS_TTL", "30"))
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(BIND)


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


while True:
    data, peer = sock.recvfrom(2048)
    if len(data) < 12:
        continue
    off = question_end(data, 12)
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    question = data[12:off + 4]
    # header: same id, response+RD+RA, 1 question, 1 answer if A
    answers = 1 if qtype == 1 else 0
    hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, answers, 0, 0)
    if answers:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, TTL, 4) + socket.inet_aton(ANSWER)
    else:
        ans = b""
    if DELAY:
        time.sleep(DELAY)
    sock.sendto(hdr + question + ans, peer)
