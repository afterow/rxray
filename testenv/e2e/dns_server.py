#!/usr/bin/env python3
"""Tiny DNS server for the routing tests: every A query answers 127.0.0.1."""
import os, socket, struct, sys, threading, time

BIND = ("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 15353)
ANSWER = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
# 第三个参数：应答前延迟多少秒（批次 341 用来测 timeoutMs / 并行查询）。
DELAY = float(sys.argv[3]) if len(sys.argv) > 3 else 0.0
# 第四种参数走环境变量（批次 369 用来测 serveStale 的 OPTIMISTE 分支）。
TTL = int(os.environ.get("DNS_TTL", "30"))
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(BIND)

# 同一端口也监听 TCP：官方 dns 出站按来源网络拨上游，TCP 来源就拨 TCP。
# 端口被占时静默降级为 UDP-only，不影响只用 UDP 的用例。
tsock = None
try:
    tsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tsock.bind(BIND)
    tsock.listen(16)
except OSError:
    tsock = None


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def reply_bytes(data):
    off = question_end(data, 12)
    qtype, qclass = struct.unpack(">HH", data[off:off + 4])
    question = data[12:off + 4]
    # 头部：同 id、response+RD+RA、1 个 question，是 A 查询就带 1 个 answer
    answers = 1 if qtype == 1 else 0
    hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, answers, 0, 0)
    if answers:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, TTL, 4) + socket.inet_aton(ANSWER)
    else:
        ans = b""
    return hdr + question + ans


def tcp_client(c):
    try:
        while True:
            head = c.recv(2)
            if len(head) < 2:
                return
            n = struct.unpack(">H", head)[0]
            buf = b""
            while len(buf) < n:
                part = c.recv(n - len(buf))
                if not part:
                    return
                buf += part
            if DELAY:
                time.sleep(DELAY)
            r = reply_bytes(buf)
            c.sendall(struct.pack(">H", len(r)) + r)
    except OSError:
        return
    finally:
        c.close()


def tcp_loop():
    while True:
        try:
            c, _ = tsock.accept()
        except OSError:
            return
        threading.Thread(target=tcp_client, args=(c,), daemon=True).start()


if tsock is not None:
    threading.Thread(target=tcp_loop, daemon=True).start()


while True:
    data, peer = sock.recvfrom(2048)
    if len(data) < 12:
        continue
    if DELAY:
        time.sleep(DELAY)
    sock.sendto(reply_bytes(data), peer)