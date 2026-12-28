#!/usr/bin/env python3
"""mux 子流的大流量与分帧边界对拍。

mux 子流是字节流，但底层要按帧切：官方 smux 的帧体上限与 mux.cool 的 v2 头都会影响
切分。这里用三条用例压边界：
  1MB        —— 一整块 1MB 数据单次写入；
  8191/8192/8193 —— 跨帧体上限的三种长度，各自独立子流。

判据：客户端收到的回显字节与后端完全一致（后端 `TcpEcho` 会在前面加 `echo:`），
且两侧一致。不做耗时比较。

用法：python3 testenv/tools/mux_large_stream_diff.py --rxray /abs/path/rxray
"""
import argparse
import os
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402
import xudp_diff as XU  # noqa: E402

MUX = {"enabled": True, "concurrency": 8}
CASES = [
    ("1MB 单包", 1024 * 1024),
    ("8191 字节", 8191),
    ("8192 字节", 8192),
    ("8193 字节", 8193),
]


def s5(port, host, dport):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", dport))
    c.recv(10)
    return c


def payload(n):
    return (bytes(range(256)) * (n // 256 + 1))[:n]


def run(server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    be = V.TcpEcho()
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv = V.Instance(server_bin, XU.server_config(sp), tmp, "srv")
    cli = V.Instance(client_bin, XU.client_config(cp, sp, dict(MUX)), tmp, "cli")
    out = []
    try:
        end = time.time() + 8
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        for name, n in CASES:
            c = s5(cp, "127.0.0.1", be.port)
            c.settimeout(20)
            data = payload(n)
            th = threading.Thread(target=lambda: c.sendall(data))
            th.start()
            got = b""
            want = len(data) + 5
            while len(got) < want:
                b = c.recv(262144)
                if not b:
                    break
                got += b
            th.join()
            c.close()
            out.append((name, got == b"echo:" + data, len(got)))
    finally:
        cli.stop()
        srv.stop()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    base = run(V.OFFICIAL, V.OFFICIAL)
    got = run(V.OFFICIAL, mine)
    ok = 0
    for (name, bok, blen), (_, gok, glen) in zip(base, got):
        if bok and gok and blen == glen:
            print(f"OK   {name}：回显完整（{glen} 字节）")
            ok += 1
        else:
            print(f"DIFF {name}：官方 ok={bok}/{blen} 本仓 ok={gok}/{glen}")
    print(f"TOTAL {ok}/{len(CASES)} 一致")
    return 0 if ok == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
