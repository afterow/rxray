#!/usr/bin/env python3
"""mux 子流的大流量与分帧边界对拍（四种出站）。

mux 子流是字节流，但底层要按帧切：帧体上限附近的长度最容易暴露切分差异。
每条用例各自独立子流，经 socks 入站 → <协议> 出站（mux 开启）到 `TcpEcho`，
校验客户端收到的回显与后端完全一致（后端会加 `echo:` 前缀）。

覆盖：vless / vmess / ss / trojan 四种出站 × 1MB 与 8192 字节两种长度。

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
import vmess_tcp_interop as VT  # noqa: E402
import xudp_diff as XU  # noqa: E402
import ss_tcp_interop as ST  # noqa: E402
import trojan_tcp_interop as TT  # noqa: E402

MUX = {"enabled": True, "concurrency": 8}
CASES = [(p, n, ln) for p in ("vless", "vmess", "ss", "trojan")
         for n, ln in (("1MB", 1024 * 1024), ("8192 字节", 8192))]


def configs(case, tmp, sp, cp):
    if case == "vless":
        return XU.server_config(sp), XU.client_config(cp, sp, dict(MUX))
    if case == "vmess":
        crt, key = V.make_cert(tmp)
        c = {"final_rules": V.ALLOW_LOCAL, "mux": dict(MUX)}
        return VT.server_config(c, sp, crt, key), VT.client_config(c, cp, sp, crt)
    if case == "ss":
        c = {"final_rules": V.ALLOW_LOCAL, "method": "aes-256-gcm",
             "password": "ss-a256", "mux": dict(MUX)}
        return ST.server_config(c, sp), ST.client_config(c, cp, sp)
    crt, key = V.make_cert(tmp)
    c = {"final_rules": V.ALLOW_LOCAL, "mux": dict(MUX)}
    return TT.server_config(c, sp, crt, key), TT.client_config(c, cp, sp, crt)


def s5(port, host, dport):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", dport))
    c.recv(10)
    return c


def payload(n):
    return (bytes(range(256)) * (n // 256 + 1))[:n]


def ready(cp, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", cp), 1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def run(server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    be = V.TcpEcho()
    out = []
    srv = cli = None
    try:
        for case, name, n in CASES:
            sp, cp = V.free_port(), V.free_port()
            while cp == sp:
                cp = V.free_port()
            sc, cc = configs(case, tmp, sp, cp)
            sc["log"]["loglevel"] = "info"
            cc["log"]["loglevel"] = "info"
            srv = V.Instance(server_bin, sc, tempfile.mkdtemp(dir=tmp), "srv")
            cli = V.Instance(client_bin, cc, tempfile.mkdtemp(dir=tmp), "cli")
            try:
                if not ready(cp):
                    out.append((case, name, -1, False))
                    continue
                c = s5(cp, "127.0.0.1", be.port)
                c.settimeout(25)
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
                out.append((case, name, len(got), got == b"echo:" + data))
            finally:
                cli.stop()
                srv.stop()
    finally:
        if cli:
            cli.stop()
        if srv:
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
    for (case, name, blen, bok), (_, _, glen, gok) in zip(base, got):
        if bok and gok and blen == glen:
            print(f"OK   {case} {name}：回显完整（{glen} 字节）")
            ok += 1
        else:
            print(f"DIFF {case} {name}：官方 ok={bok}/{blen} 本仓 ok={gok}/{glen}")
    print(f"TOTAL {ok}/{len(CASES)} 一致")
    return 0 if ok == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
