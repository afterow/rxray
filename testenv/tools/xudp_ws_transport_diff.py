#!/usr/bin/env python3
"""xudp（UDP over mux）跑在 ws / httpupgrade / grpc 传输上的对拍。

前面两个维度分别覆盖了「mux 载波跑在非裸 TCP 传输上」（TCP 子流）与「xudp 载波」
（裸 TCP）。这里把两者交叉：UDP 数据报经 `v1.mux.cool:9527` 载波，而载波自己跑在
ws / httpupgrade / grpc 上。

判据：单个 UDP 目标回显正确，且客户端 mux 相关日志与官方逐行一致（抹掉
session id 与端口）。服务端侧只数到 `v1.mux.cool` 的连接条数（应为 1）。

用法：python3 testenv/tools/xudp_ws_transport_diff.py --rxray /abs/path/rxray
"""
import argparse
import os
import re
import socket
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402
import mux_ws_transport_diff as MW  # noqa: E402
import udp_data_diff as DD  # noqa: E402

MUX = {"enabled": True, "concurrency": 8, "xudpConcurrency": 8}
TRANSPORTS = MW.CASES


def client_config(case, cp, sp):
    cfg = MW.client_config(case, cp, sp)
    cfg["inbounds"][0]["settings"]["udp"] = True
    cfg["outbounds"][0]["mux"] = dict(MUX)
    return cfg


def s5_assoc(port):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
    rep = c.recv(10)
    return c, (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])


def pkt(host, port, payload):
    return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port) + payload


def norm(line):
    line = re.sub(r"^\S+ \S+ ", "", line)
    line = re.sub(r"\[\w+\] ", "", line, count=1)
    line = re.sub(r"\[\d+\]", "[ID]", line)
    line = re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+", r"\1:PORT", line)
    return line


def probe(idx, server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    echos = [DD.UdpEcho()]
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv = V.Instance(server_bin, MW.server_config(idx, sp), tmp, "srv")
    cli = V.Instance(client_bin, client_config(idx, cp, sp), tmp, "cli")
    try:
        end = time.time() + 10
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        c, relay = s5_assoc(cp)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        outs = []
        for i, e in enumerate(echos):
            want = b"echo:u%d" % i
            u.sendto(pkt("127.0.0.1", e.port, b"u%d" % i), relay)
            u.settimeout(4)
            try:
                d, _ = u.recvfrom(2048)
                outs.append(d[10:] == want)
            except OSError:
                outs.append(False)
        c.close()
        cli_lines = sorted(norm(l) for l in open(cli.log_path, errors="replace").read().splitlines()
                           if "common/mux" in l or "tunneling request" in l)
        carriers = sum(1 for l in open(srv.log_path, errors="replace").read().splitlines()
                       if "v1.mux.cool" in l and "received request" in l)
        return outs, cli_lines, carriers
    finally:
        cli.stop()
        srv.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    ok = 0
    for idx, (name, _) in enumerate(TRANSPORTS):
        base = probe(idx, V.OFFICIAL, V.OFFICIAL)
        got = probe(idx, V.OFFICIAL, mine)
        if base == got and got[0] == [True]:
            print(f"OK   {name} 上的 xudp：1/1 回显、载波 {got[2]} 条、客户端 {len(got[1])} 行日志一致")
            ok += 1
        else:
            print(f"DIFF {name} 上的 xudp")
            for k, i in (("数据", 0), ("客户端", 1), ("载波", 2)):
                if base[i] != got[i]:
                    print(f"   {k} 官方={base[i]}")
                    print(f"   {k} 本仓={got[i]}")
    print(f"TOTAL {ok}/{len(TRANSPORTS)} 一致")
    return 0 if ok == len(TRANSPORTS) else 1


if __name__ == "__main__":
    sys.exit(main())
