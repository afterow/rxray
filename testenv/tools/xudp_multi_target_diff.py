#!/usr/bin/env python3
"""xudp 同一 socks 关联下多目标的并发对拍。

场景：socks 入站开 UDP ASSOCIATE，然后依次向 N 个不同的 UDP 目标各发一个数据报
（都走同一条 vless 出站 + mux + `xudpConcurrency`），检查回显。

判据（数据面）：N 个目标全部收到正确回显。

已知差异（登记，不判失败）：
  官方服务端只对**首个目标**打 `proxy/vless/multiplex: received request for udp:<目标>` 与
  `proxy/vless/multiplex: XUDP new [...]`，后续目标复用同一 XUDP 会话（数据报自带头，目标在包里），
  不再打 `received request` / `XUDP hit`。本仓按 (host, port) 拆子流，于是每个目标各一条
  `received request for udp:`，以及 `XUDP new` 之后的若干 `XUDP hit`。
  端到端行为等价（N 个目标全通），但子流/target 计数不同。脚本把两侧条数单列出来。

用法：python3 testenv/tools/xudp_multi_target_diff.py --rxray /abs/path/rxray
"""
import argparse
import os
import socket
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402
import xudp_diff as XU  # noqa: E402
import udp_data_diff as DD  # noqa: E402

TARGETS = 5
MUX = {"enabled": True, "concurrency": 8, "xudpConcurrency": 8}


def s5_assoc(port):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
    rep = c.recv(10)
    return c, (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])


def pkt(host, port, payload):
    return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port) + payload


def run(server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    echos = [DD.UdpEcho() for _ in range(TARGETS)]
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv = V.Instance(server_bin, XU.server_config(sp), tmp, "srv")
    cli = V.Instance(client_bin, XU.client_config(cp, sp, dict(MUX)), tmp, "cli")
    try:
        end = time.time() + 8
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        c, relay = s5_assoc(cp)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ok = []
        for i, e in enumerate(echos):
            want = b"echo:m%d" % i
            u.sendto(pkt("127.0.0.1", e.port, b"m%d" % i), relay)
            u.settimeout(3)
            try:
                d, _ = u.recvfrom(2048)
                ok.append(d[10:] == want)
            except OSError:
                ok.append(False)
        c.close()
        time.sleep(0.5)
        lines = [
            l.split("] ", 1)[-1]
            for l in open(srv.log_path, errors="replace").read().splitlines()
            if "received request for udp" in l or "XUDP" in l
        ]
        recv = sum(1 for l in lines if "received request for udp" in l)
        new = sum(1 for l in lines if "XUDP new" in l)
        hit = sum(1 for l in lines if "XUDP hit" in l)
        return sum(ok), recv, new, hit
    finally:
        cli.stop()
        srv.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    b = run(V.OFFICIAL, V.OFFICIAL)
    g = run(V.OFFICIAL, mine)
    print(f"官方：{b[0]}/{TARGETS} 回显，服务端 received={b[1]} new={b[2]} hit={b[3]}")
    print(f"本仓：{g[0]}/{TARGETS} 回显，服务端 received={g[1]} new={g[2]} hit={g[3]}")
    if b[0] == g[0] == TARGETS:
        print("OK   数据面一致（全部目标回显正确）")
        code = 0
    else:
        print("DIFF 数据面不一致")
        code = 1
    if (b[1], b[2], b[3]) != (g[1], g[2], g[3]):
        print("NOTE 已知差异：官方首目标一条会话多目标复用，本仓按 (host, port) 拆子流")
    return code


if __name__ == "__main__":
    sys.exit(main())
