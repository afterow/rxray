#!/usr/bin/env python3
"""mux 载波被掐断后，客户端残留子流的收尾日志对拍。

场景：vless 出站开 mux，先顺序开 3 条子流（3 个 socks 长连到同一个 TCP 后端，都保持
不关），再直接把服务端进程停掉，让载波 socket 断掉。随后观察客户端日志。

官方行为：每条存活的子流各打一行
  common/mux: failed to fetch all input > read tcp <local>-><sub_local>: use of closed network connection
另外载波写失败时官方还打一行
  common/mux: failed to handler mux client connection > <pkg>: connection ends > <pkg>:
  failed to transfer request payload > write tcp <local>-><carrier_peer>: write: broken pipe

这一行需要载波 socket 的本端地址：裸 TCP 载波能取到，本仓在 vless 的 mux 载波拨号后把
(local, peer) 传给 worker，写失败时补打；TLS / ws 等被封装的传输取不到地址，不打
（这条用例就是裸 TCP，两侧都该有）。

用法：python3 testenv/tools/mux_carrier_drop_diff.py --rxray /abs/path/rxray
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
import xudp_diff as XU  # noqa: E402

SUBS = 3
MUX = {"enabled": True, "concurrency": 8}
KNOWN = "failed to handler mux client connection"


def s5(port, host, dport):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", dport))
    c.recv(10)
    return c


def norm(line):
    line = re.sub(r"\[\d+\]", "[ID]", line)
    line = re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+", r"\1:PORT", line)
    return line


def run(server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    be = V.TcpEcho()
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv = V.Instance(server_bin, XU.server_config(sp), tmp, "srv")
    cli = V.Instance(client_bin, XU.client_config(cp, sp, dict(MUX)), tmp, "cli")
    cons = []
    try:
        end = time.time() + 8
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        for i in range(SUBS):
            c = s5(cp, "127.0.0.1", be.port)
            c.sendall(b"p%d" % i)
            c.settimeout(3)
            cons.append(c)
        for c in cons:
            try:
                c.recv(64)
            except OSError:
                pass
        time.sleep(0.5)
        srv.stop()
        time.sleep(1.5)
        keep, known = [], []
        for raw in open(cli.log_path, errors="replace").read().splitlines():
            body = raw.split("] ", 1)[-1] if "] " in raw else raw
            if "mux" not in body:
                continue
            if KNOWN in body:
                known.append(norm(body))
                continue
            keep.append(norm(body))
        return sorted(keep), sorted(known)
    finally:
        for c in cons:
            try:
                c.close()
            except OSError:
                pass
        cli.stop()
        srv.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    base, base_known = run(V.OFFICIAL, V.OFFICIAL)
    got, got_known = run(V.OFFICIAL, mine)
    print(f"官方：子流行 {len(base)} 条，载波收尾行 {len(base_known)} 条")
    print(f"本仓：子流行 {len(got)} 条，载波收尾行 {len(got_known)} 条")
    if base == got and base_known == got_known:
        print("OK   载波断开后残留子流的收尾日志一致（含载波写失败那一行）")
        code = 0
    else:
        print("DIFF 载波断开后收尾日志不一致")
        only_b = [l for l in base if l not in got]
        only_g = [l for l in got if l not in base]
        for l in only_b:
            print("   仅官方:", l)
        for l in only_g:
            print("   仅本仓:", l)
        code = 1
    if base_known != got_known:
        print("DIFF 载波写失败那一行不一致")
        for l in base_known:
            if l not in got_known:
                print("   仅官方:", l)
        for l in got_known:
            if l not in base_known:
                print("   仅本仓:", l)
        print(f"NOTE 已知差异行数不同（官方 {base_known} / 本仓 {got_known}）：{KNOWN} 未实现")
    return code


if __name__ == "__main__":
    sys.exit(main())
