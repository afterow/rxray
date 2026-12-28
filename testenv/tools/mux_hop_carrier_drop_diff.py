#!/usr/bin/env python3
"""socks / http 出站开 mux 后，载波被掐断时的收尾日志对拍。

拓扑：本仓（或被对比的一侧）同时扮演「客户端」与「上游」，两份进程：
  客户端：socks 入站 → socks|http 出站（`mux` 开）→ 上游
  上游：  socks 入站（本脚本用官方 xray 起，两侧共用同一份上游配置）
先顺序开 3 条子流（3 个 socks 长连到同一个 TCP echo 后端、都保持不关），再停掉上游，
观察客户端日志：

  3 条 `proxy/vless/multiplex: dispatching request to tcp:<backend>`
  3 条 `proxy/vless/multiplex: failed to fetch all input > read tcp <inbound_local>-><client>: use of closed
        network connection`（读本地入站连接被打断）
  1 条 `proxy/vless/multiplex: failed to handler mux client connection > proxy/socks|proxy/http:
        connection ends > write tcp <carrier_local>-><upstream>: write: broken pipe`

用法：python3 testenv/tools/mux_hop_carrier_drop_diff.py --rxray /abs/path/rxray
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

SUBS = 3
MUX = {"enabled": True, "concurrency": 8}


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
    line = re.sub(r"\bwritev\b", "write", line)
    return line


def upstream_config(port):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": True, "auth": "noauth"},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": V.ALLOW_LOCAL}}],
    }


def client_config(kind, socks_port, upstream_port):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True, "auth": "noauth"},
            }
        ],
        "outbounds": [
            {
                "protocol": kind,
                "settings": {"servers": [{"address": "127.0.0.1", "port": upstream_port}]},
                "mux": dict(MUX),
            }
        ],
    }


CASES = ["socks", "http"]


def run(kind, server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    be = V.TcpEcho()
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv = V.Instance(server_bin, upstream_config(sp), tmp, "srv")
    cli = V.Instance(client_bin, client_config(kind, cp, sp), tmp, "cli")
    cons = []
    try:
        end = time.time() + 8
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        echos = []
        for i in range(SUBS):
            c = s5(cp, "127.0.0.1", be.port)
            c.sendall(b"p%d" % i)
            c.settimeout(3)
            cons.append(c)
        for i, c in enumerate(cons):
            buf = b""
            try:
                want = len(b"echo:p%d" % i)
                while len(buf) < want:
                    chunk = c.recv(64)
                    if not chunk:
                        break
                    buf += chunk
            except OSError:
                pass
            echos.append(buf)
        time.sleep(0.5)
        srv.stop()
        time.sleep(1.5)
        lines = [
            norm(raw.split("] ", 1)[-1])
            for raw in open(cli.log_path, errors="replace").read().splitlines()
            if "mux" in raw
        ]
        return echos, sorted(lines)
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
    total = ok = 0
    for kind in CASES:
        total += 1
        base_echo, base = run(kind, V.OFFICIAL, V.OFFICIAL)
        got_echo, got = run(kind, V.OFFICIAL, mine)
        print(f"[{kind}] 官方：回显 {base_echo}，mux 行 {len(base)} 条")
        print(f"[{kind}] 本仓：回显 {got_echo}，mux 行 {len(got)} 条")
        if base == got and base_echo == got_echo:
            ok += 1
            print(f"[{kind}] OK   载波断开后的收尾日志与数据面一致")
            continue
        print(f"[{kind}] DIFF")
        for l in base:
            if l not in got:
                print("   仅官方:", l)
        for l in got:
            if l not in base:
                print("   仅本仓:", l)
        if base_echo != got_echo:
            print("   回显不同：", base_echo, got_echo)
    print(f"TOTAL {ok}/{total} 一致")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
