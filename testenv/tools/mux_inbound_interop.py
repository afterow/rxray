#!/usr/bin/env python3
"""mux 入站侧互操作：官方 xray 当客户端，本仓当服务端。

前面所有 mux 工具都是「本仓当客户端」压出站载波。这里反过来：服务端入站要能接住
官方客户端的 mux 载波（`v1.mux.cool:9527`），并在其上开多条子流转发到真实目标。

拓扑：官方 xray（socks 入站，出站开 mux）→ <被测服务端>:<协议入站> → TcpEcho。
判据：3 条顺序请求都回显正确，且「官方服务端 / 本仓服务端」两种配置下客户端观测一致。

覆盖：vless / vmess / ss / trojan 四种入站。

用法：python3 testenv/tools/mux_inbound_interop.py --rxray /abs/path/rxray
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
import vmess_tcp_interop as VT  # noqa: E402
import xudp_diff as XU  # noqa: E402
import ss_tcp_interop as ST  # noqa: E402
import trojan_tcp_interop as TT  # noqa: E402

MUX = {"enabled": True, "concurrency": 8}
CASES = ["vless", "vmess", "ss", "trojan", "vless-udp"]


def configs(case, tmp, sp, cp):
    """返回 (服务端配置, 官方客户端配置)。客户端一律官方二进制 + mux 开启。"""
    if case == "vless-udp":
        srv = XU.server_config(sp)
        cli = XU.client_config(cp, sp, dict(MUX))
        cli["inbounds"][0]["settings"]["udp"] = True
        srv["log"]["loglevel"] = "info"
        cli["log"]["loglevel"] = "info"
        return srv, cli
    if case == "vless":
        srv = XU.server_config(sp)
        cli = XU.client_config(cp, sp, dict(MUX))
    elif case == "vmess":
        crt, key = V.make_cert(tmp)
        c = {"final_rules": V.ALLOW_LOCAL, "mux": dict(MUX)}
        srv = VT.server_config(c, sp, crt, key)
        cli = VT.client_config(c, cp, sp, crt)
    elif case == "ss":
        c = {"final_rules": V.ALLOW_LOCAL, "method": "aes-256-gcm",
             "password": "ss-a256", "mux": dict(MUX)}
        srv = ST.server_config(c, sp)
        cli = ST.client_config(c, cp, sp)
    else:
        crt, key = V.make_cert(tmp)
        c = {"final_rules": V.ALLOW_LOCAL, "mux": dict(MUX)}
        srv = TT.server_config(c, sp, crt, key)
        cli = TT.client_config(c, cp, sp, crt)
    srv["log"]["loglevel"] = "info"
    cli["log"]["loglevel"] = "info"
    return srv, cli


def s5(port, host, dport):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", dport))
    c.recv(10)
    return c


def run_udp(case, server_bin, tmp):
    """socks UDP ASSOCIATE → 官方客户端 xudp 载波 → 被测入站 → UdpEcho。"""
    import udp_data_diff as DD
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv_cfg, cli_cfg = configs(case, tmp, sp, cp)
    echo = DD.UdpEcho()
    srv = V.Instance(server_bin, srv_cfg, tempfile.mkdtemp(dir=tmp), "srv")
    cli = V.Instance(V.OFFICIAL, cli_cfg, tempfile.mkdtemp(dir=tmp), "cli")
    try:
        end = time.time() + 10
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        c = socket.create_connection(("127.0.0.1", cp), 4)
        c.sendall(b"\x05\x01\x00")
        c.recv(2)
        c.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
        rep = c.recv(10)
        relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        p = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo.port)
        u.sendto(p + b"z1", relay)
        u.settimeout(4)
        ok = False
        try:
            d, _ = u.recvfrom(2048)
            ok = d[10:] == b"echo:z1"
        except OSError:
            pass
        c.close()
        udp_new = sum(1 for l in open(srv.log_path, errors="replace").read().splitlines()
                      if "received request for udp:" in l)
        return [ok], udp_new
    finally:
        cli.stop()
        srv.stop()


def run(case, server_bin, tmp):
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv_cfg, cli_cfg = configs(case, tmp, sp, cp)
    be = V.TcpEcho()
    srv = V.Instance(server_bin, srv_cfg, tempfile.mkdtemp(dir=tmp), "srv")
    cli = V.Instance(V.OFFICIAL, cli_cfg, tempfile.mkdtemp(dir=tmp), "cli")
    try:
        end = time.time() + 10
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        outs = []
        for i in range(3):
            c = s5(cp, "127.0.0.1", be.port)
            c.sendall(b"in%d" % i)
            c.settimeout(4)
            want = b"echo:in%d" % i
            got = b""
            try:
                while len(got) < len(want):
                    b = c.recv(64)
                    if not b:
                        break
                    got += b
            except OSError:
                pass
            outs.append(got)
            c.close()
        srv_lines = sum(1 for l in open(srv.log_path, errors="replace").read().splitlines()
                        if "received request for tcp:" in l)
        return outs, srv_lines
    finally:
        cli.stop()
        srv.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    tmp = tempfile.mkdtemp()
    ok = 0
    want = [b"echo:in0", b"echo:in1", b"echo:in2"]
    for case in CASES:
        if case.endswith("-udp"):
            base = run_udp(case, V.OFFICIAL, tmp)
            got = run_udp(case, mine, tmp)
            if got[0] == [True] and base == got:
                print(f"OK   {case} 入站接官方 xudp：回显正确，服务端 multiplex received request {got[1]} 条")
                ok += 1
            else:
                print(f"DIFF {case} 入站接官方 xudp：本仓={got} 官方={base}")
            continue
        base = run(case, V.OFFICIAL, tmp)
        got = run(case, mine, tmp)
        if got[0] == want and base[0] == want and base[1] == got[1]:
            print(f"OK   {case} 入站接官方 mux 客户端：3/3 回显，服务端子流请求 {got[1]} 条")
            ok += 1
        else:
            print(f"DIFF {case} 入站接官方 mux 客户端：数据={got[0]} 官方数据={base[0]} "
                  f"子流请求 官方 {base[1]} / 本仓 {got[1]}")
    print(f"TOTAL {ok}/{len(CASES)} 一致")
    return 0 if ok == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
