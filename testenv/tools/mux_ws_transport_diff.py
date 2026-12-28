#!/usr/bin/env python3
"""mux 载波跑在 ws / httpupgrade 传输上的对拍。

mux 是出站级开关，载波本身还得走 streamSettings 指定的传输。这里覆盖两种「非裸 TCP」
传输：`ws` 与 `httpupgrade`。判据：

1. 数据面：3 条顺序请求全部回显正确；
2. 服务端只看到一条到 `v1.mux.cool` 的连接（载波复用）；
3. 客户端日志与官方一致 —— 注意 `transport/internet/raw: dialing TCP to tcp:<server>`
   在非裸 TCP 传输上**不出现**（官方只有 tcp dialer 打），`tunneling request ... via`
   照常出现。

另有一个未纳入判据的观察：`xhttp` 传输上的 mux 载波**双方都不通**（三条请求都没回显），
官方客户端会多打 3 行 `proxy/vless/multiplex: failed to read metadata > io: read/write on closed pipe`，
本仓没有这几行。属罕见组合，先记在这里，未做成用例。

用法：python3 testenv/tools/mux_ws_transport_diff.py --rxray /abs/path/rxray
"""
import argparse
import os
import socket
import struct
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
CASES = [("ws", {"network": "ws", "wsSettings": {"path": "/ws"}}),
         ("httpupgrade", {"network": "httpupgrade", "httpupgradeSettings": {"path": "/hu"}}),
         ("grpc", {"network": "grpc", "grpcSettings": {"serviceName": "g"}})]
MUX = {"enabled": True, "concurrency": 8}


def server_config(case, port):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": dict(CASES[case][1]),
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": V.ALLOW_LOCAL}}],
    }


def client_config(case, cp, sp):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": cp, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless", "mux": dict(MUX),
            "settings": {"vnext": [{"address": "127.0.0.1", "port": sp,
                                    "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": dict(CASES[case][1]),
        }],
    }


def s5(port, host, dport):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", dport))
    c.recv(10)
    return c


def norm(line):
    line = re.sub(r"^\S+ \S+ ", "", line)
    line = re.sub(r"\[\w+\] ", "", line, count=1)  # 抹日志级别前缀
    line = re.sub(r"\[\d+\]", "[ID]", line)
    parts = []
    for tok in line.split():
        if ":" in tok and tok.rsplit(":", 1)[-1].isdigit():
            tok = tok.rsplit(":", 1)[0] + ":PORT"
        parts.append(tok)
    return " ".join(parts)


def run(case, server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    be = V.TcpEcho()
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    srv = V.Instance(server_bin, server_config(case, sp), tmp, "srv")
    cli = V.Instance(client_bin, client_config(case, cp, sp), tmp, "cli")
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
            c.sendall(b"w%d" % i)
            c.settimeout(4)
            want = b"echo:w%d" % i
            got = b""
            try:
                while len(got) < len(want):
                    b = c.recv(64)
                    if not b:
                        break
                    got += b
                outs.append(got)
            except OSError:
                outs.append(None)
            c.close()
        srvl = [norm(l) for l in open(srv.log_path, errors="replace").read().splitlines()
                if "v1.mux.cool" in l or "received request for tcp" in l]
        clil = sorted(norm(l) for l in open(cli.log_path, errors="replace").read().splitlines()
                      if "common/mux" in l or "tunneling request" in l or "dialing TCP" in l)
        return outs, sorted(srvl), clil
    finally:
        cli.stop()
        srv.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    ok = 0
    for idx, (name, _) in enumerate(CASES):
        base = run(idx, V.OFFICIAL, V.OFFICIAL)
        got = run(idx, V.OFFICIAL, mine)
        want = [b"echo:w0", b"echo:w1", b"echo:w2"]
        good = (base[0] == got[0] == want) and base[1] == got[1] and base[2] == got[2]
        if good:
            print(f"OK   {name} 上的 mux 载波：数据 3/3，服务端 {len(got[1])} 行、客户端 {len(got[2])} 行一致")
            ok += 1
        else:
            print(f"DIFF {name} 上的 mux 载波")
            for k, i in (("数据", 0), ("服务端", 1), ("客户端", 2)):
                if base[i] != got[i]:
                    print(f"   {k} 官方={base[i]}")
                    print(f"   {k} 本仓={got[i]}")
    print(f"TOTAL {ok}/{len(CASES)} 一致")
    return 0 if ok == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
