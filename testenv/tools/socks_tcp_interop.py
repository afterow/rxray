#!/usr/bin/env python3
"""socks 出站/入站 TCP 互操作对拍（官方服务端+本仓客户端 / 本仓服务端+官方客户端）。

socks 出站本身没有协议头以外的封装，这里重点覆盖 mux：官方把 dispatcher 包在
`common/mux.Server` 里，客户端开 mux 时第一件事就是 CONNECT `v1.mux.cool:9527`，
入站必须把它当 mux 载波而不是普通目标地址。

用法：
    python3 testenv/tools/socks_tcp_interop.py --rxray target/debug/rxray [-k 关键字]
"""

import argparse
import os
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402


def server_config(case, port):
    proto = case.get("proto", "socks")
    settings = {"udp": False} if proto == "socks" else {}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": proto,
                "settings": settings,
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def client_config(case, socks_port, server_port):
    proto = case.get("client_proto", case.get("proto", "socks"))
    outbound = {
        "protocol": proto,
        "settings": {
            "servers": [
                {
                    "address": "127.0.0.1",
                    "port": server_port,
                    "user": case.get("user", ""),
                    "pass": case.get("pass", ""),
                }
            ]
        },
    }
    if case.get("mux"):
        outbound["mux"] = {"enabled": True, "concurrency": 8}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [outbound],
    }


def probe_roundtrip(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def probe_domain(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "localhost", backend.port)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def probe_mux(port, backend, silent, case):
    """同一 mux carrier 上顺序开三条子流，验证复用而不是每条新建隧道。"""
    datas = []
    for i in range(3):
        up, data, err = V.probe_socks(
            port, "127.0.0.1", backend.port, delay_ok=8.0 if i == 0 else 4.0
        )
        if not up:
            return {"up": False, "round": i, "err": err}
        datas.append(data)
    return {"up": True, "data": datas}


def probe_200k(port, backend, silent, case):
    payload = b"s" * 200_000
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        s.sendall(b"\x05\x01\x00")
        if V.recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + backend.port.to_bytes(2, "big")
        )
        rep = V.recv_exact(s, 10, 8.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
        s.sendall(payload)
        got = b""
        s.settimeout(12)
        while len(got) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
        return {"up": True, "len": len(got)}
    finally:
        s.close()


def probe_half_close(port, backend, silent, case):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        s.sendall(b"\x05\x01\x00")
        if V.recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + backend.port.to_bytes(2, "big")
        )
        rep = V.recv_exact(s, 10, 8.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
        s.sendall(b"tail")
        s.shutdown(socket.SHUT_WR)
        s.settimeout(6)
        got = b""
        while True:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            got += chunk
        return {"up": True, "data": got}
    finally:
        s.close()


def build_cases():
    allow = V.ALLOW_LOCAL
    return [
        {"name": "回环", "final_rules": allow, "probe": probe_roundtrip},
        {"name": "域名目标", "final_rules": allow, "probe": probe_domain},
        {"name": "200KB 下行", "final_rules": allow, "probe": probe_200k},
        {"name": "客户端半关", "final_rules": allow, "probe": probe_half_close},
        {
            "name": "mux 回环",
            "final_rules": allow,
            "probe": probe_mux,
            "mux": True,
        },
        {
            "name": "http 入站 mux 回环",
            "final_rules": allow,
            "probe": probe_mux,
            "mux": True,
            "proto": "http",
        },
        {
            "name": "mixed 入站 mux 回环",
            "final_rules": allow,
            "probe": probe_mux,
            "mux": True,
            "proto": "mixed",
            # mixed 只是入站协议，客户端仍用 socks 出站。
            "client_proto": "socks",
        },
        {
            "name": "mixed 入站 + http 出站 mux 回环",
            "final_rules": allow,
            "probe": probe_mux,
            "mux": True,
            "proto": "mixed",
            "client_proto": "http",
        },
        {
            "name": "socks 入站 + http 出站 mux 回环",
            "final_rules": allow,
            "probe": probe_mux,
            "mux": True,
            "proto": "socks",
            "client_proto": "http",
        },
    ]


def run_direction(server_bin, client_bin, case, tmp, tag):
    workdir = tempfile.mkdtemp(dir=tmp)
    backend = V.TcpEcho()
    server_port = V.free_port()
    while True:
        socks_port = V.free_port()
        if socks_port != server_port:
            break
    srv = V.Instance(server_bin, server_config(case, server_port), workdir, "srv")
    cli = V.Instance(client_bin, client_config(case, socks_port, server_port), workdir, "cli")
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        res = case["probe"](socks_port, backend, False, case)
        return res, srv.log_path, cli.log_path
    finally:
        cli.stop()
        srv.stop()
        backend.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", "--filter", default=None)
    args = ap.parse_args()
    rxray = os.path.abspath(args.rxray)
    if not os.access(V.OFFICIAL, os.X_OK):
        print(f"缺少官方二进制：{V.OFFICIAL}")
        return 2
    cases = [c for c in build_cases() if not args.filter or args.filter in c["name"]]
    tmp = tempfile.mkdtemp()
    bad = 0
    for case in cases:
        a, a_srv, a_cli = run_direction(V.OFFICIAL, rxray, case, tmp, "os")
        b, b_srv, b_cli = run_direction(rxray, V.OFFICIAL, case, tmp, "so")
        if a == b:
            print(f"OK   {case['name']} {a}")
        else:
            bad += 1
            print(f"DIFF {case['name']}")
            print(f"  --- 官方服务端 + 本仓客户端 {a}")
            print(f"  +++ 本仓服务端 + 官方客户端 {b}")
            for p in (a_srv, a_cli, b_srv, b_cli):
                print(f"  log {p}")
    print(f"TOTAL {len(cases) - bad}/{len(cases)} 一致")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
