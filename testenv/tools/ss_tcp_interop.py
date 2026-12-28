#!/usr/bin/env python3
"""shadowsocks（传统 AEAD）入站 TCP 互操作对拍：官方与本仓互为客户端/服务端。

`ss_tcp_diff.py` 只验证了两侧服务端（Python 客户端按官方布局手搓 AEAD），本仓的
shadowsocks **出站** 尚未与官方服务端对过。这里用同一份配置分别跑
`官方服务端 + 本仓客户端` 与 `本仓服务端 + 官方客户端`，两方向结果必须一致。

覆盖 aes-128/256-gcm、chacha20-ietf-poly1305 回环，以及域名目标 / 200KB / 1MB /
客户端半关 / 口令不匹配 / 默认私网阻断。

用法：
    python3 testenv/tools/ss_tcp_interop.py --rxray target/debug/rxray
"""

import argparse
import os
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402  复用后端桩与基础工具
import ss2022_tcp_interop as S22  # noqa: E402  复用探针（协议无关：都走 socks）

METHODS = [
    ("aes-128-gcm", "ss-a128"),
    ("aes-256-gcm", "ss-a256"),
    ("chacha20-ietf-poly1305", "ss-chacha"),
]


def server_config(case, port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": case["method"],
                    "password": case.get("server_psw", case["password"]),
                    "network": "tcp",
                },
                "streamSettings": {"network": "tcp"},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def client_config(case, socks_port, server_port):
    outbound = {
        "protocol": "shadowsocks",
        "settings": {
            "servers": [
                {
                    "address": "127.0.0.1",
                    "port": server_port,
                    "method": case["method"],
                    "password": case.get("client_psw", case["password"]),
                }
            ]
        },
    }
    cfg = {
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
    if case.get("mux"):
        # 官方 mux 是出站级开关（`app/proxyman/outbound` 统一包装），ss 也一样：
        # 首条 worker 是到 `v1.mux.cool:9527` 的普通 ss 隧道。
        outbound["mux"] = {"enabled": True, "concurrency": 8}
    return cfg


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


def build_cases():
    allow = V.ALLOW_LOCAL
    cases = []
    for method, psw in METHODS:
        cases.append(
            {
                "name": f"{method} 回环",
                "method": method,
                "password": psw,
                "final_rules": allow,
                "probe": S22.probe_roundtrip,
            }
        )
    base = {"method": "aes-256-gcm", "password": "ss-a256"}
    cases += [
        {
            "name": "域名目标",
            "final_rules": allow,
            "probe": S22.probe_domain,
            **base,
        },
        {"name": "200KB 双向", "final_rules": allow, "probe": S22.probe_200k, **base},
        {"name": "1MB 双向", "final_rules": allow, "probe": S22.probe_1m, **base},
        {"name": "chacha20 1MB 双向", "final_rules": allow, "probe": S22.probe_1m,
         "method": "chacha20-ietf-poly1305", "password": "ss-chacha"},
        {"name": "客户端半关", "final_rules": allow, "probe": S22.probe_half_close, **base},
        {
            "name": "口令不匹配",
            "final_rules": allow,
            "probe": S22.probe_bad_psw,
            "client_psw": "wrong-password",
            **base,
        },
        {"name": "mux 回环", "final_rules": allow, "probe": probe_mux,
         "mux": True, **base},
        {"name": "默认私网阻断", "final_rules": [], "probe": S22.probe_block, **base},
    ]
    return cases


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
        if a != b:
            bad += 1
            print(f"DIFF {case['name']}")
            print(f"  --- 官方服务端 + 本仓客户端 {a}")
            print(f"  +++ 本仓服务端 + 官方客户端 {b}")
            for p in (a_srv, a_cli, b_srv, b_cli):
                print(f"  log {p}")
        else:
            print(f"OK   {case['name']} {a}")
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
