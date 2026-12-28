#!/usr/bin/env python3
"""VLESS UDP 数据面互操作对拍：官方与本仓互为客户端/服务端。

`vless_udp_diff.py` 只覆盖了两侧服务端（Python 按 `command=0x02` 帧格式手搓），本仓
VLESS **出站** 的 UDP 路径没和官方服务端对过。这里用同一份配置分别跑
`官方服务端 + 本仓客户端` 与 `本仓服务端 + 官方客户端`，两方向结果必须一致。

覆盖 udp 回环 / 域名目标 / 连续多包 / 4KB 大包 / uuid 未授权 / 默认私网阻断。

用法：
    python3 testenv/tools/vless_udp_interop.py --rxray target/debug/rxray
"""

import argparse
import os
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402  复用后端桩与基础工具
import vmess_udp_interop as U  # noqa: E402  复用 socks5 UDP / UDP 回声桩

UUID = V.UUID
UUID_BAD = V.UUID_BAD


def server_config(case, port, crt, key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": crt, "keyFile": key}]
                    },
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def client_config(case, socks_port, server_port, crt):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": server_port,
                            "users": [
                                {
                                    "id": case.get("client_uuid", UUID),
                                    "encryption": "none",
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": V.cert_sha256(crt),
                    },
                },
            }
        ],
    }


def run_direction(server_bin, client_bin, case, tmp, tag):
    workdir = tempfile.mkdtemp(dir=tmp)
    crt, key = V.make_cert(workdir)
    backend = U.UdpEcho()
    server_port = V.free_port()
    while True:
        socks_port = V.free_port()
        if socks_port != server_port:
            break
    srv = V.Instance(server_bin, server_config(case, server_port, crt, key), workdir, "srv")
    cli = V.Instance(client_bin, client_config(case, socks_port, server_port, crt), workdir, "cli")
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


def probe_bad_uuid(port, backend, silent, case):
    backend.start_echo(1)
    try:
        su = U.SocksUdp(port)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        su.send("127.0.0.1", backend.port, b"udp-ping")
        got = su.recv(1.5)
        return {"up": True, "data": got}
    except OSError:
        return {"up": False}
    finally:
        su.close()


def build_cases():
    allow = V.ALLOW_LOCAL
    return [
        {"name": "udp 回环", "final_rules": allow, "probe": U.probe_roundtrip},
        {"name": "域名目标", "final_rules": allow, "probe": U.probe_domain},
        {"name": "连续多包", "final_rules": allow, "probe": U.probe_multi},
        {"name": "4KB 大包", "final_rules": allow, "probe": U.probe_4k},
        {
            "name": "uuid 未授权",
            "final_rules": allow,
            "client_uuid": UUID_BAD,
            "probe": probe_bad_uuid,
        },
        {"name": "默认私网阻断", "final_rules": [], "probe": U.probe_block},
    ]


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
