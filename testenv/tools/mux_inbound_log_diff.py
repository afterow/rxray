#!/usr/bin/env python3
"""mux（smux）入站日志对拍：官方客户端开 mux 打请求，逐行比对服务端日志。

官方入站侧把连接统一包进 `common/mux.Server`（`app/proxyman/inbound/always.go`），
因此每种协议入站对 mux 载波都有自己的那一行「载波被接受」日志，之后每条子流再由
`common/mux` 打 `received request` / `session N ends.`，由调度层打 `accepted`。

本脚本对每种协议跑两遍（官方服务端 / 本仓服务端），客户端固定用官方二进制开
`mux:{enabled:true,concurrency:8}`，验证：
1. 数据面：两条请求都回显正确；
2. 服务端 mux 相关日志与官方**内容与条数一致**（多重集比较：`accepted` 与
   `received request` 由不同 goroutine 打，先后本身有随机性）。

用法：
    python3 testenv/tools/mux_inbound_log_diff.py --rxray target/devthin/rxray [-k 关键字]
"""

import argparse
import os
import re
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SS_PASSWORD = "pw123"
TROJAN_PASSWORD = "pw123"


def server_config(proto, port, crt=None, key=None):
    if proto == "socks":
        inbound = {
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": False},
            "tag": "in",
        }
    elif proto == "http":
        inbound = {
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "http",
            "settings": {},
            "tag": "in",
        }
    elif proto == "ss":
        inbound = {
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "shadowsocks",
            "tag": "in",
            "settings": {
                "method": "aes-128-gcm",
                "password": SS_PASSWORD,
                "network": "tcp,udp",
            },
        }
    elif proto == "trojan":
        inbound = {
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "trojan",
            "tag": "in",
            "settings": {"clients": [{"password": TROJAN_PASSWORD}]},
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {
                    "certificates": [
                        {"certificateFile": crt, "keyFile": key}
                    ]
                },
            },
        }
    elif proto == "vless":
        inbound = {
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "tag": "in",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
        }
    elif proto == "vmess":
        inbound = {
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vmess",
            "tag": "in",
            "settings": {"clients": [{"id": UUID}]},
        }
    else:
        raise SystemExit(f"未知协议：{proto}")
    return {
        "log": {"loglevel": "info"},
        "inbounds": [inbound],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": V.ALLOW_LOCAL}}],
    }


def client_outbound(proto, port, cert_sha=None):
    if proto == "socks":
        outbound = {
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port}]},
        }
    elif proto == "http":
        outbound = {
            "protocol": "http",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port}]},
        }
    elif proto == "ss":
        outbound = {
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": port,
                        "method": "aes-128-gcm",
                        "password": SS_PASSWORD,
                    }
                ]
            },
        }
    elif proto == "trojan":
        outbound = {
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": port,
                        "password": TROJAN_PASSWORD,
                    }
                ]
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {
                    "serverName": "localhost",
                    "pinnedPeerCertSha256": cert_sha,
                },
            },
        }
    elif proto == "vless":
        outbound = {
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "127.0.0.1",
                        "port": port,
                        "users": [{"id": UUID, "encryption": "none"}],
                    }
                ]
            },
        }
    elif proto == "vmess":
        outbound = {
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": "127.0.0.1",
                        "port": port,
                        "users": [{"id": UUID, "security": "auto"}],
                    }
                ]
            },
        }
    else:
        raise SystemExit(f"未知协议：{proto}")
    outbound["mux"] = {"enabled": True, "concurrency": 8}
    return outbound


def client_config(proto, socks_port, server_port, cert_sha=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
                "tag": "cli-in",
            }
        ],
        "outbounds": [client_outbound(proto, server_port, cert_sha)],
    }


KEYWORDS = (
    "mux",
    "accepted",
    "Connect request",
    "tunnelling",
    "request to Method",
    "received request",
)


def norm_lines(path):
    """去掉时间戳 / `[ID]` / 端口，只留 mux 通路相关行。"""
    out = []
    with open(path, errors="replace") as fh:
        for line in fh.read().splitlines():
            line = re.sub(r"^\S+ \S+ ", "", line)
            line = re.sub(r"\[\d+\]", "[ID]", line)
            line = re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+", r"\1:PORT", line)
            if any(k in line for k in KEYWORDS):
                out.append(line)
    return out


def is_ends(line):
    """`proxy/vless/multiplex: session N ends. > io: read/write on closed pipe`（竞态行）。"""
    return "proxy/vless/multiplex: session " in line and " ends. " in line


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def run_once(proto, server_bin, backend_port):
    """官方客户端（开 mux）+ 指定服务端；返回服务端 mux 日志与回显结果。"""
    tmp = tempfile.mkdtemp()
    crt = key = cert_sha = None
    if proto == "trojan":
        crt, key = V.make_cert(tmp)
        cert_sha = V.cert_sha256(crt)
    server_port = V.free_port()
    server = V.Instance(
        server_bin, server_config(proto, server_port, crt, key), tmp, "srv"
    )
    client = None
    try:
        if not wait_port(server_port):
            raise SystemExit(f"{proto} 服务端未就绪")
        socks_port = V.free_port()
        while socks_port == server_port:
            socks_port = V.free_port()
        client = V.Instance(
            V.OFFICIAL,
            client_config(proto, socks_port, server_port, cert_sha),
            tmp,
            "cli",
        )
        if not wait_port(socks_port):
            raise SystemExit(f"{proto} 客户端未就绪")
        echoes = []
        for i in range(2):
            up, data, err = V.probe_socks(
                socks_port, "127.0.0.1", backend_port, delay_ok=8.0 if i == 0 else 4.0
            )
            echoes.append((up, data, err))
        return norm_lines(server.log_path), echoes
    finally:
        if client is not None:
            client.stop()
        server.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", "--filter", default=None)
    args = ap.parse_args()
    rxray = os.path.abspath(args.rxray)
    if not os.access(V.OFFICIAL, os.X_OK):
        print(f"缺少官方二进制：{V.OFFICIAL}")
        return 2

    cases = [
        {"name": "socks 入站", "proto": "socks"},
        {"name": "ss 入站", "proto": "ss"},
        {"name": "trojan 入站", "proto": "trojan"},
        {"name": "vless 入站", "proto": "vless"},
        {"name": "vmess 入站", "proto": "vmess"},
    ]
    cases = [c for c in cases if not args.filter or args.filter in c["name"]]

    bad = 0
    for case in cases:
        proto = case["proto"]
        backends = [V.TcpEcho(), V.TcpEcho()]
        try:
            base_lines, base_echo = run_once(proto, V.OFFICIAL, backends[0].port)
            our_lines, our_echo = run_once(proto, rxray, backends[1].port)
        finally:
            for b in backends:
                b.close()
        problems = []
        if our_echo != base_echo:
            problems.append(f"数据面不一致 base={base_echo} ours={our_echo}")
        if any(not up or not data.startswith(b"echo:") for up, data, _ in our_echo):
            problems.append(f"回显缺失：{our_echo}")
        if not our_lines:
            problems.append("本仓服务端没有 mux 日志")
        # 分两段比较：
        # 1. `accepted` 与 `received request` 由不同 goroutine 打，先后随机，按多重集比；
        # 2. `session N ends.` 是关闭竞态的产物——官方自己反复跑就在 0~2 条之间摆动
        #    （子流先于载波被干净读空时它不打这行），所以单独按条数比，允许差 1。
        base_body = [l for l in base_lines if not is_ends(l)]
        our_body = [l for l in our_lines if not is_ends(l)]
        if sorted(base_body) != sorted(our_body):
            problems.append(
                "服务端 mux 日志不一致\n"
                f"    base={base_body}\n    ours={our_body}"
            )
        base_ends = len(base_lines) - len(base_body)
        our_ends = len(our_lines) - len(our_body)
        if abs(base_ends - our_ends) > 1 or our_ends > 2:
            problems.append(
                f"session ends 行数超出竞态容差 base={base_ends} ours={our_ends}"
            )
        if problems:
            bad += 1
            print(f"DIFF {case['name']}")
            for p in problems:
                print(f"  {p}")
        else:
            print(f"OK   {case['name']} 日志 {len(our_lines)} 行，数据={our_echo}")
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
