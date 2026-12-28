#!/usr/bin/env python3
"""socks/http 出站的 mux（smux）复用对拍：载波只建一条、子流逐请求开。

官方把出站 handler 统一包在 `mux.DialingWorkerFactory` 里（`app/proxyman/outbound/handler.go`），
`mux.enabled` 一旦打开，客户端第一次请求先连 `v1.mux.cool:9527` 建载波，之后所有请求都在
这条载波上开子流，直到并发度（`concurrency`）用满才新建第二条。

本脚本验证三件事，且都以官方日志/行为为基准：
1. 数据面：3 条顺序请求全部回显正确；
2. 服务端只看得到 **一条** 到 `v1.mux.cool:9527` 的连接（载波复用，不是逐请求直拨）；
3. 客户端 mux 相关日志与官方逐行一致（`proxy/vless/multiplex: dispatching request to …` 3 条、
   `transport/internet/raw: dialing TCP to tcp:<server>` 1 条）。

用法：
    python3 testenv/tools/mux_outbound_interop.py --rxray target/debug/rxray [-k 关键字]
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


def server_config(proto, port):
    settings = {"udp": False} if proto == "socks" else {}
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": proto,
                "settings": settings,
                "tag": f"{proto}-in",
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": V.ALLOW_LOCAL}}
        ],
    }


def client_config(proto, socks_port, server_port, mux=True):
    outbound = {
        "protocol": proto,
        "tag": f"{proto}-out",
        "settings": {"servers": [{"address": "127.0.0.1", "port": server_port}]},
    }
    if mux:
        outbound["mux"] = {"enabled": True, "concurrency": 8}
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
                "tag": "in",
            }
        ],
        "outbounds": [outbound],
    }


def norm_mux_lines(path):
    """只留与 mux 载波/子流相关的行，抹掉时间戳与 session id 便于逐行比对。"""
    out = []
    with open(path, errors="replace") as f:
        for line in f.read().splitlines():
            msg = re.sub(r"^\S+ \S+ ", "", line)
            msg = re.sub(r"\[\d+\]", "[ID]", msg)
            msg = re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+", r"\1:PORT", msg)
            if "common/mux" in msg or "dialing TCP to tcp:" in msg:
                out.append(msg)
    return out


# 各协议入站对 mux 载波的那一行日志：一条载波一行，用来数载波连接数。
CARRIER_MARKERS = {
    "socks": "TCP Connect request to tcp:v1.mux.cool:9527",
    "http": "Host [v1.mux.cool:9527]",
    # vless / vmess 的 mux 请求端口打 0（官方行为，见 mux_inbound_log_diff 说明）。
    "vless": "received request for tcp:v1.mux.cool:0",
    "vmess": "received request for tcp:v1.mux.cool:0",
    "ss": "tunnelling request to tcp:v1.mux.cool:9527",
    "trojan": "received request for tcp:v1.mux.cool:9527",
}


def carrier_connects(path, proto):
    """服务端侧数到 `v1.mux.cool` 载波的连接次数。"""
    with open(path, errors="replace") as f:
        text = f.read()
    marker = CARRIER_MARKERS[proto]
    return text.count(marker)


def run(server_bin, client_bin, proto, mux, n=3):
    tmp = tempfile.mkdtemp()
    backend = V.TcpEcho()
    server_port = V.free_port()
    while True:
        socks_port = V.free_port()
        if socks_port != server_port:
            break
    srv = V.Instance(server_bin, server_config(proto, server_port), tmp, "srv")
    cli = V.Instance(
        client_bin, client_config(proto, socks_port, server_port, mux), tmp, "cli"
    )
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        datas = []
        for i in range(n):
            up, data, err = V.probe_socks(
                socks_port, "127.0.0.1", backend.port, delay_ok=8.0 if i == 0 else 4.0
            )
            if not up:
                return {"up": False, "round": i, "err": err}, srv.log_path, cli.log_path
            datas.append(data)
        return {"up": True, "data": datas}, srv.log_path, cli.log_path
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
    cases = [
        {"name": "socks 出站 mux 复用", "proto": "socks", "mux": True},
        {"name": "http 出站 mux 复用", "proto": "http", "mux": True},
        {"name": "socks 出站 mux 关闭（对照）", "proto": "socks", "mux": False},
    ]
    cases = [c for c in cases if not args.filter or args.filter in c["name"]]
    bad = 0
    for case in cases:
        proto, mux = case["proto"], case["mux"]
        # 基准：官方客户端 + 官方服务端；被测：本仓客户端 + 官方服务端。
        base, base_srv, base_cli = run(V.OFFICIAL, V.OFFICIAL, proto, mux)
        ours, our_srv, our_cli = run(V.OFFICIAL, rxray, proto, mux)
        problems = []
        if ours != base:
            problems.append(f"数据面不一致 base={base} ours={ours}")
        our_carriers = carrier_connects(our_srv, proto)
        base_carriers = carrier_connects(base_srv, proto)
        if our_carriers != base_carriers:
            problems.append(f"载波连接数 base={base_carriers} ours={our_carriers}")
        if mux and ours.get("up") and our_carriers != 1:
            problems.append(f"mux 开启但载波不是 1 条：{our_carriers}")
        if not mux and our_carriers != 0:
            problems.append(f"mux 关闭却出现载波：{our_carriers}")
        base_lines = norm_mux_lines(base_cli)
        our_lines = norm_mux_lines(our_cli)
        # 官方 socks 出站的 `dispatching request` 行与载波拨号行由不同 goroutine 并发
        # 产生，同一用例反复跑两种先后都会出现（http 出站则稳定「先 dispatching」），
        # 因此这里按多重集比较，只校验行内容与条数。
        if sorted(base_lines) != sorted(our_lines):
            problems.append(f"客户端 mux 日志不一致\n    base={base_lines}\n    ours={our_lines}")
        if problems:
            bad += 1
            print(f"DIFF {case['name']}")
            for p in problems:
                print(f"  {p}")
            for p in (base_srv, base_cli, our_srv, our_cli):
                print(f"  log {p}")
        else:
            print(
                f"OK   {case['name']} 数据={ours.get('data')} 载波={our_carriers} 日志一致"
            )
    print(f"TOTAL {len(cases) - bad}/{len(cases)} 一致")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
