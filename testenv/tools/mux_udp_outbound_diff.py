#!/usr/bin/env python3
"""socks/http 出站 + `mux.enabled` 时的 UDP 对拍（xudp 子流跑在 mux 载波上）。

官方 `app/proxyman/outbound/handler.go` 的顺序是：先看 `h.mux`（UDP 且 443 按
`xudpProxyUDP443` 处置）→ `h.xudp` → `h.mux.Enabled`，命中就用 `mux.Dispatch`。也就是说
**socks / http 出站自己有没有 UDP 数据面并不重要**：开了 mux，UDP 一律先落 mux，载波是到
`v1.mux.cool:9527` 的 socks CONNECT / http CONNECT 隧道，再在上面开 xudp 子流。

本脚本对拍四组（socks/http × mux 开/关）：
1. 数据面：一个 socks5 UDP ASSOCIATE 往返，回显载荷；
2. 服务端到 `v1.mux.cool:9527` 的载波连接数；
3. 服务端与 mux/UDP 相关的日志行（抹掉时间戳/session id/端口后按多重集比较）；
4. 客户端 mux 日志行（`dispatching request to udp:…` 与收尾的
   `failed to fetch all input > io: read/write on closed pipe`）。

用法：
    python3 testenv/tools/mux_udp_outbound_diff.py --rxray target/debug/rxray [-k 关键字]
"""

import argparse
import os
import re
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mux_outbound_interop as MO  # noqa: E402
import udp_data_diff as DD  # noqa: E402
import vmess_tcp_interop as V  # noqa: E402

# 服务端关心的行：mux 载波请求、xudp 子流、路由与 freedom 落地，外加 access 行。
SRV_KEYS = (
    "proxy/socks: TCP Connect request",
    "proxy/http: request to",
    "proxy/vless/multiplex:",
    "app/dispatcher:",
    "proxy/freedom: connection opened",
    "accepted udp:",
)


def server_config(proto, port):
    cfg = MO.server_config(proto, port)
    # 服务端入站要接受 UDP 才能承载 xudp 子流。
    cfg["inbounds"][0]["settings"] = {"udp": True} if proto == "socks" else {}
    return cfg


def client_config(proto, socks_port, server_port, mux):
    cfg = MO.client_config(proto, socks_port, server_port, mux)
    cfg["inbounds"][0]["settings"] = {"udp": True}
    return cfg


def norm(lines, keys):
    out = []
    for line in lines:
        msg = re.sub(r"^\S+ \S+ ", "", line)
        msg = re.sub(r"\[\d+\]", "[ID]", msg)
        msg = re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+", r"\1:PORT", msg)
        # xudp 的 global id 与 freedom 的本地端口都是随机的，抹掉才好逐行比。
        msg = re.sub(r"XUDP new \[[0-9 ]+\]", "XUDP new [GUID]", msg)
        msg = re.sub(r"local endpoint \[[^\]]*\]:\d+", "local endpoint [LOCAL]", msg)
        if "transport/internet/raw: dialing TCP" in msg:
            msg = re.sub(r"tcp:[^ ]+", "tcp:SRV", msg)
        if any(k in msg for k in keys):
            out.append(msg)
    return out


def read_lines(path):
    with open(path, errors="replace") as f:
        return f.read().splitlines()


def run(server_bin, client_bin, proto, mux):
    tmp = tempfile.mkdtemp()
    echo = DD.UdpEcho()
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
        res = DD.s5_udp_roundtrip(socks_port, echo.port, b"hi")
        time.sleep(0.3)
        return res, srv.log_path, cli.log_path
    finally:
        cli.stop()
        srv.stop()
        echo.stop = True
        echo.sock.close()


def summarize(res):
    """只保留可比的字段：阶段、回显载荷。"""
    return {"stage": res.get("stage"), "payload": res.get("payload")}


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
        {"name": "socks 出站 mux 开 + UDP", "proto": "socks", "mux": True},
        {"name": "http 出站 mux 开 + UDP", "proto": "http", "mux": True},
        {"name": "socks 出站 mux 关 + UDP（对照）", "proto": "socks", "mux": False},
        {"name": "http 出站 mux 关 + UDP（对照）", "proto": "http", "mux": False},
    ]
    cases = [c for c in cases if not args.filter or args.filter in c["name"]]
    bad = 0
    for case in cases:
        proto, mux = case["proto"], case["mux"]
        base, base_srv, base_cli = run(V.OFFICIAL, V.OFFICIAL, proto, mux)
        ours, our_srv, our_cli = run(V.OFFICIAL, rxray, proto, mux)
        problems = []
        if summarize(ours) != summarize(base):
            problems.append(f"数据面 base={summarize(base)} ours={summarize(ours)}")
        base_car = MO.carrier_connects(base_srv, proto)
        our_car = MO.carrier_connects(our_srv, proto)
        if our_car != base_car:
            problems.append(f"载波数 base={base_car} ours={our_car}")
        base_s = norm(read_lines(base_srv), SRV_KEYS)
        our_s = norm(read_lines(our_srv), SRV_KEYS)
        # access 行与 mux 行由不同 goroutine 并发落盘，顺序不稳定，按多重集比。
        if sorted(base_s) != sorted(our_s):
            problems.append(f"服务端日志不一致\n    base={base_s}\n    ours={our_s}")
        base_c = norm(read_lines(base_cli), ("proxy/vless/multiplex:", "dialing TCP to tcp:"))
        our_c = norm(read_lines(our_cli), ("proxy/vless/multiplex:", "dialing TCP to tcp:"))
        if sorted(base_c) != sorted(our_c):
            problems.append(f"客户端 mux 日志不一致\n    base={base_c}\n    ours={our_c}")
        if mux and base["stage"] == "ok" and our_car != 1:
            problems.append(f"mux 开启但载波不是 1 条：{our_car}")
        if not mux and our_car != 0:
            problems.append(f"mux 关闭却出现载波：{our_car}")
        if problems:
            bad += 1
            print(f"DIFF {case['name']}")
            for p in problems:
                print(f"  {p}")
            for p in (base_srv, base_cli, our_srv, our_cli):
                print(f"  log {p}")
        else:
            print(
                f"OK   {case['name']} 数据={summarize(ours)} 载波={our_car} 日志一致"
            )
    print(f"TOTAL {len(cases) - bad}/{len(cases)} 一致")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
