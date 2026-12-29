#!/usr/bin/env python3
"""xudp（UDP over mux）对拍：客户端把 UDP 目标放到 mux.cool 载波上时的行为。

官方 `app/proxyman/outbound/handler.go:207-236` 的顺序是：
`udp && port==443` 先过 `xudpProxyUDP443`（默认 `reject`）；
再 `xudpConcurrency` 打开时走 xudp 管理器；最后 `mux.enabled` 走普通 mux。
两条路都是同一条 `v1.mux.cool` 载波上的 xudp 子流：首帧 `New` 带
`network=UDP` + 目标 + 8 字节 GlobalID，之后每个数据报一帧 `Keep`。

本脚本每个用例跑两个方向（本仓客户端 / 本仓服务端各顶一边），验证：
1. 数据面：UDP 回显正确、载波条数与官方一致；
2. 服务端日志：`received request for udp:` / `default route for udp:`（26.12.22 起
   官方不再打 `XUDP new/hit`，只在并发冲突时 Warning）
   / `freedom: connection opened to udp:` 与官方逐行一致（端口、GlobalID 归一化）；
3. `xudpProxyUDP443` 三态：`reject` 不发包、`skip` 不起载波、`allow` 与默认同路。

用法：
    python3 testenv/tools/xudp_diff.py --rxray target/devthin/rxray [-k 关键字]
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
import udp_data_diff as U  # noqa: E402

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

CARRIER = "v1.mux.cool"
# 官方 `session N ends.` 条数在正常收尾时本身就是 0~2 摆动（子流先被读空就不打），
# 按多重集 + 条数容差 ±1 比较。
ENDS_RE = re.compile(r"proxy/vless/multiplex: session \d+ ends\.")


def norm(line):
    """把端口、GlobalID、本地端点归一化，便于跨进程逐行比较。"""
    line = re.sub(r"^\S+ \S+ ", "", line)  # 去掉时间戳
    line = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:P", line)
    line = re.sub(r"local endpoint \[::\]:\d+", "local endpoint [::]:LP", line)
    line = re.sub(r"\[(?:[0-9]{1,3} ){7}[0-9]{1,3}\]", "[GID]", line)
    line = re.sub(r"\[\d{1,10}\] ", "[SID] ", line)  # 会话 ID 每进程不同
    return line


def server_config(port):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": V.ALLOW_LOCAL}}],
    }


def client_config(socks_port, server_port, mux):
    return {
        "log": {"loglevel": "info"},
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
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "mux": mux,
            }
        ],
    }


def run(server_bin, client_bin, mux, dest_port=None, payload=b"ping", times=1):
    tmp = tempfile.mkdtemp()
    echo = U.UdpEcho()
    dest = echo.port if dest_port is None else dest_port
    while True:
        server_port = V.free_port()
        socks_port = V.free_port()
        if server_port != socks_port:
            break
    srv = V.Instance(server_bin, server_config(server_port), tmp, "srv")
    cli = V.Instance(client_bin, client_config(socks_port, server_port, mux), tmp, "cli")
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        results = [U.s5_udp_roundtrip(socks_port, dest, payload) for _ in range(times)]
        time.sleep(0.4)
        srv_log = open(srv.log_path, errors="replace").read()
        cli_log = open(cli.log_path, errors="replace").read()
    finally:
        cli.stop()
        srv.stop()
        echo.stop = True
        echo.sock.close()
    carriers = srv_log.count(CARRIER)
    ends = sum(1 for l in srv_log.splitlines() if ENDS_RE.search(l))
    lines = [norm(l) for l in srv_log.splitlines() if ENDS_RE.search(l) is None]
    lines = [l for l in lines if "mux" in l or "udp" in l.lower()]
    return {
        "payload": [r.get("payload") for r in results],
        "stage": [r.get("stage") for r in results],
        "carriers": carriers,
        "ends": ends,
        "srv": lines,
        "cli_reject": "XUDP rejected UDP/443 traffic" in cli_log,
    }


def diff(name, a, b):
    """官方 / 本仓两侧结果比对，返回差异描述列表。"""
    bad = []
    if a["payload"] != b["payload"] or a["stage"] != b["stage"]:
        bad.append(f"数据面：官方 {a['stage']} {a['payload']} / 本仓 {b['stage']} {b['payload']}")
    if a["carriers"] != b["carriers"]:
        bad.append(f"载波条数：官方 {a['carriers']} / 本仓 {b['carriers']}")
    if a["cli_reject"] != b["cli_reject"]:
        bad.append(f"443 拒绝日志：官方 {a['cli_reject']} / 本仓 {b['cli_reject']}")
    if abs(a["ends"] - b["ends"]) > 1:
        bad.append(f"session ends 条数：官方 {a['ends']} / 本仓 {b['ends']}")
    # 官方 access 行（`from ... accepted ...`）在会话结束时写出，相对 dispatcher /
    # freedom 行的位置本身随机，按多重集单独比较；其余行按顺序比较。
    a_acc = sorted(l for l in a["srv"] if l.startswith("from "))
    b_acc = sorted(l for l in b["srv"] if l.startswith("from "))
    a_rest = [l for l in a["srv"] if not l.startswith("from ")]
    b_rest = [l for l in b["srv"] if not l.startswith("from ")]
    if a_acc != b_acc:
        bad.append(f"access 行：官方 {a_acc} / 本仓 {b_acc}")
    if a_rest != b_rest:
        detail = ["服务端日志不一致："]
        for l in a_rest:
            detail.append(f"    官方 {l}")
        for l in b_rest:
            detail.append(f"    本仓 {l}")
        bad.append("\n".join(detail))
    return bad


CASES = [
    {
        "name": "xudp_缺省",
        "desc": "mux 开、xudpConcurrency 缺省（走普通 mux 分支）",
        "mux": {"enabled": True},
    },
    {
        "name": "xudp_concurrency_8",
        "desc": "mux 开、xudpConcurrency:8（独立 xudp 管理器）",
        "mux": {"enabled": True, "xudpConcurrency": 8},
    },
    {
        "name": "xudp_多包",
        "desc": "同一条会话打 3 个数据报（首帧 New + 后续 Keep）",
        "mux": {"enabled": True},
        "times": 3,
    },
    {
        "name": "udp443_reject",
        "desc": "目标是 443：默认 reject，客户端只打拒绝日志、不发包",
        "mux": {"enabled": True},
        "dest": 443,
    },
    {
        "name": "udp443_skip",
        "desc": "目标是 443 + xudpProxyUDP443:skip：回落直连 UDP，不起载波",
        "mux": {"enabled": True, "xudpProxyUDP443": "skip"},
        "dest": 443,
    },
    {
        "name": "udp443_allow",
        "desc": "目标是 443 + xudpProxyUDP443:allow：仍走 mux 载波",
        "mux": {"enabled": True, "xudpProxyUDP443": "allow"},
        "dest": 443,
    },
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
    cases = [c for c in CASES if not args.filter or args.filter in c["name"]]
    bad = 0
    for case in cases:
        kw = {"dest_port": case.get("dest"), "times": case.get("times", 1)}
        a = run(V.OFFICIAL, V.OFFICIAL, case["mux"], **kw)
        b = run(rxray, V.OFFICIAL, case["mux"], **kw)  # 本仓服务端 + 官方客户端
        c = run(V.OFFICIAL, rxray, case["mux"], **kw)  # 官方服务端 + 本仓客户端
        problems = diff(case["name"], a, b) + diff(case["name"], a, c)
        if problems:
            bad += 1
            print(f"DIFF {case['name']}：{case['desc']}")
            print(f"  官方基线：载波 {a['carriers']}、数据 {a['payload']}")
            print(f"  本仓客户端：载波 {b['carriers']}、数据 {b['payload']}")
            print(f"  本仓服务端：载波 {c['carriers']}、数据 {c['payload']}")
            for p in problems:
                print("  " + p)
        else:
            print(
                f"OK   {case['name']} {case['desc']} "
                f"（载波 {a['carriers']}、数据 {a['payload']}）"
            )
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
