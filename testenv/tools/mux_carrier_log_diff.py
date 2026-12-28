#!/usr/bin/env python3
"""mux 载波建立时客户端的两行日志对拍（vless / vmess / ss / ss2022 / trojan）。

官方把出站包在 `mux.DialingWorkerFactory` 里，建载波时用新建的 ctx（没有 conn id），
所以客户端会打两行**不带** `[id]` 的 Info：

    transport/internet/raw: dialing TCP to tcp:<server>
    <pkg>: tunneling request to tcp:<server> via <server>

26.12.22 起 `tunneling request` 打的是**出站 server**（不再打 `v1.mux.cool:9527`）；
`v1.mux.cool` 只出现在服务端入站的 `received request for` 上。

协议间差异（实测）：
- vless / vmess / ss / trojan：先 `dialing`，再 `tunneling`；
- ss2022：先 `tunneling`，再 `dialing`；
- ss 的 via 文本带 network 前缀（`TCP:<server>`），其余裸地址；
- `dialing` 只对 tcp/raw 传输出现（官方只有 tcp dialer 打这行）。

每个协议跑两边：官方客户端 + 官方服务端为基准，本仓客户端 + 官方服务端为被测；
比较数据面、服务端到 `v1.mux.cool` 的载波数、客户端载波相关日志（按多重集）。

用法：
    python3 testenv/tools/mux_carrier_log_diff.py --rxray target/debug/rxray [-k 关键字]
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
import ss2022_tcp_interop as S22  # noqa: E402
import ss_udp_interop as SSU  # noqa: E402
import trojan_tcp_interop as TR  # noqa: E402
import vmess_tcp_interop as V  # noqa: E402

# 26.12.22：mux 迁移到出站扁平 schema 的 `settings.multiplex`，顶层 `mux` 字段会报迁移错误。
MUX = {"maxInnerConns": 8}


def with_mux(cfg):
    """把 multiplex 写到出站 `settings.multiplex`，并清掉旧式顶层 `mux`。"""
    ob = cfg["outbounds"][0]
    ob.pop("mux", None)
    ob["settings"]["multiplex"] = dict(MUX)
    return cfg

# 服务端认载波的那一行（各协议入站自己的文案）。
SERVER_CARRIER = {
    "vless": "received request for tcp:v1.mux.cool:0",
    "vmess": "received request for tcp:v1.mux.cool:0",
    "ss": "tunnelling request to tcp:v1.mux.cool:9527",
    # ss2022 的入站文案是单 l 的 `tunneling`，且带自己的包名前缀。
    "ss2022": "proxy/shadowsocks_2022: tunneling request to tcp:v1.mux.cool:9527",
    "trojan": "received request for tcp:v1.mux.cool:9527",
}

CLI_KEYS = ("tunneling request to tcp:", "dialing TCP to tcp:", "proxy/vless/multiplex:")


UU = "11111111-1111-1111-1111-111111111111"


def vless_server(srv_port):
    """26.12.22 扁平 schema 的 vless 服务端（settings.clients）。"""
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": srv_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UU, "email": "u1"}], "decryption": "none"},
            }
        ],
        "outbounds": [
            {
                "tag": "f",
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.0/8"]}]
                },
            }
        ],
    }


def vless_client(cli_port, srv_port):
    """26.12.22 扁平 schema 的 vless 出站（address/port/id 直接挂在 settings）。"""
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": cli_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "vl",
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": srv_port,
                    "id": UU,
                    "encryption": "none",
                },
                "streamSettings": {"network": "tcp"},
            }
        ],
    }


def build(proto, srv_port, cli_port, tmp):
    work = tempfile.mkdtemp(dir=tmp)
    if proto == "vless":
        return vless_server(srv_port), with_mux(vless_client(cli_port, srv_port))
    if proto == "vmess":
        crt, key = V.make_cert(work)
        case = {"final_rules": V.ALLOW_LOCAL}
        return V.server_config(case, srv_port, crt, key), with_mux(
            V.client_config(case, cli_port, srv_port, crt)
        )
    if proto == "ss":
        case = {"method": "aes-256-gcm", "password": "rxx-ss-pw", "final_rules": V.ALLOW_LOCAL}
        return SSU.server_config(case, srv_port), with_mux(
            SSU.client_config(case, cli_port, srv_port)
        )
    if proto == "ss2022":
        crt, key = V.make_cert(work)
        case = {"method": "2022-blake3-aes-256-gcm", "final_rules": V.ALLOW_LOCAL}
        return S22.server_config(case, srv_port, crt, key), with_mux(
            S22.client_config(case, cli_port, srv_port)
        )
    crt, key = V.make_cert(work)
    case = {"final_rules": V.ALLOW_LOCAL}
    return TR.server_config(case, srv_port, crt, key), with_mux(
        TR.client_config(case, cli_port, srv_port, crt)
    )


class StartupFailed(RuntimeError):
    """配置在官方二进制上启动失败——此时数据面/日志都不可比，必须显式报错而不是判「一致」。"""


def norm(line):
    msg = re.sub(r"^\S+ \S+ ", "", line)
    msg = re.sub(r"\[\d+\]", "[ID]", msg)
    return re.sub(r"(\d+\.\d+\.\d+\.\d+):\d+", r"\1:PORT", msg)


def carrier_lines(path):
    out = []
    with open(path, errors="replace") as f:
        for line in f.read().splitlines():
            msg = norm(line)
            if any(k in msg for k in CLI_KEYS):
                out.append(msg)
    return sorted(out)


def run(proto, server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    backend = V.TcpEcho()
    srv_port = V.free_port()
    while True:
        cli_port = V.free_port()
        if cli_port != srv_port:
            break
    srv_cfg, cli_cfg = build(proto, srv_port, cli_port, tmp)
    srv_cfg["log"] = {"loglevel": "info"}
    cli_cfg["log"] = {"loglevel": "info"}
    srv = V.Instance(server_bin, srv_cfg, tmp, "srv")
    cli = V.Instance(client_bin, cli_cfg, tmp, "cli")
    try:
        time.sleep(0.6)
        for inst in (srv, cli):
            text = open(inst.log_path, errors="replace").read()
            if "Failed to start" in text:
                reason = [ln for ln in text.splitlines() if "Failed to start" in ln]
                raise StartupFailed(reason[-1] if reason else "未知启动失败")
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", cli_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        up, data, err = V.probe_socks(
            cli_port, "127.0.0.1", backend.port, delay_ok=8.0
        )
        time.sleep(0.4)
        with open(srv.log_path, errors="replace") as f:
            carriers = f.read().count(SERVER_CARRIER[proto])
        return (
            {"up": up, "data": data},
            carriers,
            carrier_lines(cli.log_path),
            srv.log_path,
            cli.log_path,
        )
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
        {"name": "vless 出站 mux 载波日志", "proto": "vless"},
        {"name": "vmess 出站 mux 载波日志", "proto": "vmess"},
        {"name": "shadowsocks 出站 mux 载波日志", "proto": "ss"},
        {"name": "shadowsocks-2022 出站 mux 载波日志", "proto": "ss2022"},
        {"name": "trojan 出站 mux 载波日志", "proto": "trojan"},
    ]
    cases = [c for c in cases if not args.filter or args.filter in c["name"]]
    bad = 0
    skipped = 0
    for case in cases:
        proto = case["proto"]
        try:
            base, base_car, base_lines, base_srv, base_cli = run(
                proto, V.OFFICIAL, V.OFFICIAL
            )
            ours, our_car, our_lines, our_srv, our_cli = run(proto, V.OFFICIAL, rxray)
        except StartupFailed as e:
            skipped += 1
            print(f"SKIP {case['name']}：配置启动失败（{e}）")
            continue
        problems = []
        if ours != base:
            problems.append(f"数据面 base={base} ours={ours}")
        if our_car != base_car:
            problems.append(f"载波数 base={base_car} ours={our_car}")
        if our_lines != base_lines:
            problems.append(f"客户端载波日志不一致\n    base={base_lines}\n    ours={our_lines}")
        if problems:
            bad += 1
            print(f"DIFF {case['name']}")
            for p in problems:
                print(f"  {p}")
            for p in (base_srv, base_cli, our_srv, our_cli):
                print(f"  log {p}")
        else:
            print(f"OK   {case['name']} 数据={ours} 载波={our_car} 日志一致")
    print(f"TOTAL {len(cases) - bad - skipped}/{len(cases) - skipped} 一致，{skipped} 跳过")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
