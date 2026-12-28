#!/usr/bin/env python3
"""balancer 的 roundRobin 选路与失败成员行为对拍。

场景：一个 socks 入站，两个 vless 出站成员（m1 指向真服务端、m2 指向没人监听的端口），
`routing.balancers` 里一个 roundRobin 策略选中 {m1, m2}，`routing.rules` 用 balancerTag
全命中。打 4 次回环请求，比较：

- `app/dispatcher: taking detour [mX]` 的选路序列（roundRobin 必须严格交替）；
- 每次请求的结果（通 / 不通）；
- 失败那次的错误链（`failed to find an available destination > common/retry: [..] >
  all retry attempts failed`，且 `dialing TCP to` 打 5 次）。

服务端固定用官方二进制（避免把服务端差异混进客户端观测）。

    python3 testenv/tools/balancer_strategy_diff.py --rxray $PWD/target/devthin/rxray
"""

import argparse
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
REQUESTS = 4
TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ")
SID = re.compile(r"\[(\d+)\]")


def member(tag, port):
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": UUID, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp", "security": "none"},
    }


def server_config(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "none"},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": V.ALLOW_LOCAL}}],
    }


def client_config(socks_port, live_port, dead_port):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [member("m1", live_port), member("m2", dead_port)],
        "routing": {
            "balancers": [
                {"tag": "b", "selector": ["m1", "m2"], "strategy": {"type": "roundRobin"}}
            ],
            "rules": [{"type": "field", "network": "tcp", "balancerTag": "b"}],
        },
    }


def run(client_bin, workdir):
    server_port = V.free_port()
    socks_port = V.free_port()
    dead_port = V.free_port()
    backend = V.TcpEcho()
    srv = V.Instance(V.OFFICIAL, server_config(server_port), workdir, "srv")
    cli = V.Instance(client_bin, client_config(socks_port, server_port, dead_port), workdir, "cli")
    results = []
    try:
        time.sleep(1.2)
        for _ in range(REQUESTS):
            up, data, _err = V.probe_socks(socks_port, "127.0.0.1", backend.port, delay_ok=1.0)
            results.append(bool(up) and data == b"echo:ping")
        time.sleep(1.5)
    finally:
        cli.stop()
        srv.stop()
        backend.close()
    with open(cli.log_path) as fh:
        log = fh.read()
    detours = [m.group(1) for m in re.finditer(r"taking detour \[(m\d)\]", log)]
    dialings = log.count("dialing TCP to")
    fails = [
        TS.sub("", SID.sub("[SID]", line)).replace(str(dead_port), "<DEAD>")
        for line in log.splitlines()
        if "failed to process outbound traffic" in line
    ]
    return {"results": results, "detours": detours, "dialings": dialings, "fails": fails}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    for path in (args.rxray, args.official):
        if not os.path.exists(path):
            raise SystemExit(f"二进制不存在：{path}")

    a = run(args.official, tempfile.mkdtemp())
    b = run(args.rxray, tempfile.mkdtemp())
    problems = []
    # roundRobin 必须严格交替：m1, m2, m1, m2（起手成员由两成员里的轮转顺序决定）。
    expected = ["m1", "m2"] * (REQUESTS // 2)
    if a["detours"] != expected:
        problems.append(f"官方选路序列 {a['detours']} 不是预期 {expected}（工具预期需更新）")
    for key in ("results", "detours", "dialings", "fails"):
        if a[key] != b[key]:
            problems.append(f"{key} 不一致：\n  官 {a[key]}\n  本 {b[key]}")
    if problems:
        print("DIFF")
        for p in problems:
            print("  " + p)
        return 1
    print(
        f"OK   选路 {b['detours']}，结果 {b['results']}，dialing {b['dialings']} 次，"
        f"失败错误链一致"
    )
    if args.verbose:
        print("\n".join(b["fails"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
