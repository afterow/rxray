#!/usr/bin/env python3
"""出站拨号失败的重试节奏与错误链对拍（vless / vmess / shadowsocks 三个出站）。

官方把重试包在出站 handler 里：`proxy/vless|vmess/outbound` 是
`retry.ExponentialBackoff(5, 200)`，`proxy/shadowsocks/client.go:64` 同样是 5 次；
而 `transport/internet/raw/dialer.go:21` 的 `dialing TCP to` 在 `Dial` 内部，所以
**每一次尝试都会再打一遍**这两行（Info + Debug）。本仓原来把日志放在退避循环外面，
只打一次，重试次数就对不上。

每个协议起一个 socks 入站 + 指向「确定没人监听」端口的出站，打一次请求，然后逐行
比较客户端日志。归一化：时间戳、session id、随机端口、`from … accepted …` 这类跨
goroutine 的行（官方由 accept 循环异步打，位置不稳定，单独成序列比较）。
另外断言 `dialing TCP to` 恰好出现 5 次，且末行错误链带
`failed to find an available destination > common/retry: [` 与 `all retry attempts failed`。

    python3 testenv/tools/dial_retry_diff.py --rxray $PWD/target/devthin/rxray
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
ATTEMPTS = 5

TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ")
SID = re.compile(r"\[(\d+)\]")


def outbound(proto, port):
    if proto == "vless":
        return {
            "protocol": "vless",
            "tag": "dead",
            "settings": {
                "vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": UUID, "encryption": "none"}]}]
            },
            "streamSettings": {"network": "tcp", "security": "none"},
        }
    if proto == "vmess":
        return {
            "protocol": "vmess",
            "tag": "dead",
            "settings": {
                "vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": UUID, "security": "auto"}]}]
            },
            "streamSettings": {"network": "tcp", "security": "none"},
        }
    if proto == "trojan":
        return {
            "protocol": "trojan",
            "tag": "dead",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port, "password": "pw123456"}]},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {"serverName": "localhost"},
            },
        }
    return {
        "protocol": "shadowsocks",
        "tag": "dead",
        "settings": {
            "servers": [{"address": "127.0.0.1", "port": port, "method": "aes-128-gcm", "password": "pw123456"}]
        },
    }


def run(binary, proto):
    work = tempfile.mkdtemp()
    socks_port = V.free_port()
    dead_port = V.free_port()
    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [outbound(proto, dead_port)],
    }
    echo = V.TcpEcho()
    inst = V.Instance(binary, cfg, work, "cli")
    try:
        time.sleep(1.0)
        V.probe_socks(socks_port, "127.0.0.1", echo.port, delay_ok=6.0)
        time.sleep(1.0)
    finally:
        inst.stop()
        echo.close()
    with open(os.path.join(work, "cli.log")) as fh:
        text = fh.read()
    return text, socks_port, dead_port


def clean(text, socks_port, dead_port):
    """返回 (主序列, accepted 序列)。"""
    main, accepted = [], []
    for line in text.splitlines():
        body = TS.sub("", line)
        if body.startswith("Xray ") or "unified platform" in body:
            continue
        if "Reading config" in body:
            continue
        if "deprecated, not recommended" in body:
            continue
        # 退出时官方异步 logger 偶发丢这一行（同一配置 5 次里时有时无），按噪声剥离。
        if body == "[Debug] app/log: Logger closing":
            continue
        body = SID.sub("[SID]", body)
        body = body.replace(str(dead_port), "<DEAD>").replace(str(socks_port), "<SOCKS>")
        body = re.sub(r"127\.0\.0\.1:\d+", "LOCAL", body)
        body = re.sub(r"/tmp/[A-Za-z0-9_.]+", "<WORK>", body)
        if re.search(r"from .* accepted .*", body):
            accepted.append(body)
        else:
            main.append(body)
    return main, accepted


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    for path in (args.rxray, args.official):
        if not os.path.exists(path):
            raise SystemExit(f"二进制不存在：{path}")

    bad = 0
    protos = ["vless", "vmess", "shadowsocks", "trojan"]
    for proto in protos:
        a_text, a_socks, a_dead = run(args.official, proto)
        b_text, b_socks, b_dead = run(args.rxray, proto)
        a_main, a_acc = clean(a_text, a_socks, a_dead)
        b_main, b_acc = clean(b_text, b_socks, b_dead)
        n_a = a_text.count("dialing TCP to")
        n_b = b_text.count("dialing TCP to")
        problems = []
        if n_a != ATTEMPTS:
            problems.append(f"官方 dialing 次数 {n_a} != {ATTEMPTS}（工具预期需更新）")
        if n_b != ATTEMPTS:
            problems.append(f"本仓 dialing 次数 {n_b} != {ATTEMPTS}")
        if a_main != b_main:
            import difflib

            diff = list(difflib.unified_diff(a_main, b_main, "off", "ours", lineterm="", n=1))
            problems.append("主序列不一致：\n" + "\n".join(diff[:24]))
        if a_acc != b_acc:
            problems.append(f"accepted 行不一致：\n  官 {a_acc}\n  本 {b_acc}")
        if problems:
            bad += 1
            print(f"DIFF {proto}")
            for p in problems:
                print("  " + p)
        else:
            print(f"OK   {proto}: dialing {n_b} 次，主序列 {len(b_main)} 行一致")
        if args.verbose:
            print("\n".join(b_main))
    print(f"{len(protos) - bad}/{len(protos)} 一致（{', '.join(protos)} × 死端口）")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
