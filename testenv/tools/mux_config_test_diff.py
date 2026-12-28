#!/usr/bin/env python3
"""mux 配置面的 `-test` / `-dump` 文案对拍。

覆盖三块：
1. 出站 `mux` 的参数边界（缺省、concurrency 0/-1/1/极大、xudpConcurrency -1/0、
   xudpProxyUDP443 非法、未知键）；
2. 四个协议出站带 mux 的配置校验（vless / vmess / trojan / shadowsocks）；
3. 上述配置的 `-dump` 输出是否逐字一致。

判据：退出码 + 去掉横幅、时间戳、临时路径后的输出逐字相同。

用法：python3 testenv/tools/mux_config_test_diff.py --rxray /abs/path/rxray
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")
ASSET = os.path.join(ROOT, "testenv", "bin")

SOCKS_IN = {
    "listen": "127.0.0.1",
    "port": 10808,
    "protocol": "socks",
    "settings": {"udp": True},
}

MUX_CASES = {
    "mux 无参数": {"enabled": True},
    "mux enabled false": {"enabled": False, "concurrency": 8},
    "mux concurrency 0": {"enabled": True, "concurrency": 0},
    "mux concurrency -1": {"enabled": True, "concurrency": -1},
    "mux concurrency 1": {"enabled": True, "concurrency": 1},
    "mux concurrency 巨大": {"enabled": True, "concurrency": 1000000},
    "xudp -1": {"enabled": True, "xudpConcurrency": -1},
    "xudp 0": {"enabled": True, "xudpConcurrency": 0},
    "xudp443 非法": {"enabled": True, "xudpProxyUDP443": "maybe"},
    "mux 未知键": {"enabled": True, "zzz": 1},
}

PROTO_OUT = {
    "vless": {
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "x"}]}]},
    },
    "vmess": {
        "protocol": "vmess",
        "settings": {
            "vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "x"}]}]
        },
    },
    "trojan": {
        "protocol": "trojan",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 443, "password": "p"}]},
    },
    "shadowsocks": {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": 443, "method": "aes-256-gcm", "password": "p"}]},
    },
}


def norm(text, tmp):
    text = text.replace(OFFICIAL, "BIN").replace(tmp, "TMP")
    text = re.sub(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ ", "", text)
    out = []
    for line in text.splitlines():
        if line.startswith("Xray 26.11.9") or "A unified platform" in line:
            continue
        out.append(line.rstrip())
    return "\n".join(l for l in out if l.strip())


def run(binary, args, tmp):
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    r = subprocess.run([binary] + args, capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, norm(r.stdout + r.stderr, tmp)


def build(name):
    """返回 (配置, 说明)。配置里出站一律按 name 里给出的形态生成。"""
    if name in MUX_CASES:
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [SOCKS_IN],
            "outbounds": [{"protocol": "freedom", "settings": {}, "mux": MUX_CASES[name]}],
        }
    proto = PROTO_OUT[name]
    out = dict(proto)
    out["mux"] = {"enabled": True, "concurrency": 8, "xudpConcurrency": 4}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [SOCKS_IN],
        "outbounds": [out],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "c.json")
    total = ok = 0
    for name in list(MUX_CASES) + list(PROTO_OUT):
        cfg = build(name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        for mode in (["-test", "-c", path], ["-dump", "-c", path]):
            tag = "test" if mode[0] == "-test" else "dump"
            total += 1
            # 官方 `-test` 成功退出时异步 logger 偶发丢 Info/Warning 行（同一配置连跑 5 次
            # 会有 1 次只剩 3 行），比对失败就重试，最多 4 次；任一次逐字相同即算一致。
            for _ in range(4):
                base = run(OFFICIAL, mode, tmp)
                got = run(mine, mode, tmp)
                if base == got:
                    break
            if base == got:
                ok += 1
                print(f"OK   [{tag}] {name}")
            else:
                print(f"DIFF [{tag}] {name}")
                print("   官方:", base[0], repr(base[1])[:600])
                print("   本仓:", got[0], repr(got[1])[:600])
    print(f"TOTAL {ok}/{total} 一致")
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
