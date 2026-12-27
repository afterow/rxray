#!/usr/bin/env python3
"""help / usage 文本对拍。

对同一组参数分别跑官方 xray 与本仓 rxray，逐字符比较 stdout+stderr 与返回码。

用法:
  python3 testenv/tools/help_diff.py --rxray $PWD/target/debug/rxray [-k 关键词]
"""
import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")

COMMANDS = [
    "run", "version", "help", "uuid", "x25519", "tls", "convert", "pb", "json",
    "api", "circle", "certchain", "fetchcert", "geoip", "geosite", "wg", "v2ray",
    "loglevel", "adrules", "dns", "balancer", "metrics", "ramcache", "usage",
]

CASES = []
CASES.append(["help"])
for c in COMMANDS:
    CASES.append(["help", c])
    CASES.append([c, "-h"])
    CASES.append([c, "--help"])
    CASES.append([c, "help"])
CASES.append(["help", "convert", "pb"])
CASES.append(["help", "convert", "json"])
CASES.append(["help", "tls", "cert"])
CASES.append(["help", "tls", "ping"])
CASES.append(["help", "tls", "certchain"])
CASES.append(["help", "nonexistent"])
CASES.append(["help", "uuid", "extra"])
CASES.append(["tls", "help", "cert"])
CASES.append(["api", "help", "adi"])
CASES.append(["h"])
CASES.append(["--help"])
CASES.append(["-help"])
CASES.append(["help", "help"])


BANNER = re.compile(r"^Xray .*\nA unified platform for anti-censorship\.\n", re.M)
TSLOG = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ", re.M)
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
B64 = re.compile(r"[A-Za-z0-9_+/-]{43}=?")


def normalize(text):
    # 版本横幅行、带时间戳的日志行、随机 UUID / 43 字符密钥都是噪声。
    text = BANNER.sub("<banner>\n", text)
    text = TSLOG.sub("<ts> ", text)
    text = UUID.sub("<uuid>", text)
    text = B64.sub("<b64>", text)
    return text


def run(binary, argv, env):
    try:
        p = subprocess.run([binary] + argv, capture_output=True, timeout=15, env=env)
    except subprocess.TimeoutExpired:
        return (None, "<timeout>")
    out = (p.stdout or b"").decode("utf-8", "surrogateescape")
    err = (p.stderr or b"").decode("utf-8", "surrogateescape")
    return (p.returncode, normalize(out) + "\x00" + normalize(err))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", default=None, help="只跑参数里含该关键词的用例")
    args = ap.parse_args()

    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.join(ROOT, "testenv", "bin"))

    cases = [c for c in CASES if args.k is None or args.k in " ".join(c)]
    diff = 0
    for argv in cases:
        a = run(OFFICIAL, argv, env)
        b = run(args.rxray, argv, env)
        if a == b:
            continue
        diff += 1
        print(f"DIFF argv={argv!r}")
        print(f"  官方 rc={a[0]}:\n{a[1]!r}")
        print(f"  rxray rc={b[0]}:\n{b[1]!r}")
    print(f"\n共 {len(cases)} 条，差异 {diff} 条")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
