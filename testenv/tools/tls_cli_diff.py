#!/usr/bin/env python3
"""tls 子命令 CLI 面对拍：参数校验、错误文案、文件缺失等不依赖网络的路径。

证书/密钥类随机输出做归一化（PEM 块、base64 长串、日期行）。
用法: python3 testenv/tools/tls_cli_diff.py --rxray $PWD/target/debug/rxray
"""
import argparse, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")

PEM = re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S)
B64 = re.compile(r"[A-Za-z0-9_+/-]{16,}=?")
DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}T[\d:.]+Z\b")


def norm(s):
    s = PEM.sub("<pem>", s)
    s = DATE.sub("<date>", s)
    s = B64.sub("<b64>", s)
    return s


def run(binary, argv, env, cwd):
    p = subprocess.run([binary] + argv, capture_output=True, timeout=30, env=env, cwd=cwd)
    return (p.returncode, norm((p.stdout or b"").decode("utf-8", "surrogateescape")),
            norm((p.stderr or b"").decode("utf-8", "surrogateescape")))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    args = ap.parse_args()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.join(ROOT, "testenv", "bin"))
    cases = [
        ["tls"], ["tls", "bogus"], ["tls", "cert"], ["tls", "ping"], ["tls", "hash"],
        ["tls", "ech"], ["tls", "cert", "-h"], ["tls", "ping", "-h"], ["tls", "hash", "-h"],
        ["tls", "ech", "-h"],
        ["tls", "cert", "--cert="], ["tls", "cert", "--domain="], ["tls", "cert", "-ca"],
        ["tls", "cert", "--expire=bogus"], ["tls", "cert", "--expire="],
        ["tls", "cert", "extra"], ["tls", "cert", "--", "x"],
        ["tls", "ping", "--domain"], ["tls", "ping", "--domain="],
        ["tls", "ping", "--domain=127.0.0.1:1"],
        ["tls", "hash", "nofile.pem"], ["tls", "hash", "--", "nofile.pem"],
        ["tls", "hash", "/"], ["tls", "ech", "--domain="],
        ["tls", "-h"], ["tls", "--help"],
    ]
    with tempfile.TemporaryDirectory() as d:
        diff = 0
        for argv in cases:
            a = run(OFFICIAL, argv, env, d)
            b = run(args.rxray, argv, env, d)
            if a == b:
                continue
            diff += 1
            print(f"DIFF argv={argv!r}")
            print(f"  官方 rc={a[0]} out={a[1]!r} err={a[2]!r}")
            print(f"  rxray rc={b[0]} out={b[1]!r} err={b[2]!r}")
        print(f"\n共 {len(cases)} 条，差异 {diff} 条")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
