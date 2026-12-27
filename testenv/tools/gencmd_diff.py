#!/usr/bin/env python3
"""密钥/ID 生成类子命令的结构对拍：把随机串抹成占位符后，比较两边输出。

`uuid` / `wg` / `x25519` / `mlkem768` / `mldsa65` / `vlessenc` 的输出本身就是随机的，
不能逐字比；但「行数、标签、字段顺序、每段随机串的字节长度、JSON 结构」都是确定的，
而长度恰好能暴露密钥算法用错（x25519 的 32 字节 vs mlkem768 的 1184/1568 字节）。

做法：把 base64 / base64url 连续串（长度 >= 16）替换成 `<b64:字节数>`，
     UUID 替换成 `<uuid>`，再逐字符比较并打印首个不同的位置。

    python3 testenv/tools/gencmd_diff.py --rxray target/debug/rxray
"""

import argparse
import base64
import binascii
import os
import re
import subprocess
import sys

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
B64_RE = re.compile(r"[A-Za-z0-9_+/=\-]{16,}")


def decode_len(tok):
    """尽力还原 base64/base64url 串的原始字节数；解不出来时按长度估算。"""
    s = tok.replace("-", "+").replace("_", "/").rstrip("=")
    pad = "=" * (-len(s) % 4)
    try:
        return len(base64.b64decode(s + pad, validate=False))
    except (binascii.Error, ValueError):
        return (len(tok) * 3) // 4


PEM_RE = re.compile(r"(-----BEGIN ([A-Z0-9 ]+)-----)(.*?)(-----END \2-----)", re.S)


def _pem(m):
    """PEM 体按行计数：随机密钥会改变末行长度，行数才是确定的结构。"""
    body = [ln for ln in m.group(3).split("\n") if ln.strip()]
    return f"{m.group(1)}<pem:{len(body)}行>{m.group(4)}"


def normalize(text):
    text = PEM_RE.sub(_pem, text)
    text = UUID_RE.sub("<uuid>", text)
    return B64_RE.sub(lambda m: f"<b64:{decode_len(m.group(0))}>", text)


def run(binary, argv, timeout=30.0):
    proc = subprocess.run(
        [binary] + argv,
        capture_output=True,
        text=True,
        errors="surrogateescape",
        timeout=timeout,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
    )
    return proc.returncode, normalize(proc.stdout + proc.stderr)


COMMANDS = [
    ["uuid"],
    ["wg"],
    ["x25519"],
    ["mlkem768"],
    ["mldsa65"],
    ["vlessenc"],
    ["vlessenc", "auth"],
    # 确定性种子：全零 32 字节 seed 让 mldsa65 / mlkem768 / wg / x25519 输出可逐字比
    ["mldsa65", "-i", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["mlkem768", "-i", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["wg", "-i", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
    ["x25519", "-i", "SHJK7Ck1bVkFhL0r4N9xW0mATwC5m2PZFYpzWx1Q2R8"],
    ["uuid", "-i", "example"],
    # 位置参数与 -- 终止符：生成类命令一律忽略
    ["mldsa65", "--", "-i"],
    ["mlkem768", "extra"],
    ["wlkem768", "x"],
    ["vlessenc", "x"],
    # 非法 seed 的报错文案
    ["mldsa65", "-i", "bogus"],
    ["mlkem768", "-i", "bogus"],
    ["wg", "-i", "bogus"],
    ["x25519", "-i", "bogus"],
    ["base64"],
    ["base64", "encode"],
    ["base64", "decode"],
    ["base64", "encode", "aGVsbG8="],
    ["base64", "decode", "aGVsbG8="],
    ["base64", "decode", "!!!not-base64!!!"],
    ["base64", "bogus"],
    ["base64", "encode", "aGVsbG8=", "extra"],
    ["uuid", "-h"],
    ["wg", "-h"],
    ["x25519", "-h"],
    ["mlkem768", "-h"],
    ["mldsa65", "-h"],
    ["vlessenc", "-h"],
    ["tls", "-h"],
    ["tls", "bogus"],
    ["tls", "cert"],
    ["uuid", "bogus-sub"],
    ["help", "uuid"],
    ["help", "wg"],
    ["help", "vlessenc"],
    # 确定性输入：同一个种子/私钥必须给出同一个结果，可逐字比。
    ["uuid", "-i", "example"],
    ["uuid", "-i", ""],
    ["uuid", "-i"],
    ["uuid", "-i", "a" * 200],
    ["uuid", "-i", "中文示例"],
    ["x25519", "-i", "qFv4fYHYyo9dTaDyzkN_5hL7-Nvp2U_GSm2M9elX90o"],
    ["x25519", "-i", "qFv4fYHYyo9dTaDyzkN_5hL7-Nvp2U_GSm2M9elX90o", "--std-encoding"],
    ["x25519", "-i", "bad"],
    ["x25519", "-i", ""],
    ["x25519", "-i"],
    ["x25519", "--std-encoding"],
]


def first_diff(a, b):
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    args = ap.parse_args()

    diffs = 0
    for argv in COMMANDS:
        a = run(args.official, argv)
        b = run(args.rxray, argv)
        if a == b:
            print(f"OK   {' '.join(argv)}")
            continue
        # 生成类命令本身随机：多跑一次确认不是抖动。
        b2 = run(args.rxray, argv)
        if b2 == b and a == run(args.official, argv):
            pass
        diffs += 1
        print(f"DIFF {' '.join(argv)}  rc: 官方={a[0]} rxray={b[0]}")
        i = first_diff(a[1], b[1])
        print(f"  首个不同位置 {i}:")
        print(f"    官方 …{a[1][max(0, i - 40):i + 80]!r}")
        print(f"    rxray …{b[1][max(0, i - 40):i + 80]!r}")
    print(f"\n共 {len(COMMANDS)} 条命令，差异 {diffs} 条")
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
