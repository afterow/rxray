#!/usr/bin/env python3
"""`xray uuid` 子命令的 CLI 面与取值对拍。

覆盖两类：
- `-i <示例>`：官方 `UUIDCommand` 对 1..=30 字节输入按 UUIDv5（nil 命名空间）派生，
  >30 字节原样回 `Input must be within 30 bytes.`（退出码仍是 0）。形态集合与
  `uuid_normalize_diff.py` 相同，便于两条入口对照。
- 参数边界：缺 `-i` 的值（Go flag 的 `flag needs an argument: -i` + usage + 退出码 2）、
  未知 flag、多余位置参数、`-i` 重复（取最后一次）、`--help`/`-help`。
- 无 `-i` 或 `-i ""` 时输出随机 UUIDv4：不比较具体值，只比较退出码、格式与 version/
  variant 位（第 13 位 `4`、第 17 位属 `89ab`），两侧都归一化成 `<V4>`。

    python3 testenv/tools/uuid_cli_diff.py --rxray $PWD/target/devthin/rxray
"""

import argparse
import os
import re
import subprocess
import sys

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)

# 会输出随机 UUIDv4 的调用（值不可比，只比格式）。
RANDOM_CASES = [
    ["uuid"],
    ["uuid", "-i", ""],
    ["uuid", "extra"],
    ["uuid", "-i", "", "-i", ""],
]

CASES = [
    # 与 conf 侧同一批 id 形态。
    ("标准", ["uuid", "-i", "123e4567-e89b-12d3-a456-426614174000"]),
    ("大写", ["uuid", "-i", "123E4567-E89B-12D3-A456-426614174000"]),
    ("无连字符", ["uuid", "-i", "123e4567e89b12d3a456426614174000"]),
    ("短名 1 字节", ["uuid", "-i", "1"]),
    ("短名 1-2", ["uuid", "-i", "1-2"]),
    ("短名 30 字节", ["uuid", "-i", "a" * 30]),
    ("短名中文", ["uuid", "-i", "中文"]),
    ("短名 emoji", ["uuid", "-i", "😀"]),
    ("短名 10 字节", ["uuid", "-i", "not-a-uuid"]),
    ("31 字节", ["uuid", "-i", "a" * 31]),
    ("32 字节全 hex", ["uuid", "-i", "a" * 32]),
    ("33 字节全 hex", ["uuid", "-i", "a" * 33]),
    ("35 字节", ["uuid", "-i", "123e4567-e89b-12d3-a456-4266141740"]),
    ("37 字节", ["uuid", "-i", "c" * 37]),
    ("urn 前缀", ["uuid", "-i", "urn:uuid:123e4567-e89b-12d3-a456-426614174000"]),
    ("大括号", ["uuid", "-i", "{123e4567-e89b-12d3-a456-426614174000}"]),
    ("中括号", ["uuid", "-i", "[123e4567e89b12d3a456426614174000]"]),
    ("首尾空白", ["uuid", "-i", "  123e4567-e89b-12d3-a456-426614174000  "]),
    ("连字符错位", ["uuid", "-i", "123e4567-e89b12-d3-a456-426614174000"]),
    ("非 hex 字符", ["uuid", "-i", "zzze4567-e89b-12d3-a456-426614174000"]),
    # 参数边界（Go flag 解析）。
    ("缺 -i 值", ["uuid", "-i"]),
    ("未知 flag", ["uuid", "-c", "x"]),
    ("多余位置参数", ["uuid", "-i", "x", "extra"]),
    ("重复 -i 取末次", ["uuid", "-i", "x", "-i", "y"]),
    ("-i 值为 flag", ["uuid", "-i", "-i"]),
    ("--help", ["uuid", "--help"]),
    ("-help", ["uuid", "-help"]),
]


def run(binary, argv, env):
    proc = subprocess.run([binary] + argv, capture_output=True, text=True, env=env, timeout=30.0)
    return proc.returncode, proc.stdout, proc.stderr


def norm_random(rc, out, err):
    """随机 UUIDv4 归一化为 <V4>，顺便校验 version/variant 位；格式不对返回原文。"""
    lines = out.splitlines()
    if len(lines) == 1 and UUID4_RE.match(lines[0]):
        return rc, "<V4>\n", err
    return rc, out, err


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    args = ap.parse_args()
    for path in (args.rxray, args.official):
        if not os.path.exists(path):
            raise SystemExit(f"二进制不存在：{path}")
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}

    bad = 0
    total = 0
    for label, argv in CASES:
        total += 1
        a = run(args.official, argv, env)
        b = run(args.rxray, argv, env)
        if a != b:
            bad += 1
            print(f"DIFF {label} {argv}")
            print(f"  官 rc={a[0]} out={a[1]!r} err={a[2][-300:]!r}")
            print(f"  本 rc={b[0]} out={b[1]!r} err={b[2][-300:]!r}")
    for argv in RANDOM_CASES:
        total += 1
        a = norm_random(*run(args.official, argv, env))
        b = norm_random(*run(args.rxray, argv, env))
        if a != b:
            bad += 1
            print(f"DIFF 随机 {argv}")
            print(f"  官 rc={a[0]} out={a[1]!r} err={a[2][-300:]!r}")
            print(f"  本 rc={b[0]} out={b[1]!r} err={b[2][-300:]!r}")
    print(f"{total - bad}/{total} 一致（{len(CASES)} 个取值/参数用例 + {len(RANDOM_CASES)} 个随机 v4）")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
