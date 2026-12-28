#!/usr/bin/env python3
"""vless/vmess 账号 id 的 UUID 规范化对拍（`common/uuid.ParseString` 语义）。

覆盖官方 `ParseString` 的三条分支：
- 1..=30 字节短名 → UUIDv5（SHA-1、nil 命名空间）派生；
- 32..=36 字节 → 按 8-4-4-4-12 逐字节 hex 解码（连字符只允许落在 4/6/8/10 字节之后）；
- 其余长度（0、31、37+）→ `common/uuid: invalid UUID: <原文>`；
另有缺 id、id 非字符串、urn:/大括号/空白包裹等形态。每个形态在 vless 出站、vmess 出站、
vless 入站、vmess 入站四处各跑一次 `convert pb`，比较退出码、输出文本与 .pb 字节。

    python3 testenv/tools/uuid_normalize_diff.py --rxray $PWD/target/devthin/rxray
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_fuzz_diff as fz  # noqa: E402

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def clean(text, exe_dir, work, pb_path):
    """复用 convert fuzz 的归一化：去横幅/时间戳/临时路径，只留可逐字比较的内容。"""
    out = fz.clean(text.splitlines(), exe_dir)
    out = out.replace(pb_path, "<PB>").replace(os.path.dirname(pb_path), "<WORK>")
    out = out.replace(work, "<WORK>")
    return out.strip("\n")


def make_config(where, ident, missing=False):
    """where ∈ {"vless-out", "vmess-out", "vless-in", "vmess-in"}。"""
    if missing:
        user = {"encryption": "none"} if where.startswith("vless") else {"security": "auto"}
    elif where.startswith("vless"):
        user = {"id": ident}
        if where == "vless-out":
            user["encryption"] = "none"
    else:
        user = {"id": ident, "security": "auto"}
    if where == "vless-out":
        cfg = {
            "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [user]}]},
                }
            ],
        }
    elif where == "vmess-out":
        cfg = {
            "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vmess",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [user]}]},
                }
            ],
        }
    elif where == "vless-in":
        cfg = {
            "inbounds": [
                {
                    "tag": "proxy",
                    "listen": "127.0.0.1",
                    "port": 10808,
                    "protocol": "vless",
                    "settings": {"clients": [user], "decryption": "none"},
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
    else:
        cfg = {
            "inbounds": [
                {
                    "tag": "proxy",
                    "listen": "127.0.0.1",
                    "port": 10808,
                    "protocol": "vmess",
                    "settings": {"clients": [user]},
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
    cfg["log"] = {"loglevel": "warning"}
    return cfg


def run(binary, cfg, work, name, env, mode="convert"):
    cfg_path = os.path.join(work, f"{name}.json")
    pb_path = os.path.join(work, f"{name}.pb")
    with open(cfg_path, "w") as fh:
        json.dump(cfg, fh, ensure_ascii=False)
    argv = {
        "convert": ["convert", "pb", "-outpbfile", pb_path, cfg_path],
        # `-test` 与 `-dump` 走同一条 Build 链，正好用来核对「id 派生后」两种输出。
        "test": ["-test", "-c", cfg_path],
        "dump": ["-dump", "-c", cfg_path],
    }[mode]
    proc = subprocess.run(
        [binary] + argv,
        capture_output=True,
        text=True,
        env=env,
        timeout=30.0,
    )
    exe_dir = os.path.dirname(os.path.abspath(binary))
    text = clean(proc.stdout + proc.stderr, exe_dir, work, pb_path)
    data = b""
    if os.path.exists(pb_path):
        with open(pb_path, "rb") as fh:
            data = fh.read()
    return proc.returncode, text, data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    for path in (args.rxray, args.official):
        if not os.path.exists(path):
            raise SystemExit(f"二进制不存在：{path}")
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}

    ids = [
        ("标准", "123e4567-e89b-12d3-a456-426614174000"),
        ("大写", "123E4567-E89B-12D3-A456-426614174000"),
        ("无连字符", "123e4567e89b12d3a456426614174000"),
        ("短名 1 字节", "1"),
        ("短名 2 字节", "ab"),
        ("短名 1-2", "1-2"),
        ("短名 30 字节", "a" * 30),
        ("短名中文", "中文"),
        ("短名 emoji", "😀"),
        ("短名 10 字节", "not-a-uuid"),
        ("31 字节", "a" * 31),
        ("35 字节", "123e4567-e89b-12d3-a456-4266141740"),
        ("37 字节", "c" * 37),
        ("空串", ""),
        ("urn 前缀", "urn:uuid:123e4567-e89b-12d3-a456-426614174000"),
        ("大括号", "{123e4567-e89b-12d3-a456-426614174000}"),
        ("中括号", "[123e4567e89b12d3a456426614174000]"),
        ("首尾空白", "  123e4567-e89b-12d3-a456-426614174000  "),
        ("连字符错位", "123e4567-e89b12-d3-a456-426614174000"),
        ("非 hex 字符", "zzze4567-e89b-12d3-a456-426614174000"),
        ("缺 id", None),
    ]
    wheres = ["vless-out", "vmess-out", "vless-in", "vmess-in"]
    modes = ["convert", "test", "dump"]
    total = 0
    bad = 0
    for mode in modes:
      for where in wheres:
        for label, ident in ids:
            total += 1
            cfg = make_config(where, ident, missing=ident is None)
            work_o = tempfile.mkdtemp()
            work_r = tempfile.mkdtemp()
            try:
                a = run(args.official, cfg, work_o, "c", env, mode)
                b = run(args.rxray, cfg, work_r, "c", env, mode)
            finally:
                shutil.rmtree(work_o, ignore_errors=True)
                shutil.rmtree(work_r, ignore_errors=True)
            # `convert` 还要比 .pb 字节；`-test`/`-dump` 只比文本。
            same = a[0] == b[0] and a[1] == b[1] and (mode != "convert" or a[2] == b[2])
            if not same:
                bad += 1
                print(f"DIFF [{mode}] {where}/{label}")
                print(f"  官 rc={a[0]} {a[1][-400:]!r} pb={len(a[2])}B")
                print(f"  本 rc={b[0]} {b[1][-400:]!r} pb={len(b[2])}B")
    print(f"{total - bad}/{total} 一致（convert / -test / -dump × 4 个位置 × {len(ids)} 种 id）")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
