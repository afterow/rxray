#!/usr/bin/env python3
"""目录批扫对拍器：把同一目录下的配置逐个喂给官方 xray 与 rxray，比较 `-test` / `-dump`。

和 `config_diff.py` 的分工：那个是「内置用例集 + 精确断言」，适合进回归；
这个只是「拿一堆真实配置扫差异」，适合临时开新维度时手写样本后批量对拍。

用法：
    python3 testenv/tools/dir_diff.py /tmp/samples              # 只扫 .json
    python3 testenv/tools/dir_diff.py /tmp/samples --all        # 扫 .json/.yaml/.toml/.yml
    python3 testenv/tools/dir_diff.py /tmp/samples --dump       # 比 -dump 输出
    python3 testenv/tools/dir_diff.py /tmp/samples --rxray target/debug/rxray

归一化掉时间戳（含小数秒）、临时目录路径、asset 路径、版本横幅与 `[Info]` 行，
比较的是「有意义的那几行」。返回码也一起比。
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OFFICIAL = ROOT / "testenv" / "bin" / "xray"
ASSET = ROOT / "testenv" / "bin"


def norm(text: str) -> str:
    text = re.sub(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)?", "<ts>", text)
    text = re.sub(r"/tmp/[^\s:>\]]*", "<tmp>", text)
    text = re.sub(re.escape(str(ASSET)) + r"/[^\s:>\]]*", "<asset>", text)
    kept = []
    for line in text.splitlines():
        if (
            "Xray 26.11.9" in line
            or line.startswith("A unified platform")
            or "[Info]" in line
        ):
            continue
        kept.append(line.rstrip())
    return "\n".join(kept).strip()


def run(binary: pathlib.Path, flags, target: pathlib.Path):
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(ASSET))
    proc = subprocess.run(
        [str(binary)] + flags + ["-c", str(target)],
        cwd=str(binary.parent if binary == OFFICIAL else ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    return norm(proc.stdout + proc.stderr), proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("directory")
    ap.add_argument("--rxray", default=str(ROOT / "target" / "debug" / "rxray"))
    ap.add_argument("--all", action="store_true", help="同时扫 yaml/toml")
    ap.add_argument("--dump", action="store_true", help="比 -dump 而不是 -test")
    args = ap.parse_args()

    root = pathlib.Path(args.directory)
    suffixes = (".json", ".yaml", ".toml", ".yml") if args.all else (".json",)
    files = sorted(p for p in root.iterdir() if p.suffix in suffixes)
    if not files:
        print(f"目录里没有可扫的配置：{root}")
        return 2

    flags = ["-dump"] if args.dump else ["-test"]
    rxray = pathlib.Path(args.rxray)
    bad = 0
    for path in files:
        got, rc_got = run(rxray, flags, path)
        want, rc_want = run(OFFICIAL, flags, path)
        if got == want and rc_got == rc_want:
            print("OK  ", path.name, "|", got.replace("\n", " | ")[:70])
            continue
        bad += 1
        print("DIFF", path.name, "rc", rc_got, rc_want)
        print("  rx:", got.replace("\n", " | ")[:400])
        print("  go:", want.replace("\n", " | ")[:400])
    print(f"不一致 {bad} / {len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
