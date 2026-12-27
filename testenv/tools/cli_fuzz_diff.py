#!/usr/bin/env python3
"""命令行参数解析的随机组合对拍：随机拼 1~4 个参数，比较两边退出码与输出。

`cli_rc_e2e.py` 的用例是人挑的典型分支；这里随机拼接 flag（含未知 flag、
`-flag=value`、`--flag`、大小写变体、缺值、空串、多余位置参数），把解析器的
优先级和 usage 文案差异撞出来。

为避免真的起服务，只允许 `-test` / `-dump` / `-version` / `help` / `convert`
这类不会长期驻留的组合；README 里的 `run` 只作为「缺配置」的入口偶尔出现，
并且整体超时 6 秒。

    python3 testenv/tools/cli_fuzz_diff.py --rxray target/debug/rxray --rounds 200
"""

import argparse
import os
import random
import subprocess
import sys
import tempfile

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FLAGS = [
    "-test",
    "-dump",
    "-version",
    "-h",
    "--help",
    "-help",
    "help",
    "-c",
    "-confdir",
    "-format",
    "-config",
    "-conf",
    "-c=",
    "--c",
    "-C",
    "-",
    "--",
    "",
    "x.json",
    "nodir",
    "json",
    "yaml",
    "xml",
    "JSON",
    "stdin:",
    "convert",
    "convert pb",
    "convert json",
    "uuid",
    "extra",
]

# 这些组合会真的监听端口或读不到配置，超时/输出不确定，直接跳过。
SKIP_ANY = ("-c=x.json",)


def run(binary, argv, cwd, timeout=6.0):
    try:
        proc = subprocess.run(
            [binary] + argv,
            capture_output=True,
            text=True,
            errors="surrogateescape",
            cwd=cwd,
            timeout=timeout,
            env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    text = proc.stdout + proc.stderr
    # 版本横幅与日志时间戳两边格式不同，比较前抹掉。
    lines = []
    for line in text.splitlines():
        if line.startswith("Xray ") or "unified" in line:
            continue
        if line[:4].isdigit() and "/" in line[:10]:
            line = line.split(" ", 2)[-1]
        lines.append(line)
    return proc.returncode, "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20260101)
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="clifuzz")
    with open(os.path.join(work, "x.json"), "w") as fh:
        fh.write('{"log":{"loglevel":"warning"}}\n')
    diffs = 0
    try:
        for idx in range(args.rounds):
            seed = args.seed + idx
            rng = random.Random(seed)
            argv = [rng.choice(FLAGS) for _ in range(rng.randint(1, 4))]
            if any(f in argv for f in SKIP_ANY):
                continue
            a = run(args.official, argv, work)
            b = run(args.rxray, argv, work)
            if a == b:
                continue
            # 官方在首参数为空串 / 全由破折号组成时自己 panic（os.Args[1][0] 越界），
            # 本仓不复刻崩溃，这类归为 OFF_PANIC 不计差异。
            if "panic: runtime error" in a[1]:
                print(f"OFF_PANIC seed={seed} {argv}")
                continue
            a2 = run(args.official, argv, work)
            b2 = run(args.rxray, argv, work)
            if a2 == b2 or a2 == b or b2 == a:
                print(f"FLAKY seed={seed} {argv}")
                continue
            diffs += 1
            print(f"DIFF seed={seed} argv={argv}")
            print(f"  官方 rc={a[0]}: {a[1].strip()[:240].replace(chr(10), ' | ')}")
            print(f"  rxray rc={b[0]}: {b[1].strip()[:240].replace(chr(10), ' | ')}")
        print(f"\n共 {args.rounds} 轮，差异 {diffs} 条")
    finally:
        import shutil

        shutil.rmtree(work, ignore_errors=True)
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
