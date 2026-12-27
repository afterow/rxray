#!/usr/bin/env python3
"""`-confdir` 多文件合并的变异对拍：把 testenv/configs 里抽出的几份配置各自变异后
写进同一个临时目录，两边跑 `-test` / `-dump`，比较退出码与输出文本。

    python3 testenv/tools/confdir_fuzz_diff.py --rxray target/debug/rxray --rounds 60

同一份临时目录喂两边，路径与位置信息天然一致；变异器与 `config_fuzz_diff.py` 共用。
"""

import argparse
import glob
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_fuzz_diff as fz  # noqa: E402

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run(binary, mode, argv, env, cwd, timeout=25.0):
    proc = subprocess.run(
        [binary, mode] + argv, capture_output=True, text=True, env=env, cwd=cwd, timeout=timeout
    )
    text = fz.clean((proc.stdout + proc.stderr).splitlines(), os.path.dirname(os.path.abspath(binary)))
    return proc.returncode, text


def split_warnings(text):
    keep, warn = [], []
    for line in text.split("\n"):
        (warn if "[Warning]" in line else keep).append(line)
    return "\n".join(keep), sorted(warn)


def compare(a, b):
    """返回 (是否一致, 是否仅 Warning 不同)。"""
    if a == b:
        return True, False
    if a[0] != b[0]:
        return False, False
    ak, aw = split_warnings(a[1])
    bk, bw = split_warnings(b[1])
    if ak == bk:
        return False, True
    return False, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--rounds", type=int, default=60)
    ap.add_argument("--seed", type=int, default=995001)
    ap.add_argument("--files", type=int, default=2, help="每轮合并的配置文件数")
    ap.add_argument("--mode", choices=["both", "test", "dump"], default="both")
    ap.add_argument("--keep-dir", default="")
    args = ap.parse_args()

    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    sources = sorted(glob.glob(os.path.join(TESTENV, "configs", "*.json")))
    modes = {"both": ["-test", "-dump"], "test": ["-test"], "dump": ["-dump"]}[args.mode]

    diffs = flaky = skipped = 0
    for idx in range(args.rounds):
        seed = args.seed + idx
        rng = random.Random(seed)
        picked = rng.sample(sources, min(args.files, len(sources)))
        work = tempfile.mkdtemp()
        try:
            confdir = os.path.join(work, "d")
            os.makedirs(confdir)
            log = []
            ok = True
            for n, src in enumerate(picked):
                try:
                    with open(src) as fh:
                        cfg = json.load(fh)
                except Exception:
                    ok = False
                    break
                fz.mutate(cfg, rng, log)
                with open(os.path.join(confdir, f"{n:02d}.json"), "w") as fh:
                    fh.write(json.dumps(cfg, ensure_ascii=False))
            if not ok:
                skipped += 1
                continue

            def check():
                return [(m, run(args.official, m, ["-confdir", confdir], env, work),
                         run(args.rxray, m, ["-confdir", confdir], env, work)) for m in modes]

            res = check()
            bad = [(m, a, b) for m, a, b in res if not compare(a, b)]
            if bad:
                res2 = check()
                bad2 = [(m, a, b) for m, a, b in res2 if not compare(a, b)]
                if not bad2:
                    flaky += 1
                    print(f"FLAKY seed={seed}（首轮不一致，重跑一致）")
                    continue
                if all(compare(a, b)[1] for _, a, b in bad2):
                    flaky += 1
                    print(f"FLAKY seed={seed}（仅 Warning 行不同）")
                    continue
                diffs += 1
                print(f"DIFF seed={seed} 来源={[os.path.basename(p) for p in picked]}")
                print("  mut:", "; ".join(log)[:300])
                m, a, b = bad2[0]
                print(f"  mode={m} rc: 官方={a[0]} rxray={b[0]}")
                print(f"  官方: {a[1].strip()[:220].replace(chr(10), ' | ')}")
                print(f"  rxray: {b[1].strip()[:220].replace(chr(10), ' | ')}")
                if args.keep_dir:
                    os.makedirs(args.keep_dir, exist_ok=True)
                    dst = os.path.join(args.keep_dir, f"seed{seed}")
                    shutil.rmtree(dst, ignore_errors=True)
                    shutil.copytree(confdir, dst)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print(f"\n共 {args.rounds} 轮（跳过 {skipped} 份），差异 {diffs} 条，FLAKY {flaky} 条")
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
