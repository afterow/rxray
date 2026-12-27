#!/usr/bin/env python3
"""`convert json` 的变异对拍：把 testenv/configs 里的配置按 fuzz 变异后，
先用**官方**转成 protobuf，再让两边把 pb 反序列化回 JSON，比较退出码与输出。

    python3 testenv/tools/convert_json_fuzz_diff.py --rxray target/debug/rxray --rounds 100

变异器与 `config_fuzz_diff.py` 共用；pb 统一由官方生成，保证差异只可能出在
pb → conf 结构体 → JSON 这条链上。
"""

import argparse
import base64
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


def run(binary, args, env, workdir, timeout=20.0):
    proc = subprocess.run(
        [binary] + args, capture_output=True, text=True, env=env, cwd=workdir, timeout=timeout
    )
    out = fz.clean(proc.stdout.splitlines(), os.path.dirname(os.path.abspath(binary)))
    err = fz.clean(proc.stderr.splitlines(), os.path.dirname(os.path.abspath(binary)))
    return proc.returncode, out, err


def compare(a, b):
    if a == b:
        return True
    # 只有 Warning 行不同：官方异步 logger 在失败退出时可能丢行。
    def split(t):
        keep, warn = [], []
        for line in (t[1] + "\n" + t[2]).split("\n"):
            (warn if "[Warning]" in line else keep).append(line)
        return "\n".join(keep), sorted(warn)

    if a[0] != b[0]:
        return False
    ak, aw = split(a)
    bk, bw = split(b)
    return ak == bk and aw != bw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--rounds", type=int, default=100)
    ap.add_argument("--seed", type=int, default=999001)
    ap.add_argument("--keep-dir", default="")
    ap.add_argument("--retry", type=int, default=4, help="官方建不出 pb 时换 sub-seed 重试次数")
    ap.add_argument("--types", choices=("both", "plain", "typed"), default="plain")
    args = ap.parse_args()

    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    sources = sorted(glob.glob(os.path.join(TESTENV, "configs", "*.json")))
    rng = random.Random(args.seed)
    suffixes = {"both": ("", "-t"), "plain": ("",), "typed": ("-t",)}[args.types]

    diffs = flaky = skipped = off_panics = 0
    for round_idx in range(args.rounds):
        seed = args.seed + round_idx
        rng = random.Random(seed)
        src = rng.choice(sources)
        try:
            with open(src) as fh:
                cfg = json.load(fh)
        except Exception:
            skipped += 1
            continue
        log = []
        fz.mutate(cfg, rng, log)
        raw = json.dumps(cfg, ensure_ascii=False)

        work = tempfile.mkdtemp()
        try:
            cfg_path = os.path.join(work, "c.json")
            with open(cfg_path, "w") as fh:
                fh.write(raw)
            pb = os.path.join(work, "in.pb")
            orc, _, _ = run(args.official, ["convert", "pb", "-o", pb, cfg_path], env, work)
            if orc != 0 or not os.path.exists(pb):
                # 官方都建不出 pb：换 sub-seed 再变异几次，尽量别浪费轮次。
                for k in range(1, args.retry + 1):
                    rng = random.Random(seed * 1000 + k)
                    src = rng.choice(sources)
                    try:
                        with open(src) as fh:
                            cfg = json.load(fh)
                    except Exception:
                        continue
                    log = []
                    fz.mutate(cfg, rng, log)
                    with open(cfg_path, "w") as fh:
                        fh.write(json.dumps(cfg, ensure_ascii=False))
                    if os.path.exists(pb):
                        os.remove(pb)
                    orc, _, _ = run(args.official, ["convert", "pb", "-o", pb, cfg_path], env, work)
                    if orc == 0 and os.path.exists(pb):
                        break
                if orc != 0 or not os.path.exists(pb):
                    skipped += 1
                    continue
            with open(pb, "rb") as fh:
                data = fh.read()
            tm = os.path.join(work, "tm.json")
            with open(tm, "w") as fh:
                json.dump(
                    {"type": "xray.core.Config", "value": base64.b64encode(data).decode()}, fh
                )

            def check():
                res = []
                for suffix in suffixes:
                    flags = ["convert", "json"] + (["-t"] if suffix else [])
                    res.append(
                        (run(args.official, flags + [tm], env, work),
                         run(args.rxray, flags + [tm], env, work))
                    )
                return res

            pairs = check()
            bad = [(a, b) for a, b in pairs if not compare(a, b)]
            if bad and any("panic: " in a[1] for a, _ in bad):
                off_panics += 1
                print(f"OFF_PANIC seed={seed} src={os.path.basename(src)}")
                continue
            if bad:
                # 首轮不一致重跑一轮，过滤异步日志竞态。
                pairs2 = check()
                bad2 = [(a, b) for a, b in pairs2 if not compare(a, b)]
                if not bad2:
                    flaky += 1
                    print(f"FLAKY seed={seed} src={os.path.basename(src)}（首轮不一致，重跑一致）")
                    continue
                if all(compare(a, b) is False and a[0] == b[0] for a, b in bad2) and all(
                    "\n".join(x for x in (a[1] + a[2]).split("\n") if "[Warning]" not in x)
                    == "\n".join(x for x in (b[1] + b[2]).split("\n") if "[Warning]" not in x)
                    for a, b in bad2
                ):
                    flaky += 1
                    print(f"FLAKY seed={seed} src={os.path.basename(src)}（仅 Warning 行不同）")
                    continue
                diffs += 1
                print(f"DIFF seed={seed} src={os.path.basename(src)}")
                print("  mut:", "; ".join(log)[:300])
                a, b = bad2[0]
                print(f"  off: rc={a[0]} out={len(a[1])}B {(a[1].strip()[:200]).replace(chr(10), ' | ')}")
                print(f"  our: rc={b[0]} out={len(b[1])}B {(b[1].strip()[:200]).replace(chr(10), ' | ')}")
                if args.keep_dir:
                    os.makedirs(args.keep_dir, exist_ok=True)
                    shutil.copy(cfg_path, os.path.join(args.keep_dir, f"seed{seed}.json"))
                    shutil.copy(pb, os.path.join(args.keep_dir, f"seed{seed}.pb"))
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print(
        f"\n共 {args.rounds} 轮（跳过 {skipped} 份），差异 {diffs} 条，"
        f"FLAKY {flaky} 条，官方 panic {off_panics} 条"
    )
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
