#!/usr/bin/env python3
"""`convert pb` 的变异对拍：把 testenv/configs 里的配置按 fuzz 变异后转 protobuf，
比较退出码、stdout/stderr 与输出 .pb 的字节。

    python3 testenv/tools/convert_fuzz_diff.py --rxray target/debug/rxray --rounds 100

变异器与 `config_fuzz_diff.py` 共用，保证两边覆盖的形态一致。
"""

import argparse
import glob
import os
import random
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_fuzz_diff as fz  # noqa: E402

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def run_convert(binary, cfg_path, pb_path, env, timeout=20.0):
    """返回 (rc, stdout+stderr 规整文本, pb 字节)。"""
    cmd = [binary, "convert", "pb", "-outpbfile", pb_path, cfg_path]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout)
    exe_dir = os.path.dirname(os.path.abspath(binary))
    text = fz.clean((proc.stdout + proc.stderr).splitlines(), exe_dir)
    # 两个二进制写到不同文件名（避免互相覆盖），路径差异不是语义差异。
    text = text.replace(pb_path, "<PB>")
    text = text.replace(os.path.dirname(pb_path), "<WORK>")
    text = text.replace(cfg_path, "<CFG>")
    data = b""
    if os.path.exists(pb_path):
        with open(pb_path, "rb") as fh:
            data = fh.read()
    return proc.returncode, text, data


def split_warnings(text):
    """把 Warning 行单独拎出来：官方异步 logger 在失败退出时会丢这类行。"""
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
    if ak == bk and a[2] == b[2]:
        return False, True
    return False, False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--dir", default=os.path.join(TESTENV, "configs"))
    ap.add_argument("--rounds", type=int, default=100)
    ap.add_argument("--seed", type=int, default=20260101)
    ap.add_argument("--keep-dir", default="")
    args = ap.parse_args()

    if not os.path.exists(args.rxray):
        raise SystemExit(f"二进制不存在：{args.rxray}")
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    sources = sorted(glob.glob(os.path.join(args.dir, "*.json")))
    if not sources:
        raise SystemExit(f"没有找到配置：{args.dir}")

    diffs = 0
    skipped = 0
    flaky = 0
    off_panics = 0
    for i in range(args.rounds):
        seed = args.seed + i
        rng = random.Random(seed)
        src = rng.choice(sources)
        try:
            import json

            with open(src) as fh:
                cfg = json.load(fh)
        except Exception:
            skipped += 1
            continue
        log = []
        fz.mutate(cfg, rng, log)
        import json

        raw = json.dumps(cfg, ensure_ascii=False)

        def check():
            work = tempfile.mkdtemp()
            try:
                cfg_path = os.path.join(work, "c.json")
                with open(cfg_path, "w") as fh:
                    fh.write(raw)
                a = run_convert(args.official, cfg_path, os.path.join(work, "o.pb"), env)
                b = run_convert(args.rxray, cfg_path, os.path.join(work, "r.pb"), env)
                return a, b, cfg_path, work
            except BaseException:
                shutil.rmtree(work, ignore_errors=True)
                raise

        a, b, cfg_path, work = check()
        same, warn_only = compare(a, b)
        if not same and not warn_only and "panic: " in a[1]:
            # 官方自己 panic（如 `vnext: [null]` 触发 nil deref）：栈里含运行地址，
            # 本仓不可能逐字符复刻，按已知差异跳过。
            off_panics += 1
            print(f"OFF_PANIC seed={seed} src={os.path.basename(src)}")
            shutil.rmtree(work, ignore_errors=True)
            continue
        if not same and not warn_only:
            # 官方异步 logger 在失败退出时常丢 Warning / Debug 行，重跑一轮再看。
            a2, b2, _, work2 = check()
            shutil.rmtree(work2, ignore_errors=True)
            same, warn_only = compare(a2, b2)
            if same:
                flaky += 1
                print(f"FLAKY seed={seed} src={os.path.basename(src)}（首轮不一致，重跑一致）")
        if warn_only:
            # 只差 Warning 行：官方失败退出丢行，不计差异。
            same = True
            flaky += 1
            print(f"FLAKY seed={seed} src={os.path.basename(src)}（仅 Warning 行不同）")
        if same:
            shutil.rmtree(work, ignore_errors=True)
            continue
        diffs += 1
        print(f"DIFF seed={seed} src={os.path.basename(src)}")
        print("  mut:", "; ".join(log)[:300])
        print(f"  off: rc={a[0]} pb={len(a[2])}B {(a[1].strip()[:200]).replace(chr(10), ' | ')}")
        print(f"  our: rc={b[0]} pb={len(b[2])}B {(b[1].strip()[:200]).replace(chr(10), ' | ')}")
        if a[0] == b[0] and a[1] == b[1] and a[2] != b[2]:
            for j in range(min(len(a[2]), len(b[2]))):
                if a[2][j] != b[2][j]:
                    print(f"  首个字节差 @{j}: off={a[2][j]:02x} our={b[2][j]:02x}")
                    break
            else:
                print(f"  pb 长度不同：off={len(a[2])} our={len(b[2])}")
        if args.keep_dir:
            os.makedirs(args.keep_dir, exist_ok=True)
            keep = os.path.join(args.keep_dir, f"seed{seed}.json")
            shutil.copy(cfg_path, keep)
            print("  saved:", keep)
        shutil.rmtree(work, ignore_errors=True)

    print(f"\n共 {args.rounds} 轮（跳过 {skipped} 份非 JSON），差异 {diffs} 条，FLAKY {flaky} 条，官方 panic {off_panics} 条")
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
