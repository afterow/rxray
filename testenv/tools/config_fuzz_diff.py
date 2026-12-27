#!/usr/bin/env python3
"""随机变异 fuzz 对拍：把真实配置改坏，比较 rxray 与官方 `xray` 的 `-dump` / `-test`。

为什么单独一个脚本：`config_diff.py` 的用例是人挑的，覆盖的是「已知会出问题」的
位置；fuzz 用固定种子在 299 份真实配置上做结构变异（改值类型、删键、重复键、
未知键、键名大小写），能撞到没人想到的组合，把新差异暴露出来再固化成用例。

用法：
    python3 testenv/tools/config_fuzz_diff.py --rxray $PWD/target/debug/rxray
    python3 testenv/tools/config_fuzz_diff.py --rxray ... --rounds 500 --seed 20260101
    python3 testenv/tools/config_fuzz_diff.py --rxray ... --keep-dir /tmp/rc/fuzz
    python3 testenv/tools/config_fuzz_diff.py --rxray ... --mode test     # 只跑 -test

已知噪音（不计差异）：
- 官方运行期 `[Debug] app/log: Logger started` / `creating stream worker` 行：本仓不打；
- 弃用告警（`is deprecated, not recommended`）走官方异步 logger，随退出竞态丢行；
- `Reading config` 行同样是异步 logger，偶发丢失；
- 其余 `[Info]` 行（如 finalmask xdns 的 `infra/conf: <name>. <cap>`）同属异步 logger，
  成功/失败退出时都可能丢行，一并按噪音过滤；
- 官方在部分输入上直接 panic（SIGSEGV），本仓正常报错，不复刻 panic。
"""
import argparse
import glob
import copy
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
TS = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ ")

VALUES = [
    0, 1, -1, 65536, 1.5, "", "x", True, False, None,
    [], {}, [1], {"a": 1}, "1-2", "env:NOPE",
]

# 结构格外别扭的值：嵌套数组/对象、数值与字符串边界、非法 UUID、NUL 与超长串。
# 用来逼出解码期的类型错文案、范围检查与 Go 数值转换差异。
SHAPES = [
    [[1]], [[]], [{}, {}], {"a": [{}]}, {"vnext": [[]]}, {"users": [[]]},
    {"servers": [[]]}, {"clients": [[]]}, 0, -1, 65535, 65536, 4294967296,
    1e308, "", "0", "-1", "65536", "env:", "env:", "zz", "not-a-uuid",
    "a" * 300, "\u0000", "\u0000x", " ", "\n",
]


def clean(lines, exe_dir=None):
    keep = []
    for line in lines:
        body = TS.sub("", line)
        if body.startswith("Xray ") or "unified" in body:
            continue
        if body.startswith("[Debug]"):
            continue
        if "Reading config" in body:
            continue
        # 官方 Info 走异步 logger：`Reading config`、xdns 的 `<name>. <cap>` 等都会随
        # 退出竞态丢行（实测 4/6~5/6 可见），按测量噪音过滤。
        if body.startswith("[Info]"):
            continue
        if "is deprecated" in body or "deprecated, not recommended" in body:
            continue
        # 证书/密钥的相对路径按各自可执行文件目录解析（`platform.GetCertLocation`），
        # 两个二进制所在目录不同，绝对路径前缀必然不同，规整成同一个占位符。
        if exe_dir:
            body = body.replace(exe_dir + os.sep, "<EXEDIR>/")
        keep.append(body)
    return "\n".join(keep)


def run(binary, args, env):
    proc = subprocess.run([binary] + args, capture_output=True, text=True, env=env)
    exe_dir = os.path.dirname(os.path.abspath(binary))
    text = clean((proc.stdout + proc.stderr).splitlines(), exe_dir)
    if "panic: runtime error" in text:
        return "PANIC", text
    return proc.returncode, text


def paths(node, prefix=()):
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            out.append(prefix + (k,))
            out.extend(paths(v, prefix + (k,)))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            out.append(prefix + (i,))
            out.extend(paths(v, prefix + (i,)))
    return out


def get(node, path):
    for p in path:
        node = node[p]
    return node


def set_path(node, path, value):
    try:
        for p in path[:-1]:
            node = node[p]
        node[path[-1]] = value
    except (TypeError, KeyError, IndexError):
        pass


def warn_only(a, b):
    """退出码一致、只有 Warning 行不同 → 视为抖动。"""
    if a[0] != b[0]:
        return False

    def split(t):
        keep, warn = [], []
        for line in t[1].split("\n"):
            (warn if "[Warning]" in line else keep).append(line)
        return "\n".join(keep), sorted(warn)

    ak, aw = split(a)
    bk, bw = split(b)
    return ak == bk


def mutate(cfg, rng, log):
    ps = [p for p in paths(cfg) if p]
    if not ps:
        return
    for _ in range(rng.randint(1, 3)):
        kind = rng.choice(["value", "delete", "unknown", "swapcase", "shape"])
        path = rng.choice(ps)
        try:
            parent = get(cfg, path[:-1]) if len(path) > 1 else cfg
        except (KeyError, IndexError, TypeError):
            continue
        key = path[-1]
        if kind == "value":
            set_path(cfg, path, rng.choice(VALUES))
            log.append(f"value {path}")
        elif kind == "delete":
            if isinstance(parent, dict):
                parent.pop(key, None)
                log.append(f"delete {path}")
            elif isinstance(parent, list) and isinstance(key, int) and key < len(parent):
                parent.pop(key)
                log.append(f"delete {path}")
        elif kind == "unknown" and isinstance(parent, dict):
            parent["xUnknown" + str(rng.randint(0, 9))] = rng.choice(VALUES)
            log.append(f"unknown {path[:-1]}")
        elif kind == "shape":
            set_path(cfg, path, copy.deepcopy(rng.choice(SHAPES)))
            log.append(f"shape {path}")
        elif kind == "swapcase" and isinstance(parent, dict) and isinstance(key, str):
            newk = key.upper() if key.islower() else key.lower()
            if newk != key and newk not in parent:
                try:
                    parent[newk] = parent.pop(key)
                except KeyError:
                    continue
                log.append(f"swapcase {key}->{newk}")


def text_level_dup(raw, rng):
    """在文本层造一个重复键：把一个 `"key": <scalar|object|array>` 片段复制到顶层开头。"""
    found = list(
        re.finditer(
            r'"([A-Za-z0-9_]+)"\s*:\s*(\{[^{}]*\}|\[[^\[\]]*\]|"[^"]*"|\d+|true|false|null)',
            raw,
        )
    )
    if not found:
        return raw, None
    frag = rng.choice(found[:40]).group(0)
    idx = raw.find("{")
    if idx < 0:
        return raw, None
    return raw[: idx + 1] + frag + "," + raw[idx + 1 :], frag


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--dir", default=os.path.join(TESTENV, "configs"))
    ap.add_argument("--rounds", type=int, default=120)
    ap.add_argument("--seed", type=int, default=20260101)
    ap.add_argument("--mode", choices=["both", "test", "dump"], default="both")
    ap.add_argument("--keep-dir", default="", help="差异配置的保存目录（默认临时目录）")
    args = ap.parse_args()

    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    sources = sorted(glob.glob(os.path.join(args.dir, "*.json")))
    if not sources:
        print(f"没有找到配置：{args.dir}", file=sys.stderr)
        return 2
    modes = {"both": [["-dump"], ["-test"]], "test": [["-test"]], "dump": [["-dump"]]}[args.mode]

    diffs = 0
    skipped = 0
    for i in range(args.rounds):
        seed = args.seed + i
        rng = random.Random(seed)
        src = rng.choice(sources)
        try:
            with open(src) as fh:
                cfg = json.load(fh)
        except Exception:
            skipped += 1
            continue
        log = []
        mutate(cfg, rng, log)
        raw = json.dumps(cfg, ensure_ascii=False)
        if rng.random() < 0.3:
            raw, frag = text_level_dup(raw, rng)
            if frag:
                log.append("dup " + frag[:40])
        work = tempfile.mkdtemp(dir=os.path.dirname(args.keep_dir) or None if args.keep_dir else None)
        try:
            path = os.path.join(work, "c.json")
            with open(path, "w") as fh:
                fh.write(raw)
            for mode in modes:
                # 官方异步 logger 在失败退出时会丢行，同一份输入重跑也可能不一样；
                # 连续 3 次都不一致才算真差异。
                bad = None
                for _ in range(3):
                    a = run(args.official, mode + ["-c", path], env)
                    b = run(args.rxray, mode + ["-c", path], env)
                    if a[0] == "PANIC" and b[0] != 0:
                        bad = None
                        break
                    if a == b or warn_only(a, b):
                        bad = None
                        break
                    bad = (a, b)
                if bad is None:
                    continue
                a, b = bad
                diffs += 1
                print(f"DIFF seed={seed} src={os.path.basename(src)} mode={mode[0]}")
                print("  mut:", "; ".join(log)[:300])
                print(f"  off: rc={a[0]}", a[1].strip()[:300].replace("\n", " | "))
                print(f"  our: rc={b[0]}", b[1].strip()[:300].replace("\n", " | "))
                if args.keep_dir:
                    os.makedirs(args.keep_dir, exist_ok=True)
                    keep = os.path.join(
                        args.keep_dir, f"seed{seed}-{mode[0].strip('-')}.json"
                    )
                    shutil.copy(path, keep)
                    print("  saved:", keep)
                break
        finally:
            shutil.rmtree(work, ignore_errors=True)

    print(f"\n共 {args.rounds} 轮（跳过 {skipped} 份非 JSON），差异 {diffs} 条")
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
