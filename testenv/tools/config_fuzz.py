#!/usr/bin/env python3
"""结构级变异对拍：把真实配置做合法 JSON 的随机变异，喂给两边看结论是否一致。

思路：`config_sweep.py` 只能证明「真实写法的配置」一致；口径偏差往往藏在写错的
配置里。这里对 `testenv/configs/` + `examples/` 的配置做**保持 JSON 合法**的变异
（删叶子键、键值类型互换、塞未知键、数值极值），两边跑 `-test`（或 `-dump`）后
逐行比较。不合法 JSON 的文案差异属于另一类问题（serde vs encoding/json），
故意不在此覆盖。

用法：
    python3 testenv/tools/config_fuzz.py [-n 200] [--dump] [--seed 1] [-k 关键词] [-m 1]
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RXRAY = str(ROOT / "target" / "debug" / "rxray")
DEFAULT_OFFICIAL = str(ROOT / "testenv" / "bin" / "xray")

BANNER_SKIP = ("Xray ", "A unified", "2026/", "Rxray ")
TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s?")
ODD_VALUES = [None, True, False, 0, -1, 65536, 1e9, "", "null", [], {}, [None], {"a": None}]


def configs(keyword: str) -> list[Path]:
    out: list[Path] = []
    for base in (ROOT / "testenv" / "configs", ROOT / "examples"):
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if p.suffix.lower() not in (".json", ".jsonc"):
                continue
            if keyword and keyword not in str(p.relative_to(ROOT)):
                continue
            out.append(p)
    return out


# 多重变异会叠加出很深的嵌套（`-m 3` 起偶见上百层），递归遍历必须设上限，
# 否则 `walk` 直接 RecursionError。真实配置远达不到这个深度。
MAX_WALK_DEPTH = 64


def walk(node, path=(), depth=0):
    """产出 (path, value)，path 是键/下标序列。"""
    if depth >= MAX_WALK_DEPTH:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            yield path + (k,), v
            yield from walk(v, path + (k,), depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield path + (i,), v
            yield from walk(v, path + (i,), depth + 1)


def get_parent(root, path):
    node = root
    for key in path[:-1]:
        node = node[key]
    return node


def mutate(root, rng: random.Random) -> tuple[object, str]:
    """返回 (变异后的配置, 变异说明)。"""
    spots = list(walk(root))
    if not spots:
        return root, "空配置"
    path, _ = rng.choice(spots)
    parent = get_parent(root, path)
    key = path[-1]
    kind = rng.choice(("drop", "retype", "unknown", "extreme"))
    label = ".".join(map(str, path))

    if kind == "drop":
        if isinstance(parent, dict):
            del parent[key]
        else:
            parent.pop(key)
        return root, f"删 {label}"
    if kind == "retype":
        parent[key] = copy.deepcopy(rng.choice(ODD_VALUES))
        return root, f"{label} = {json.dumps(parent[key], ensure_ascii=False)}"
    if kind == "unknown":
        if isinstance(parent, dict):
            parent["xUnknownKey"] = copy.deepcopy(rng.choice(ODD_VALUES))
            return root, f"{label} 旁加未知键"
        parent.append({"xUnknownKey": 1})
        return root, f"{label} 后加元素"
    parent[key] = rng.choice([2**31 - 1, -(2**31), 1.5, "999999999999999999999"])
    return root, f"{label} = {json.dumps(parent[key], ensure_ascii=False)}"


def run(binary: str, cfg: Path, dump: bool) -> tuple[int, list[str]]:
    args = [binary]
    args.append("-dump" if dump else "-test")
    args += ["-c", str(cfg)]
    env = dict(os.environ)
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    env["XRAY_LOCATION_ASSET"] = str(ROOT / "testenv" / "bin")
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=60, cwd=str(ROOT), env=env)
    except subprocess.TimeoutExpired:
        return -1, ["<超时>"]
    text = (p.stdout or "") + (p.stderr or "")
    # 与 config_diff.py 同一套归一化：时间戳、【可执行文件目录/资产目录】、Info 行。
    # 证书相对路径、geo 文件报错会带绝对路径，两边 exe 目录天然不同，不归一必假差异。
    dirs = [os.path.dirname(os.path.abspath(binary)), str(ROOT / "testenv" / "bin")]
    lines: list[str] = []
    for raw in text.splitlines():
        # 带时间戳的行是运行期日志（warning/Info），官方走异步 logger，行序与存在性
        # 本身就不稳定，整行丢弃；只比结论行。
        ln = raw.rstrip()
        for d in dirs:
            if d:
                ln = ln.replace(d, "<dirs>")
        if ln.startswith(BANNER_SKIP) or ln.startswith("[Info] "):
            continue
        if not ln.strip():
            continue
        lines.append(ln)
    return p.returncode, lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--count", type=int, default=200, help="变异份数")
    ap.add_argument("--dump", action="store_true", help="比较 -dump 而不是 -test")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("-k", "--keyword", default="", help="只取路径含该关键词的配置当种子")
    ap.add_argument(
        "-m",
        "--mutations",
        type=int,
        default=1,
        help="同一份配置上连续变异的次数（>1 制造组合错误）",
    )
    ap.add_argument("--rxray", default=DEFAULT_RXRAY)
    ap.add_argument("--official", default=DEFAULT_OFFICIAL)
    args = ap.parse_args()

    seeds = configs(args.keyword)
    if not seeds:
        raise SystemExit("没有可用种子配置")
    rng = random.Random(args.seed)
    diff = same = panicked = 0
    seen: set[str] = set()
    tmpdir = Path(tempfile.mkdtemp(prefix="fuzz-"))
    for i in range(args.count):
        seed = rng.choice(seeds)
        try:
            root = json.loads(seed.read_text(encoding="utf-8"))
        except Exception:
            continue
        # 连续变异：第一处决定「哪条错误先报」，后面的位置改变其余字段，
        # 用来暴露「组合形态下的报错顺序」差异。
        labels = []
        mutated = root
        for _ in range(max(1, args.mutations)):
            mutated, label = mutate(mutated, rng)
            labels.append(label)
        label = " + ".join(labels)
        cfg = tmpdir / f"m{i}.json"
        try:
            text = json.dumps(mutated, ensure_ascii=False)
        except (ValueError, RecursionError):
            # 多次变异可能把共享常量插成自引用，跳过这一例。
            continue
        cfg.write_text(text, encoding="utf-8")
        rc_a, out_a = run(args.rxray, cfg, args.dump)
        rc_b, out_b = run(args.official, cfg, args.dump)
        if rc_a == rc_b and out_a == out_b:
            same += 1
            continue
        # 官方在这类形态上会 nil 解引用 panic（rc=2），本仓不复刻崩溃，单独计数。
        if rc_b == 2 and any("panic:" in ln for ln in out_b):
            key = "\n".join(out_b[:2])
            if key not in seen:
                seen.add(key)
                panicked += 1
                print(f"PANIC {seed.relative_to(ROOT)}: {label}  (官方崩溃，不复刻)")
            continue
        key = "\n".join(out_b[:3])
        if key in seen:
            continue
        seen.add(key)
        diff += 1
        print(f"DIFF {seed.relative_to(ROOT)}: {label}  (rxray rc={rc_a} / official rc={rc_b})")
        for j in range(max(len(out_a), len(out_b))):
            a = out_a[j] if j < len(out_a) else "<无>"
            b = out_b[j] if j < len(out_b) else "<无>"
            if a != b:
                print(f"  rxray   : {a}")
                print(f"  official: {b}")
                break
    print(f"\n一致 {same} / 不一致 {diff}（去重后）/ 官方崩溃 {panicked}（不复刻）/ 共 {same + diff + panicked}")
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
