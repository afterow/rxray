#!/usr/bin/env python3
"""扫真实配置：把目录下每个配置文件分别喂给 rxray 与官方二进制跑 `-test`，逐行 diff。

`config_diff.py` 跑的是手写的小用例，盯的是「单个字段的口径」；这个脚本跑的是仓库里
已经存在的大配置（`testenv/configs/`、`examples/`），盯的是「真实组合下有没有漏掉的
构建顺序 / 阶段 / 文案」。一条真实的 e2e 配置曾经暴露出 masque「not masque transport」
报在 Build 期而官方报在创建期，就是这里发现的问题。

用法：

    python3 testenv/tools/config_sweep.py                       # 扫默认目录
    python3 testenv/tools/config_sweep.py testenv/configs       # 只扫指定目录
    python3 testenv/tools/config_sweep.py -k masque             # 只跑文件名含关键词的
    python3 testenv/tools/config_sweep.py --dump                # 改比 `-dump` 输出
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_RXRAY = os.path.join(ROOT, "target", "debug", "rxray")
DEFAULT_OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")
DEFAULT_DIRS = ["testenv/configs", "examples"]


def normalize(text: str) -> str:
    """去掉时间戳与版本横幅，只留下结论与错误链。"""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("2026/") or s.startswith("Xray ") or s.startswith("A unified"):
            continue
        out.append(s)
    return "\n".join(out)


def run(binary: str, path: str, flag: list[str]) -> tuple[int, str]:
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = os.path.join(ROOT, "testenv", "bin")
    proc = subprocess.run(
        [binary, *flag, "-c", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=60,
        cwd=ROOT,
        env=env,
    )
    return proc.returncode, normalize(proc.stdout or "")


def drop_none(v):
    """TOML 没有 null：递归丢掉 None 字段（官方 conf 里缺省与显式 null 等价）。"""
    if isinstance(v, dict):
        return {k: drop_none(x) for k, x in v.items() if x is not None}
    if isinstance(v, list):
        return [drop_none(x) for x in v]
    return v


def convert_json(src: str, dst: str, fmt: str) -> None:
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    if fmt == "yaml":
        import yaml

        with open(dst, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, allow_unicode=True, sort_keys=False)
        return
    import tomli_w

    with open(dst, "wb") as f:
        tomli_w.dump(drop_none(data), f)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="*", default=None, help="要扫的目录（相对仓库根）")
    ap.add_argument("-k", "--keyword", default="", help="只跑文件名含该关键词的配置")
    ap.add_argument("--rxray", default=DEFAULT_RXRAY)
    ap.add_argument("--official", default=DEFAULT_OFFICIAL)
    ap.add_argument("--dump", action="store_true", help="比 `-dump` 输出而不是 `-test` 结论")
    ap.add_argument(
        "--convert",
        choices=["yaml", "toml"],
        help="先把 JSON 配置转成该格式再比对（覆盖 yaml/toml 解析路径）",
    )
    args = ap.parse_args()

    for p in (args.rxray, args.official):
        if not os.path.exists(p):
            raise SystemExit(f"二进制不存在：{p}")

    targets = []
    for d in args.dirs or DEFAULT_DIRS:
        base = d if os.path.isabs(d) else os.path.join(ROOT, d)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            if not name.endswith((".json", ".jsonc", ".toml", ".yaml", ".yml")):
                continue
            if args.keyword and args.keyword not in name:
                continue
            targets.append(os.path.join(base, name))
    if not targets:
        raise SystemExit("没有可扫的配置")

    tmpdir = None
    if args.convert:
        targets = [t for t in targets if t.endswith(".json")]
        tmpdir = tempfile.mkdtemp(prefix=f"cfg-sweep-{args.convert}-")
        converted = []
        for path in targets:
            rel = os.path.relpath(path, ROOT)
            dst = os.path.join(tmpdir, rel.replace(os.sep, "_") + f".{args.convert}")
            try:
                convert_json(path, dst, args.convert)
            except Exception as e:  # 转换不了的配置（含 null/特殊类型）跳过
                print(f"SKIP {rel}: {e}")
                continue
            converted.append(dst)
        targets = converted
        if not targets:
            raise SystemExit("没有可转换的配置")

    diff = 0
    for path in targets:
        rel = os.path.relpath(path, ROOT)
        try:
            flag = ["-dump"] if args.dump else ["-test"]
            rc_a, out_a = run(args.rxray, path, flag)
            rc_b, out_b = run(args.official, path, flag)
        except subprocess.TimeoutExpired:
            print(f"TIMEOUT {rel}")
            diff += 1
            continue
        if rc_a == rc_b and out_a == out_b:
            continue
        diff += 1
        print(f"\nDIFF {rel}  (rxray rc={rc_a} / official rc={rc_b})")
        a_lines, b_lines = out_a.splitlines(), out_b.splitlines()
        for i in range(max(len(a_lines), len(b_lines))):
            a = a_lines[i] if i < len(a_lines) else "<无>"
            b = b_lines[i] if i < len(b_lines) else "<无>"
            if a != b:
                print(f"  rxray   : {a}")
                print(f"  official: {b}")
    print(f"\n不一致 {diff} / 共 {len(targets)}")
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
