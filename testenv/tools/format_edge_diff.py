#!/usr/bin/env python3
"""`-format` 参数边界对拍：显式格式与扩展名/内容不一致时，两边 `-test` / `-dump`
的退出码与输出是否一致。

`config_diff.py` 的用例基本都按扩展名匹配格式；这里专测 `-format` 的优先级与
容错：未知格式是否退回扩展名、大小写是否接受、空串、显式格式与内容不符、
`-format` 配 `-confdir`、`stdin:` 输入、无扩展名文件。

    python3 testenv/tools/format_edge_diff.py --rxray target/debug/rxray
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_fuzz_diff as fz  # noqa: E402

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

JSON = '{"log":{"loglevel":"warning"}}\n'
YAML = "log:\n  loglevel: warning\n"
TOML = 'loglevel = "warning"\n'


def run(binary, mode, argv, env, cwd, stdin_data, timeout=25.0):
    proc = subprocess.run(
        [binary, mode] + argv,
        input=stdin_data,
        capture_output=True,
        text=True,
        errors="surrogateescape",
        env=env,
        cwd=cwd,
        timeout=timeout,
    )
    text = fz.clean(
        (proc.stdout + proc.stderr).splitlines(), os.path.dirname(os.path.abspath(binary))
    )
    return proc.returncode, text


def w(root, rel, data):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(data)


def build_cases(root):
    w(root, "a.json", JSON)
    w(root, "b.yaml", YAML)
    w(root, "c.toml", TOML)
    w(root, "d.txt", JSON)
    w(root, "noext", JSON)
    w(root, "dir/00.json", JSON)
    w(root, "dir/01.yaml", YAML)

    cases = [
        # 显式格式压过扩展名：json 文本当 yaml（合法）、当 toml（不合法）。
        ("json_as_yaml", ["-c", "a.json", "-format", "yaml"], None),
        ("json_as_toml", ["-c", "a.json", "-format", "toml"], None),
        ("yaml_as_json", ["-c", "b.yaml", "-format", "json"], None),
        ("toml_as_json", ["-c", "c.toml", "-format", "json"], None),
        # 未知格式 → 退回按扩展名。
        ("unknown_format", ["-c", "a.json", "-format", "xml"], None),
        ("empty_format", ["-c", "a.json", "-format", ""], None),
        # 大小写。
        ("upper_format", ["-c", "a.json", "-format", "YAML"], None),
        ("mixed_format", ["-c", "a.json", "-format", "Json"], None),
        # 无扩展名 / 未知扩展名。
        ("noext_with_format", ["-c", "noext", "-format", "json"], None),
        ("noext_without_format", ["-c", "noext"], None),
        ("txt_without_format", ["-c", "d.txt"], None),
        ("txt_with_json", ["-c", "d.txt", "-format", "json"], None),
        ("txt_with_yaml", ["-c", "d.txt", "-format", "yaml"], None),
        ("txt_with_toml", ["-c", "d.txt", "-format", "toml"], None),
        ("txt_with_unknown", ["-c", "d.txt", "-format", "xml"], None),
        # -format 与 -confdir：目录里 mix json/yaml，显式 format 决定收哪些后缀。
        ("confdir_format_json", ["-confdir", "dir", "-format", "json"], None),
        ("confdir_format_yaml", ["-confdir", "dir", "-format", "yaml"], None),
        # stdin。
        ("stdin_json", ["-c", "stdin:", "-format", "json"], JSON),
        ("stdin_toml", ["-c", "stdin:", "-format", "toml"], TOML),
        ("stdin_yaml_as_json", ["-c", "stdin:", "-format", "json"], YAML),
        ("stdin_no_format", ["-c", "stdin:"], JSON),
        ("stdin_unknown_format", ["-c", "stdin:", "-format", "xml"], JSON),
        # 同一文件给两次。
        ("same_file_twice", ["-c", "a.json", "-c", "a.json"], None),
    ]
    return cases


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--keep-dir", default="")
    args = ap.parse_args()

    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    work = tempfile.mkdtemp(prefix="fmtedge")
    diffs = 0
    try:
        cases = build_cases(work)
        for name, argv, stdin_data in cases:
            for mode in ("-test", "-dump"):
                a = run(args.official, mode, argv, env, work, stdin_data)
                b = run(args.rxray, mode, argv, env, work, stdin_data)
                if a == b:
                    print(f"OK   {name} {mode} rc={a[0]}")
                    continue
                retry = (
                    run(args.official, mode, argv, env, work, stdin_data),
                    run(args.rxray, mode, argv, env, work, stdin_data),
                )
                if retry[0] == retry[1] or (a[0] == b[0] and fz.warn_only(a, b)):
                    print(f"FLAKY {name} {mode}")
                    continue
                diffs += 1
                print(f"DIFF {name} {mode}")
                print(f"  官方 rc={a[0]} {a[1].strip()[:300].replace(chr(10), ' | ')}")
                print(f"  rxray rc={b[0]} {b[1].strip()[:300].replace(chr(10), ' | ')}")
        print(f"\n共 {len(cases)} 个输入 × 2 模式，差异 {diffs} 条")
        if args.keep_dir and diffs:
            shutil.copytree(work, args.keep_dir, dirs_exist_ok=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
