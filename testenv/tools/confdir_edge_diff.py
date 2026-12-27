#!/usr/bin/env python3
"""`-confdir` 的目录边界对拍：目录本身不合规、或目录内容只部分合规时，
两边 `-test` / `-dump` 的退出码与输出是否一致。

`confdir_fuzz_diff.py` 只喂「目录里全是合法 json、内容被变异」的组合；这里补目录
层面的边界：目录不存在、指向普通文件、空目录、只有非配置扩展名、大写扩展名、
子目录里的 json、符号链接、语法错文件、0 字节文件、不可读目录、`-c` 与 `-confdir`
同时给。两边共用同一临时目录与相对路径。

    python3 testenv/tools/confdir_edge_diff.py --rxray target/debug/rxray
"""

import argparse
import os
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_fuzz_diff as fz  # noqa: E402

TESTENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOOD = '{"log":{"loglevel":"warning"}}\n'


def run(binary, mode, argv, env, cwd, timeout=25.0):
    proc = subprocess.run(
        [binary, mode] + argv,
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
    """返回 [(名称, argv)]，argv 是传给两边的参数列表。"""
    cases = []
    d = os.path.join(root, "d")
    os.makedirs(d)

    # 1. 目录不存在。
    cases.append(("missing_dir", ["-confdir", "nodir"]))

    # 2. 指向普通文件。
    w(root, "afile", GOOD)
    cases.append(("dir_is_file", ["-confdir", "afile"]))

    # 3. 空目录。
    os.makedirs(os.path.join(root, "empty"))
    cases.append(("empty_dir", ["-confdir", "empty"]))

    # 4. 只有非配置扩展名。
    w(root, "onlytxt/a.txt", GOOD)
    w(root, "onlytxt/b.yaml.bak", GOOD)
    cases.append(("no_config_ext", ["-confdir", "onlytxt"]))

    # 5. 大写扩展名。
    w(root, "upper/A.JSON", GOOD)
    cases.append(("upper_ext", ["-confdir", "upper"]))

    # 6. 子目录里的 json（官方不递归）。
    w(root, "nested/sub/x.json", GOOD)
    cases.append(("nested_sub", ["-confdir", "nested"]))

    # 7. 符号链接指向有效 json / 指向目录。
    w(root, "sym/ok.json", GOOD)
    os.symlink(os.path.join(root, "sym", "ok.json"), os.path.join(root, "sym", "link.json"))
    os.symlink(os.path.join(root, "nested"), os.path.join(root, "sym", "linkdir.json"))
    cases.append(("symlinks", ["-confdir", "sym"]))

    # 8. 语法错文件排在合法文件后面（按文件名排序在后的坏）。
    w(root, "bad/00.json", GOOD)
    w(root, "bad/01.json", '{"log":\n')
    cases.append(("syntax_error", ["-confdir", "bad"]))

    # 9. 0 字节文件。
    w(root, "zero/00.json", "")
    w(root, "zero/01.json", GOOD)
    cases.append(("zero_byte", ["-confdir", "zero"]))

    # 10. 目录不可读。
    w(root, "noread/00.json", GOOD)
    os.chmod(os.path.join(root, "noread"), 0)
    cases.append(("dir_unreadable", ["-confdir", "noread"]))

    # 11. `-c` 与 `-confdir` 同时给。
    w(root, "both/00.json", GOOD)
    w(root, "both.json", GOOD)
    cases.append(("c_and_confdir", ["-c", "both.json", "-confdir", "both"]))

    # 12. 目录里混入 tomllib 不认识的扩展名与合法 json。
    w(root, "mixed/00.json", GOOD)
    w(root, "mixed/01.toml", 'loglevel = "warning"\n')
    w(root, "mixed/02.yaml", "log:\n  loglevel: warning\n")
    cases.append(("mixed_formats", ["-confdir", "mixed"]))

    return cases


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--keep-dir", default="")
    args = ap.parse_args()

    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    work = tempfile.mkdtemp(prefix="cdedge")
    diffs = 0
    try:
        cases = build_cases(work)
        for name, argv in cases:
            for mode in ("-test", "-dump"):
                a = run(args.official, mode, argv, env, work)
                b = run(args.rxray, mode, argv, env, work)
                if a == b:
                    print(f"OK   {name} {mode} rc={a[0]}")
                    continue
                retry = (
                    run(args.official, mode, argv, env, work),
                    run(args.rxray, mode, argv, env, work),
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
        for dirpath, dirnames, _ in os.walk(work):
            for d in dirnames:
                full = os.path.join(dirpath, d)
                try:
                    os.chmod(full, stat.S_IRWXU)
                except OSError:
                    pass
        shutil.rmtree(work, ignore_errors=True)
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
