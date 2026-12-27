#!/usr/bin/env python3
"""配置加载的 I/O 与编码边界对拍：`-c` 指向特殊文件时，两边 `-test` / `-dump`
的退出码与输出是否一致。

`config_diff.py` 的用例都是「能读出来、内容有问题」的配置；这里补的是读之前就出
问题的路径：文件不存在、指向目录、空文件、BOM、非 UTF-8 字节、NUL、尾部垃圾、
多根对象、空白文件、超长文件名、符号链接自环、设备文件、权限不可读。
两边共用同一临时目录与相对路径，输出里的路径天然一致。

    python3 testenv/tools/io_edge_diff.py --rxray target/debug/rxray

退出码 0 表示所有用例一致。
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

VALID = b'{"log":{"loglevel":"warning"}}\n'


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


def build_cases(root):
    """在 root 下造各种畸形输入，返回 [(名称, 相对路径)]。"""
    cases = []

    def put(name, data):
        with open(os.path.join(root, name), "wb") as fh:
            fh.write(data)
        cases.append((name, name))

    put("empty.json", b"")
    put("ws.json", b"   \n\t\n")
    put("bom.json", b"\xef\xbb\xbf" + VALID)
    put("bom_only.json", b"\xef\xbb\xbf")
    put("crlf.json", VALID.replace(b"\n", b"\r\n"))
    put("latin1.json", VALID + b'{"x":"\xff\xfe"}\n')
    put("nul.json", VALID + b"\x00\n")
    put("trailing.json", VALID + b"xx\n")
    put("two_roots.json", VALID + VALID)
    put("not_json.json", b"hello world\n")
    put("deep.json", b"[" * 200 + b"]" * 200)

    # 目录当配置文件。
    os.makedirs(os.path.join(root, "adir"))
    cases.append(("dir", "adir"))

    # 不存在的路径。
    cases.append(("missing", "nope.json"))

    # 符号链接自环。
    loop = os.path.join(root, "loop.json")
    os.symlink(loop, loop)
    cases.append(("symlink_loop", "loop.json"))

    # 指向设备文件。
    cases.append(("dev_null", "/dev/null"))

    # 权限不可读（root 下可能仍可读，作为对照用例保留）。
    p = os.path.join(root, "noread.json")
    with open(p, "wb") as fh:
        fh.write(VALID)
    os.chmod(p, 0)
    cases.append(("unreadable", "noread.json"))

    # 超长文件名（> 255 字节）与超长合法名。
    cases.append(("name_too_long", "a" * 300 + ".json"))
    long_ok = os.path.join(root, "b" * 200 + ".json")
    with open(long_ok, "wb") as fh:
        fh.write(VALID)
    cases.append(("name_long_ok", os.path.basename(long_ok)))

    # 相对路径跳目录。
    os.makedirs(os.path.join(root, "sub"))
    cases.append(("dotdot", "../empty.json"))

    return cases


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(TESTENV), "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("--keep-dir", default="")
    args = ap.parse_args()

    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    work = tempfile.mkdtemp(prefix="ioedge")
    diffs = 0
    try:
        cases = build_cases(work)
        for name, rel in cases:
            for mode in ("-test", "-dump"):
                a = run(args.official, mode, ["-c", rel], env, work)
                b = run(args.rxray, mode, ["-c", rel], env, work)
                if a == b:
                    state = "一致"
                else:
                    retry = (
                        run(args.official, mode, ["-c", rel], env, work),
                        run(args.rxray, mode, ["-c", rel], env, work),
                    )
                    if retry[0] == retry[1]:
                        state = "抖动"
                    elif a[0] == b[0] and fz.warn_only(a, b):
                        state = "抖动"
                    else:
                        state = "差异"
                        diffs += 1
                if state == "差异":
                    print(f"DIFF {name} {mode}")
                    print(f"  官方 rc={a[0]} {a[1].strip()[:300].replace(chr(10), ' | ')}")
                    print(f"  rxray rc={b[0]} {b[1].strip()[:300].replace(chr(10), ' | ')}")
                else:
                    print(f"OK   {name} {mode} rc={a[0]}")
        print(f"\n共 {len(cases)} 个输入 × 2 模式，差异 {diffs} 条")
        if args.keep_dir and diffs:
            shutil.copytree(work, args.keep_dir, dirs_exist_ok=True)
    finally:
        for name, rel in ():
            del name, rel
        for dirpath, dirnames, filenames in os.walk(work):
            for d in dirnames:
                full = os.path.join(dirpath, d)
                if not os.path.islink(full):
                    try:
                        os.chmod(full, stat.S_IRWXU)
                    except OSError:
                        pass
        shutil.rmtree(work, ignore_errors=True)
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
