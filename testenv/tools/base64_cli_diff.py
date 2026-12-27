#!/usr/bin/env python3
"""base64 子命令 CLI 面对拍：encode/decode 的参数组合、输入形式与错误文案。"""
import argparse, base64, gzip, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")


GZ = re.compile(rb"base64\+gzip:([A-Za-z0-9+/=]+)")


def norm(out: bytes) -> bytes:
    """gzip 分支只比解压后的 payload：Go flate 与 flate2 在位级选择不同，
    同一份数据压出来的 deflate 字节不等价（XFL 都是 2，即 level 9）。"""

    def sub(m):
        try:
            return b"base64+gzip:<" + gzip.decompress(base64.b64decode(m.group(1))) + b">"
        except Exception:
            return m.group(0)

    return GZ.sub(sub, out)


def run(binary, argv, env, cwd):
    p = subprocess.run([binary] + argv, capture_output=True, timeout=20, env=env, cwd=cwd,
                       input=b"")
    return (p.returncode, norm(p.stdout), p.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    args = ap.parse_args()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.join(ROOT, "testenv", "bin"))
    cases = [
        ["base64"], ["base64", "-h"], ["base64", "bogus"],
        ["base64", "encode"], ["base64", "decode"],
        ["base64", "encode", "hello"], ["base64", "decode", "aGVsbG8="],
        ["base64", "decode", "aGVsbG8"], ["base64", "decode", "!!!"],
        ["base64", "encode", "中文"], ["base64", "encode", "-x"],
        ["base64", "decode", "aGVsbG8=\n"],
        # Go flag 语义：`--` 消费后全算位置参数；首个位置参数之后开关不再生效
        ["base64", "encode", "--", "-x"], ["base64", "encode", "hi.txt", "-gzip"],
        ["base64", "encode", "-gzip=false", "hi.txt"], ["base64", "encode", "-gzip=x", "hi.txt"],
        ["base64", "encode", "-gzip", "hi.txt"], ["base64", "decode", "aGk=", "-gzip"],
        ["base64", "decode", "--", "aGk="], ["base64", "encode", "-", "-gzip"],
        ["base64", "decode", "aGk=", "out.txt"],
    ]
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "hi.txt"), "wb").write(b"hi")
        diff = 0
        for argv in cases:
            a = run(OFFICIAL, argv, env, d)
            b = run(args.rxray, argv, env, d)
            if a == b:
                continue
            diff += 1
            print(f"DIFF argv={argv!r}")
            print(f"  官方 rc={a[0]} out={a[1]!r} err={a[2]!r}")
            print(f"  rxray rc={b[0]} out={b[1]!r} err={b[2]!r}")
        print(f"\n共 {len(cases)} 条，差异 {diff} 条")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
