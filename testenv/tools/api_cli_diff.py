#!/usr/bin/env python3
"""api 子命令的 CLI 面对拍（不需要起服务：解析/参数校验/连接失败这些路径）。

用法: python3 testenv/tools/api_cli_diff.py --rxray $PWD/target/debug/rxray
"""
import argparse, os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")

SUB = ["adi", "ado", "rmi", "rmo", "stats", "statsonline", "statssys", "statsall",
       "lsi", "lso", "bo", "lsb", "bi", "bri", "brr", "biplist", "restartlogger",
       "inctraffic", "xudp", "adduser", "removeuser", "addclient", "removeclient"]

CASES = [["api"], ["api", "bogus"], ["api", "adi", "bogus.json"]]
for s in SUB:
    CASES.append(["api", s])
    CASES.append(["api", s, "-h"])
    CASES.append(["help", "api", s])
    CASES.append(["api", s, "--server=127.0.0.1:1"])
CASES += [
    ["api", "stats", "-server=127.0.0.1:1"],
    ["api", "stats", "--server", "127.0.0.1:1"],
    ["api", "stats", "-s", "127.0.0.1:1"],
    ["api", "adi", "-s"],
    ["api", "adi", "--", "x.json"],
    ["api", "rmi", "1", "2"],
    ["api", "bri", "in"],
    ["api", "brr", "out"],
    ["api", "adduser", "in"],
]


def run(binary, argv, env):
    try:
        p = subprocess.run([binary] + argv, capture_output=True, timeout=20, env=env)
    except subprocess.TimeoutExpired:
        return (None, "<timeout>", "")
    return (p.returncode, (p.stdout or b"").decode("utf-8", "surrogateescape"),
            (p.stderr or b"").decode("utf-8", "surrogateescape"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", default=None)
    args = ap.parse_args()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.join(ROOT, "testenv", "bin"))
    with tempfile.TemporaryDirectory() as d:
        empty = os.path.join(d, "empty.json")
        open(empty, "w").write("")
        cases = [c for c in CASES if args.k is None or args.k in " ".join(c)]
        cases += [["api", "adi", empty], ["api", "ado", empty], ["api", "adi", "/nonexist.json"]]
        diff = 0
        for argv in cases:
            a = run(OFFICIAL, argv, env)
            b = run(args.rxray, argv, env)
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
