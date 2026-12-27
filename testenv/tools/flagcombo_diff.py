#!/usr/bin/env python3
"""多配置与 run 开关组合的对拍。

覆盖：重复 `-c`、`-confdir` 与 `-c` 同时给、`-dump` 与 `-test` 同时给、
`-format` 与 `-c` 组合、`stdin:` 与文件混用等。

官方 `Reading config` 是异步日志，失败退出时可能被丢掉（实测同一条命令
6 次里 0/0/1/1/0/1），因此对每个用例跑 3 次官方，只有官方自身稳定一致
且与本仓不同时才计为差异。
用法: python3 testenv/tools/flagcombo_diff.py --rxray target/debug/rxray
"""
import argparse, json, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")
BANNER = re.compile(r"^Xray .*\nA unified platform for anti-censorship\.\n", re.M)
TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ", re.M)


def norm(text):
    return TS.sub("<ts> ", BANNER.sub("<banner>\n", text))


def run(binary, argv, env, timeout=40):
    p = subprocess.run([binary] + argv, capture_output=True, timeout=timeout, env=env, input=b"")
    return (p.returncode, norm(p.stdout.decode("utf-8", "replace")),
            norm(p.stderr.decode("utf-8", "replace")))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--retry", type=int, default=3)
    args = ap.parse_args()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.join(ROOT, "testenv", "bin"))
    d = tempfile.mkdtemp()
    a = os.path.join(d, "a.json")
    open(a, "w").write(json.dumps({"log": {"loglevel": "Warning"}}))
    b = os.path.join(d, "b.json")
    open(b, "w").write(json.dumps({"log": {"loglevel": "Info"}}))
    cd = os.path.join(d, "conf")
    os.makedirs(cd)
    open(os.path.join(cd, "x.json"), "w").write(json.dumps({"log": {"loglevel": "Debug"}}))
    open(os.path.join(cd, "y.json"), "w").write(json.dumps({"log": {"loglevel": "Error"}}))
    cases = [
        ["-test", "-c", a, "-c", b],
        ["-test", "-c", b, "-c", a],
        ["-test", "-confdir", cd],
        ["-test", "-confdir", cd, "-c", a],
        ["-test", "-c", a, "-confdir", cd],
        ["-dump", "-c", a, "-c", b],
        ["-dump", "-confdir", cd, "-c", a],
        ["-test", "-c", a, "-format", "json"],
        ["-test", "-c", a, "-dump"],
        ["-dump", "-test", "-c", a],
        ["-test", "-c", "stdin:", "-c", a],
        ["-test", "-c", "stdin:"],
        ["-dump", "-c", "stdin:"],
        ["-test", "-c", a, "-c", a],
    ]
    diff = 0
    for argv in cases:
        ref = run(OFFICIAL, argv, env)
        stable = all(run(OFFICIAL, argv, env) == ref for _ in range(args.retry - 1))
        got = run(args.rxray, argv, env)
        if got == ref:
            continue
        if not stable:
            print(f"WARN 官方自身抖动，跳过 {' '.join(argv)}")
            continue
        diff += 1
        print(f"DIFF {' '.join(argv)}  rc: 官方={ref[0]} rxray={got[0]}")
        print(f"  官方: {ref[1][:200]!r} {ref[2][:120]!r}")
        print(f"  rxray: {got[1][:200]!r} {got[2][:120]!r}")
    print(f"\n共 {len(cases)} 条，差异 {diff} 条")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
