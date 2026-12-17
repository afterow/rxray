#!/usr/bin/env python3
"""CLI 口径对拍：同一组参数分别喂 rxray 与官方二进制，逐字比对 (退出码, 输出)。

覆盖四层：
1. 顶层分发：`-h` / `help` / `help <未知主题>` / 未知子命令；
2. `run` 与旧式写法：未知参数（`-`/`--` 都要归一成单破折号）、`-c` 缺值；
3. 生成器与工具类子命令：`uuid` / `x25519` / `wg` / `mlkem768` / `mldsa65` /
   `vlessenc` / `base64` / `tls` / `convert` 的未知 flag、缺参数、裸子命令、
   未知子命令，以及 `api` 的未知子命令；
4. 帮助与 Go `flag` 位置参数语义：`help <cmd>` / `<cmd> help`（位置参数后整体忽略）/
   `version` 的未定义 flag / 子命令 `help` 转发到帮助主题。

随机生成物（UUID、各类密钥、加解密对）与版本串按形态归一化后比对，
否则这些用例每跑一次都不一样。

`version` 只比退出码与首行结构（版本串本身必然不同）。

用法：python3 testenv/run_e2e.py --only cli_parity -j 1
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? ", re.M)
# 随机生成物：UUID（36 含破折号）、x25519/wg 密钥（43/44）、mlkem 长串等。
# 阈值取 32：帮助文本里没有这么长的连续 token。
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=]{32,}")
# 版本声明行：本仓的实现标识与官方必然不同，只比结构。
VER_RE = re.compile(r"^Xray \S+ \(.*\)( \S+)? \(.*\)$")

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def normalize(text):
    text = TS_RE.sub("", text)
    lines = []
    for ln in text.splitlines():
        if ln.startswith("[Info] "):
            continue
        if VER_RE.match(ln):
            ln = "<version>"
        else:
            ln = TOKEN_RE.sub("<rand>", ln)
        lines.append(ln)
    return "\n".join(lines).strip()


def run(binary, args, cwd):
    proc = subprocess.run(
        [binary] + args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        cwd=cwd,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
    )
    return proc.returncode, normalize(proc.stdout + proc.stderr)


# (用例名, 参数)；version 单独处理。
CASES = [
    ("-h", ["-h"]),
    ("help", ["help"]),
    ("help 未知主题", ["help", "bogus"]),
    ("未知子命令", ["bogus"]),
    ("run 未知参数 单破折号", ["-bogus"]),
    ("run 未知参数 双破折号", ["--bogus"]),
    ("run 未知参数 三破折号", ["---bogus"]),
    ("-c 缺值", ["-c"]),
    ("run -c 缺值", ["run", "-c"]),
    ("run -confdir 缺值", ["run", "-confdir"]),
    ("uuid 未知参数", ["uuid", "-x"]),
    ("uuid --input 未定义", ["uuid", "--input"]),
    ("uuid -i 缺值", ["uuid", "-i"]),
    ("x25519 未知参数", ["x25519", "-z"]),
    ("wg 未知参数", ["wg", "-z"]),
    ("mlkem768 未知参数", ["mlkem768", "-z"]),
    ("mldsa65 未知参数", ["mldsa65", "-z"]),
    ("vlessenc 未知参数", ["vlessenc", "-z"]),
    ("base64 裸子命令", ["base64"]),
    ("base64 未知子命令", ["base64", "bogus"]),
    ("base64 encode 缺参", ["base64", "encode"]),
    ("base64 decode 缺参", ["base64", "decode"]),
    ("base64 encode 未知参数", ["base64", "encode", "--bogus", "x"]),
    ("tls 裸子命令", ["tls"]),
    ("tls 未知子命令", ["tls", "bogus"]),
    ("tls cert 未知参数", ["tls", "cert", "--bogus"]),
    ("tls hash 未知参数", ["tls", "hash", "--bogus"]),
    ("tls ping 未知参数", ["tls", "ping", "--bogus"]),
    ("tls ech 未知参数", ["tls", "ech", "--bogus"]),
    ("convert 裸子命令", ["convert"]),
    ("convert 未知子命令", ["convert", "bogus"]),
    ("convert pb 未知参数", ["convert", "pb", "--bogus"]),
    ("convert json 未知参数", ["convert", "json", "--bogus"]),
    ("convert pb 缺参", ["convert", "pb"]),
    ("convert json 缺参", ["convert", "json"]),
    ("api 未知子命令", ["api", "bogus"]),
]

# 帮助与 Go `flag` 位置参数语义（随机输出已归一化，可逐字比）。
SUBS = [
    "run",
    "version",
    "api",
    "base64",
    "convert",
    "tls",
    "uuid",
    "x25519",
    "wg",
    "mldsa65",
    "mlkem768",
    "vlessenc",
]
CASES += [(f"help {c}", ["help", c]) for c in SUBS]
# `xray <cmd> help`：官方 `flag.Parse` 把首个位置参数之后的内容整体忽略，
# 于是生成器命令照常生成、`run` 照常启动、子命令分发器把它当内建 help。
CASES += [(f"{c} help 位置参数", [c, "help"]) for c in ("uuid", "x25519", "wg", "mlkem768", "mldsa65", "run")]
CASES += [
    ("version 未定义 flag", ["version", "--bogus"]),
    ("version 位置参数", ["version", "help"]),
    ("api help 转发", ["api", "help"]),
    ("api help 子命令", ["api", "help", "stats"]),
    ("base64 help 转发", ["base64", "help"]),
    ("base64 help 子命令", ["base64", "help", "encode"]),
    ("tls help 转发", ["tls", "help"]),
    ("convert help 转发", ["convert", "help"]),
]


def main():
    if not os.path.exists(BIN):
        print(f"缺少被测二进制：{BIN}（先 cargo build --profile dev）")
        return 1
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方参照：{OFFICIAL}（可用 XRAY_OFFICIAL_BIN 指定）")
        return 1

    import tempfile

    workdir = tempfile.mkdtemp(prefix="cli-parity-")
    for name, args in CASES:
        orc, oout = run(OFFICIAL, args, workdir)
        rrc, rout = run(BIN, args, workdir)
        if orc != rrc:
            check(name, False, f"rc {rrc} != 官方 {orc}")
            continue
        if rout != oout:
            diff = [
                f"rxray={r!r} 官方={o!r}"
                for r, o in zip(rout.splitlines(), oout.splitlines())
                if r != o
            ][:2]
            check(name, False, "；".join(diff) or "行数不同")
            continue
        check(name, True)

    # version：只比退出码 + 首行结构（版本串本身必然不同；归一化后应都是 `<version>`）。
    orc, oout = run(OFFICIAL, ["version"], workdir)
    rrc, rout = run(BIN, ["version"], workdir)
    first_ok = all(
        line == "<version>"
        for line in (oout.splitlines()[:1] or [""]) + (rout.splitlines()[:1] or [""])
    )
    check("version 结构", orc == rrc == 0 and first_ok, f"rc {rrc}/{orc}")
    check(
        "version 说明行一致",
        oout.splitlines()[-1] == rout.splitlines()[-1] == "A unified platform for anti-censorship.",
    )

    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
