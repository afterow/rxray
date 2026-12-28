#!/usr/bin/env python3
"""CLI 口径对拍：同一组参数分别喂 rxray 与官方二进制，逐字比对 (退出码, 输出)。

覆盖四层：
0. `-format` 的覆盖语义与别名（`pb`≡`protobuf`、未知等同 auto）与 `-dump` 忽略 `-format`；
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
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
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


def run_raw(binary, args, cwd):
    """不做归一化的原始输出：用于输入固定的确定性用例（密钥长串必须逐字比）。"""
    proc = subprocess.run(
        [binary] + args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        cwd=cwd,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
    )
    return proc.returncode, proc.stdout + proc.stderr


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
    # 官方 `convert` 层没有 help flag 特判：`--help` / `-h` 与 `bogus` 一样算未知子命令。
    ("convert --help 当未知子命令", ["convert", "--help"]),
    ("convert -h 当未知子命令", ["convert", "-h"]),
    ("api 未知子命令", ["api", "bogus"]),
    # `api adi` 的配置解码走官方 `serial.DecodeJSONConfig`：空 stdin / 语法错 / 目录
    # 三条失败路径的文案都要逐字对齐（官方带 `infra/conf/serial:` 前缀与 Go 措辞）。
    ("api adi 空 stdin", ["api", "adi"]),
    ("api adi 坏 JSON", ["api", "adi", "adi_bad.json"]),
    ("api adi 目录", ["api", "adi", "adi_dir"]),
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


# 确定性输出：输入固定，输出必须逐字一致（密钥长串不做 `<rand>` 归一化）。
# 覆盖 Go base64 解码「不校验末尾多余填充位」这一口径差异：`"a"*43`、`"-"*43`
# 在 RawURLEncoding 下都是合法私钥，本仓曾误报 `Invalid length of ...`。
_RAW32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
_STD32 = _RAW32 + "="
_RAW64 = _RAW32 + "gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw"
EXACT_CASES = [
    ("x25519 -i 43 字符 a（末尾填充位非零）", ["x25519", "-i", "a" * 43]),
    ("x25519 -i 43 字符 -", ["x25519", "-i", "-" * 43]),
    ("x25519 -i 33 字节（长度错）", ["x25519", "-i", "a" * 44]),
    ("x25519 -i 有序 32 字节 rawurl", ["x25519", "-i", _RAW32]),
    ("x25519 --std-encoding -i 有序 32 字节 std", ["x25519", "--std-encoding", "-i", _STD32]),
    ("x25519 --std-encoding -i rawurl（缺 padding）", ["x25519", "--std-encoding", "-i", _RAW32]),
    ("x25519 -i 含非法字符", ["x25519", "-i", "*" * 43]),
    ("wg -i 有序 32 字节 std", ["wg", "-i", _STD32]),
    ("wg -i rawurl（缺 padding）", ["wg", "-i", _RAW32]),
    ("mlkem768 -i 86 字符 a", ["mlkem768", "-i", "a" * 86]),
    ("mlkem768 -i 43 字符 a（长度错）", ["mlkem768", "-i", "a" * 43]),
    ("mlkem768 -i 有序 64 字节 rawurl", ["mlkem768", "-i", _RAW64]),
    ("mldsa65 -i 43 字符 a", ["mldsa65", "-i", "a" * 43]),
    ("mldsa65 -i 86 字符 a（长度错）", ["mldsa65", "-i", "a" * 86]),
    ("mldsa65 -i 有序 32 字节 rawurl", ["mldsa65", "-i", _RAW32]),
    ("base64 decode 末尾填充位非零", ["base64", "decode", "aGFiY2RlZmdoaWox"]),
    ("base64 decode 缺 padding", ["base64", "decode", "aGFiY2RlZmdoaWoxMg"]),
    ("base64 decode 非法字符", ["base64", "decode", "aGFiY2RlZmdoaW*j"]),
]


def run_in(binary, args, cwd, data):
    """带 stdin 的运行：`-c stdin:` 的用例要用，且两侧必须各喂一份独立字节。"""
    proc = subprocess.run(
        [binary] + args,
        input=data,
        capture_output=True,
        cwd=cwd,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
    )
    return proc.returncode, normalize(proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace"))


FORMAT_JSON = b'{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[{"protocol":"freedom"}]}'

# (用例名, 参数, stdin 字节)；文件型用例的路径由 main 在临时目录里准备好。
# 官方 `core.LoadConfig`：`-format` 非 auto 时**覆盖每个文件的扩展名**，
# 取值先过 `GetFormatByExtension` 别名表（`pb`≡`protobuf`），认不出的等同 auto。
FORMAT_CASES = [
    ("-format pb 读 json 文件", ["run", "-test", "-format", "pb", "-c", "fmt.json"], None),
    ("-format protobuf 读 json 文件", ["run", "-test", "-format", "protobuf", "-c", "fmt.json"], None),
    ("-format PB 大写读 json 文件", ["run", "-test", "-format", "PB", "-c", "fmt.json"], None),
    ("-format pb 读 stdin", ["run", "-test", "-format", "pb", "-c", "stdin:"], FORMAT_JSON),
    ("-format pb 双文件", ["run", "-test", "-format", "pb", "-c", "fmt.json", "-c", "fmt.json"], None),
    ("-format pb 读真 pb", ["run", "-test", "-format", "pb", "-c", "fmt.pb"], None),
    ("-format protobuf 读真 pb", ["run", "-test", "-format", "protobuf", "-c", "fmt.pb"], None),
    ("-format json 读 pb 文件", ["run", "-test", "-format", "json", "-c", "fmt.pb"], None),
    ("-format json 读 json 文件", ["run", "-test", "-format", "json", "-c", "fmt.json"], None),
    ("-format yaml 读 json 文件", ["run", "-test", "-format", "yaml", "-c", "fmt.json"], None),
    ("-format toml 读 json 文件", ["run", "-test", "-format", "toml", "-c", "fmt.json"], None),
    ("-format 未知取值等同 auto", ["run", "-test", "-format", "zzz", "-c", "fmt.json"], None),
    ("-dump 忽略 -format", ["run", "-dump", "-format", "pb", "-c", "fmt.json"], None),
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
    # `api adi` 的坏 JSON / 目录用例需要真实文件与目录。
    with open(os.path.join(workdir, "adi_bad.json"), "w") as fh:
        fh.write("{bad")
    os.makedirs(os.path.join(workdir, "adi_dir"), exist_ok=True)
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

    for name, args in EXACT_CASES:
        orc, oout = run_raw(OFFICIAL, args, workdir)
        rrc, rout = run_raw(BIN, args, workdir)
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


    # `-format` 用例：两侧各拿一份独立文件/stdin，避免共享文件偏移导致假绿。
    fmtdir = os.path.join(workdir, "format")
    os.makedirs(fmtdir, exist_ok=True)
    with open(os.path.join(fmtdir, "fmt.json"), "wb") as fh:
        fh.write(FORMAT_JSON)
    subprocess.run(
        [OFFICIAL, "convert", "pb", "-outpbfile", os.path.join(fmtdir, "fmt.pb"), "fmt.json"],
        cwd=fmtdir,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
        check=True,
    )
    for name, args, data in FORMAT_CASES:
        orc, oout = run_in(OFFICIAL, args, fmtdir, data)
        rrc, rout = run_in(BIN, args, fmtdir, data)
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
