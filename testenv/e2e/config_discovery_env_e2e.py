#!/usr/bin/env python3
"""配置发现的环境变量路径对拍（官方 `main/run.go:getConfigFilePath`）。

官方顺序（`-confdir` 参数 > 环境 confdir > 工作目录 config.* > 环境 config 目录 >
stdin），环境变量各有两种写法：原名 `xray.location.confdir` 与归一化
`XRAY_LOCATION_CONFDIR`。`XRAY_LOCATION_CONFIG` 指向的是**目录**，官方取其下的
`config.json`。

这里用 `-test` 覆盖 8 种组合，并**按流分离**比较（官方 `log.Println` 的
`Using ...` 走 stderr，`[Info] ...` 与 `Configuration OK.` 走 stdout）。
官方异步 logger 在进程退出时会偶发丢掉 `Reading config` 行（实测 12 次丢 1 次），
所以主比对里剔除该行，另外单独确认本仓每次都有该行、官方至少出现过一次。
"""
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
ASSET = os.path.join(TESTENV, "bin")

OK_CONFIG = b'{"log":{"loglevel":"warning"},"inbounds":[],"outbounds":[]}\n'

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? ")
VER_RE = re.compile(r"^Xray .*$")
SERIAL_LINE = "[Info] infra/conf/serial: Reading config"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def normalize(text):
    out = []
    for ln in text.splitlines():
        ln = TS_RE.sub("", ln)
        if VER_RE.match(ln):
            ln = "<ver>"
        out.append(ln)
    return "\n".join(out).strip()


def run(binary, cwd, extra_env):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET, **extra_env}
    proc = subprocess.run(
        [binary, "-test"],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    return proc.returncode, normalize(proc.stdout), normalize(proc.stderr)


def strip_serial(text):
    # 该行后面还带 `: &{Name:... Format:json}`，按前缀过滤。
    return "\n".join(ln for ln in text.splitlines() if not ln.startswith(SERIAL_LINE)).strip()


def main():
    for path in (BIN, OFFICIAL):
        if not os.path.exists(path):
            print(f"缺少二进制：{path}")
            return 1

    work = tempfile.mkdtemp(prefix="cfg-discovery-")
    plain = os.path.join(work, "plain")
    cfgdir = os.path.join(work, "cfgdir")
    convd = os.path.join(work, "convd")
    cwd1 = os.path.join(work, "cwd1")
    for d in (plain, cfgdir, convd, cwd1):
        os.makedirs(d)
    for d in (cfgdir, convd, cwd1):
        with open(os.path.join(d, "config.json"), "wb") as fh:
            fh.write(OK_CONFIG)

    # (用例名, 工作目录, 环境变量)
    cases = [
        ("env CONFDIR 归一化名", plain, {"XRAY_LOCATION_CONFDIR": "../convd"}),
        ("env confdir 原名", plain, {"xray.location.confdir": "../convd"}),
        ("env CONFIG 目录", plain, {"XRAY_LOCATION_CONFIG": "../cfgdir"}),
        ("env config 原名", plain, {"xray.location.config": "../cfgdir"}),
        # 官方把该变量当目录，拼 `<值>/config.json`；给文件路径时文件不存在 → 落到 stdin。
        ("env CONFIG 误给文件路径", plain, {"XRAY_LOCATION_CONFIG": "../cfgdir/config.json"}),
        ("env CONFDIR 不存在", plain, {"XRAY_LOCATION_CONFDIR": "../nope"}),
        ("工作目录 config.json", cwd1, {}),
        ("无任何配置落 stdin", plain, {}),
    ]

    official_serial_seen = False
    for name, cwd, env in cases:
        orc, oout, oerr = run(OFFICIAL, cwd, env)
        rrc, rout, rerr = run(BIN, cwd, env)
        if SERIAL_LINE in oout:
            official_serial_seen = True
        # 配置真正读成功时，本仓必须打出 `Reading config`（同步 logger，没有丢行理由）。
        if "Configuration OK." in rout:
            check(f"{name}：本仓打出 Reading config", SERIAL_LINE in rout)
        if orc != rrc:
            check(name, False, f"rc {rrc} != 官方 {orc}")
            continue
        if strip_serial(rout) != strip_serial(oout):
            diff = [
                f"rxray={r!r} 官方={o!r}"
                for r, o in zip(strip_serial(rout).splitlines(), strip_serial(oout).splitlines())
                if r != o
            ][:2]
            check(name, False, "stdout " + ("；".join(diff) or "行数不同"))
            continue
        if rerr != oerr:
            check(name, False, f"stderr rxray={rerr!r} 官方={oerr!r}")
            continue
        check(name, True)

    # 官方偶发丢行，但 8 组里至少应出现一次，否则说明比对口径本身失效。
    check("官方至少出现过 Reading config（口径有效）", official_serial_seen)

    passed = sum(1 for _, ok, _ in results if ok)
    failed = len(results) - passed
    print(f"\n结果: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
