#!/usr/bin/env python3
"""CLI 退出码与输出流对拍：`-test` / `-dump` / `convert` / 帮助与参数错误。

与 config_diff 不同，这里比较的是三元组 **stdout / stderr / exit code**：
官方把 `Failed to start:` 之类的启动错误打在 stderr、退出码 23，把正常
`Configuration OK.` 打在 stdout、退出码 0；CLI 参数错误由 Go flag 打到
stderr、退出码 2。三者任一不同都算差异。

覆盖场景（全部与官方 `testenv/bin/xray` 逐字节比对）：
  1. 成功配置、各类配置错误（未知协议、缺 port、routing、log、dns、JSON 语法）
  2. 文件类错误（配置不存在、convert 缺文件）
  3. CLI 形态错误（`-test` 缺 `-c`、未知子命令、`convert` 缺子参数、无参数）
  4. 正常出口（`-version`、`-h`、`-dump`）

官方 `-version` / `-h` 的版本横幅与用法行有意不同（rxray 自标识），
这几条只比退出码与「stderr 是否为空」，不比正文。
"""

import json
import os
import re
import subprocess
import sys
import tempfile

TESTENV = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(TESTENV, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET", os.path.join(TESTENV, "bin"))

# 官方日志行前缀时间戳与其自身 banner 不参与比较（与 config_diff 归一化一致）。
TS = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ ")

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def clean(text):
    lines = []
    for line in text.splitlines():
        if line.startswith("Xray ") or "unified" in line or "Reading config" in line:
            continue
        lines.append(TS.sub("", line))
    return "\n".join(lines)


def call(binary, args, env):
    p = subprocess.run([binary] + args, capture_output=True, text=True, env=env)
    return clean(p.stdout), clean(p.stderr), p.returncode


SOCKS = {"protocol": "socks", "port": 10800, "settings": {"udp": True}}
FREEDOM = {"protocol": "freedom"}


def main():
    if not os.path.exists(OFFICIAL):
        print(f"  官方二进制缺失，跳过：{OFFICIAL}")
        print(f"RESULT ok=0 fail=0 skip=1")
        return
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    tmp = tempfile.mkdtemp(prefix="cli-rc-")
    good = os.path.join(tmp, "good.json")
    bad = os.path.join(tmp, "bad.json")
    missing = os.path.join(tmp, "missing.json")
    json.dump({"inbounds": [SOCKS], "outbounds": [FREEDOM]}, open(good, "w"))
    open(bad, "w").write('{"inbounds":[},')

    def cfg(name, body):
        path = os.path.join(tmp, name + ".json")
        json.dump(body, open(path, "w"), ensure_ascii=False)
        return path

    # 只比退出码与 stderr 是否为空的场景（正文是自标识差异）。
    banner_only = {"-version", "-h"}

    cases = [
        ("成功配置", ["-test", "-c", good]),
        ("未知协议出站", ["-test", "-c", cfg("b1", {
            "inbounds": [SOCKS], "outbounds": [{"protocol": "nope"}]})]),
        ("缺 port 入站", ["-test", "-c", cfg("b2", {
            "inbounds": [{"protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [FREEDOM]})]),
        ("routing 空 selector", ["-test", "-c", cfg("b3", {
            "routing": {"balancers": [{"tag": "b1"}]},
            "inbounds": [SOCKS], "outbounds": [FREEDOM]})]),
        ("log error 指向目录", ["-test", "-c", cfg("b4", {
            "log": {"error": tmp}, "inbounds": [SOCKS], "outbounds": [FREEDOM]})]),
        ("dns 服务非法", ["-test", "-c", cfg("b5", {
            "dns": {"servers": ["invalid://x"]},
            "inbounds": [SOCKS], "outbounds": [FREEDOM]})]),
        ("JSON 语法错", ["-test", "-c", bad]),
        ("配置文件不存在", ["-test", "-c", missing]),
        ("-test 缺 -c", ["-test"]),
        ("无参数", []),
        ("未知子命令", ["bogus"]),
        ("convert 缺子参数", ["convert"]),
        ("convert pb 缺文件", ["convert", "pb", missing]),
        ("dump 成功", ["-dump", "-c", good]),
        ("-version", ["-version"]),
        ("-h", ["-h"]),
    ]

    for name, args in cases:
        off = call(OFFICIAL, args, env)
        our = call(RXRAY, args, env)
        if name in banner_only:
            check(name + " exit-code", off[2] == our[2], f"{off[2]} vs {our[2]}")
            check(name + " stderr 空", bool(off[1]) == bool(our[1]),
                  f"off={off[1][:60]!r} our={our[1][:60]!r}")
            continue
        check(name + " stdout", off[0] == our[0],
              f"\n    off={off[0].strip()[:200]!r}\n    our={our[0].strip()[:200]!r}")
        check(name + " stderr", off[1] == our[1],
              f"\n    off={off[1].strip()[:200]!r}\n    our={our[1].strip()[:200]!r}")
        check(name + " exit-code", off[2] == our[2], f"{off[2]} vs {our[2]}")


if __name__ == "__main__":
    main()
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(0 if fail == 0 else 1)
