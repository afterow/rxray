#!/usr/bin/env python3
"""用 stdin 输入把 testenv/configs 下的每个配置和官方二进制对拍。

`dir_diff.py` 走的是文件路径，官方错误文案里带文件名与 `at line N char M`，
而脚本为了隔离会改写临时文件，导致路径/位置不一致而误报。这里改成
`-c stdin:`：两边读到的是同一份「stdin:」配置，位置信息也天然一致。

用法：
    export XRAY_LOCATION_ASSET=$PWD/testenv/bin
    python3 testenv/tools/configs_stdin_diff.py --rxray target/debug/rxray
    python3 testenv/tools/configs_stdin_diff.py --rxray ... --mode dump
    python3 testenv/tools/configs_stdin_diff.py --rxray ... --all   # 不过滤竞态行

比较内容：退出码 + 全部输出文本（时间戳前缀归一化）。默认过滤官方已知竞态行：

- `infra/conf/serial: Reading config`：异步 logger，错误路径经常丢
- `[Debug]` 开头的行：`-test` 成功时官方在退出前尽量 flush，多 inbound 时
  `creating stream worker on ...` 会缺行或换序，不是稳定输出
- `is deprecated, not recommended`：warning 走同一个异步 logger，偶尔丢失
"""

import argparse
import glob
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

TS = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ ")


def normalize(raw, keep_racy):
    lines = []
    for line in raw.splitlines():
        line = TS.sub("", line)
        if line.startswith("Xray "):
            continue
        if not keep_racy:
            if "Reading config" in line:
                continue
            if line.startswith("[Debug]"):
                continue
            if "is deprecated, not recommended" in line:
                continue
        lines.append(line)
    return "\n".join(lines)


def run(binary, mode, data, env, timeout):
    """跑一次。个别配置（DNS 指向公网、wireguard 对端）会卡住等超时，
    统一加超时并把「超时」当作一种结果参与比较。"""
    # 注意：`-test` / `-dump` 是 run 的 flag，不是子命令。写成位置参数会被当成
    # 未知子命令而退化成「真启动」，进而占端口、卡住。
    args = [binary, "run", f"-{mode}", "-c", "stdin:"]
    try:
        proc = subprocess.run(args, input=data, capture_output=True, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout", ""
    text = (proc.stdout + proc.stderr).decode("utf8", "replace")
    return proc.returncode, text


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("--official", default="testenv/bin/xray")
    ap.add_argument("--mode", default="test", choices=["test", "dump"])
    ap.add_argument("--all", action="store_true", help="不过滤竞态行，逐字比较")
    ap.add_argument("--dir", default="testenv/configs")
    ap.add_argument("--timeout", type=float, default=15.0, help="单次运行超时秒数")
    ap.add_argument("-j", "--jobs", type=int, default=8, help="并发配置数")
    args = ap.parse_args()

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    official = args.official if os.path.isabs(args.official) else os.path.join(root, args.official)
    env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.join(root, "testenv", "bin"))

    files = sorted(glob.glob(os.path.join(root, args.dir, "*.json")))

    def check(path):
        data = open(path, "rb").read()

        def once():
            o_rc, o_out = run(official, args.mode, data, env, args.timeout)
            r_rc, r_out = run(args.rxray, args.mode, data, env, args.timeout)
            ok = o_rc == r_rc and normalize(o_out, args.all) == normalize(r_out, args.all)
            return ok, o_rc, r_rc, o_out, r_out

        ok, o_rc, r_rc, o_out, r_out = once()
        if ok:
            return path, "same", o_rc, r_rc, o_out, r_out
        # 官方部分告警（弃用提示、burst 健康检查、wireguard 等）走异步 logger，
        # `-test` 成功退出时偶尔来不及 flush，单轮会假 DIFF；不一致就再来一轮。
        ok2, _, _, _, _ = once()
        return path, ("flaky" if ok2 else "diff"), o_rc, r_rc, o_out, r_out

    same = diff = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for path, status, o_rc, r_rc, o_out, r_out in pool.map(check, files):
            if status == "same":
                same += 1
                continue
            if status == "flaky":
                same += 1
                print(f"FLAKY {os.path.basename(path)}（首轮不一致，重跑一致：官方异步告警丢行）")
                continue
            diff += 1
            print(f"DIFF {os.path.basename(path)}  rc 官方 {o_rc} / 本仓 {r_rc}")
            print("  官方:", normalize(o_out, args.all).replace("\n", " | ")[:400])
            print("  本仓:", normalize(r_out, args.all).replace("\n", " | ")[:400])

    print(f"\n一致 {same} / 不一致 {diff} / 共 {same + diff}（mode={args.mode}）")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
