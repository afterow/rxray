#!/usr/bin/env python3
"""目录批扫对拍器：把同一目录下的配置逐个喂给官方 xray 与 rxray，比较 `-test` / `-dump`。

和 `config_diff.py` 的分工：那个是「内置用例集 + 精确断言」，适合进回归；
这个只是「拿一堆真实配置扫差异」，适合临时开新维度时手写样本后批量对拍。

用法：
    python3 testenv/tools/dir_diff.py /tmp/samples              # 只扫 .json
    python3 testenv/tools/dir_diff.py /tmp/samples --all        # 扫 .json/.yaml/.toml/.yml
    python3 testenv/tools/dir_diff.py /tmp/samples --dump       # 比 -dump 输出
    python3 testenv/tools/dir_diff.py /tmp/samples --rxray target/debug/rxray
    python3 testenv/tools/dir_diff.py testenv/configs --retry 4  # 抖动重采样

归一化掉时间戳（含小数秒）、临时目录路径、asset 路径、版本横幅与 `[Info]` 行，
比较的是「有意义的那几行」。返回码也一起比。

官方 warning / `[Debug]` 行走异步 buffered logger，进程退出时会丢尾部几行（同一份配置
重复跑能复现「这次有、下次没有」）。所以不一致时会按 `--retry` 再各跑几次，只要两侧
出现过相同的输出就判为「抖动」而不是差异——扫真实配置集时必须靠这个把噪音摘出来。
"""

import argparse
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OFFICIAL = ROOT / "testenv" / "bin" / "xray"
ASSET = ROOT / "testenv" / "bin"


def norm(text: str, keep_debug: bool = False) -> str:
    text = re.sub(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)?", "<ts>", text)
    text = re.sub(r"/tmp/[^\s:>\]]*", "<tmp>", text)
    text = re.sub(re.escape(str(ASSET)) + r"/[^\s:>\]]*", "<asset>", text)
    kept = []
    for line in text.splitlines():
        if (
            "Xray 26.11.9" in line
            or line.startswith("A unified platform")
            or "[Info]" in line
        ):
            continue
        # `[Debug]` 行（`app/log: Logger started`、`app/proxyman/inbound: creating stream worker`）
        # 是官方运行期日志：走异步 buffered logger，进程退出时随机丢行、位置也不固定；
        # 本仓 `-test` 不实例化运行时，恒不打。默认不参与对拍，`--keep-debug` 可保留。
        if not keep_debug and "[Debug]" in line:
            continue
        kept.append(line.rstrip())
    return "\n".join(kept).strip()


def run(binary: pathlib.Path, flags, target: pathlib.Path, keep_debug: bool = False):
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(ASSET))
    proc = subprocess.run(
        [str(binary)] + flags + ["-c", str(target)],
        cwd=str(binary.parent if binary == OFFICIAL else ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )
    return norm(proc.stdout + proc.stderr, keep_debug), proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("directory")
    ap.add_argument("--rxray", default=str(ROOT / "target" / "debug" / "rxray"))
    ap.add_argument("--all", action="store_true", help="同时扫 yaml/toml")
    ap.add_argument("--dump", action="store_true", help="比 -dump 而不是 -test")
    ap.add_argument(
        "--retry",
        type=int,
        default=3,
        help="不一致时两侧再各跑几次，出现过相同输出即判为抖动（默认 3）",
    )
    ap.add_argument(
        "--keep-debug",
        action="store_true",
        help="保留 [Debug] 运行期日志行（默认过滤，见 norm 注释）",
    )
    args = ap.parse_args()

    root = pathlib.Path(args.directory)
    suffixes = (".json", ".yaml", ".toml", ".yml") if args.all else (".json",)
    files = sorted(p for p in root.iterdir() if p.suffix in suffixes)
    if not files:
        print(f"目录里没有可扫的配置：{root}")
        return 2

    flags = ["-dump"] if args.dump else ["-test"]
    rxray = pathlib.Path(args.rxray)
    bad = flaky = 0
    for path in files:
        got, rc_got = run(rxray, flags, path, args.keep_debug)
        want, rc_want = run(OFFICIAL, flags, path, args.keep_debug)
        if got == want and rc_got == rc_want:
            print("OK  ", path.name, "|", got.replace("\n", " | ")[:70])
            continue
        # 不一致时重采样：只关心两侧输出集合有没有交集（异步日志丢行是随机的）。
        rx_seen, go_seen = {(got, rc_got)}, {(want, rc_want)}
        for _ in range(args.retry):
            rx_seen.add(run(rxray, flags, path, args.keep_debug))
            go_seen.add(run(OFFICIAL, flags, path, args.keep_debug))
            if rx_seen & go_seen:
                break
        if rx_seen & go_seen:
            flaky += 1
            print("FLAKY", path.name, "| 两份输出集有交集（异步日志丢行）")
            continue
        bad += 1
        print("DIFF", path.name, "rc", rc_got, rc_want)
        print("  rx:", got.replace("\n", " | ")[:400])
        print("  go:", want.replace("\n", " | ")[:400])
    print(f"一致 {len(files) - bad - flaky} / 不一致 {bad} / 抖动 {flaky} / 共 {len(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
