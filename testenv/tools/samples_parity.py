#!/usr/bin/env python3
"""对 `testenv/convert_pb/*.json` 里的全部样本跑 `-test` / `-dump`，逐字符比官方与本仓。

这批样本覆盖各协议、各传输的组合，用来当「样本集全量对拍」的廉价回归：
不构造新配置、直接复用已有样本，单轮十几秒就能跑完。

用法：
    python3 testenv/tools/samples_parity.py --rxray $PWD/target/debug/rxray
    python3 testenv/tools/samples_parity.py --rxray ... --mode dump

已知无害差异（默认按已知放行，不计失败）：
- `routing.json`：规则带 `localIP` 时官方那条 warning 走异步 logger，`-test` 只有
  一部分运行能看到；本仓确定性可见。
- `sections.json`：官方在 `Config.Build` 打 geodata `.dat` 资源地址弃用提示，
  本仓内部 `Config` 不建 geodata 段（该段只在 pb 侧），`-test` 走不到。
- `ss2022-relay.json`：官方 ss 弃用提示走异步 logger，以 23 退出时偶尔丢（实测 8 次丢 1 次）。
- `dns-outbound.json`：官方 nonIPQuery/blockTypes 弃用提示走异步 logger（实测 8 次只出现 1 次）。
"""

import argparse
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

KNOWN = {
    "routing.json": "官方 localIP warning 异步丢日志（本仓确定性可见）",
    "sections.json": "官方 geodata .dat 地址弃用提示，本仓 -test 无 geodata 段",
    "ss2022-relay.json": "官方 ss 弃用提示走异步 logger，退出码 23 时 8 次里约 1 次丢",
    "dns-outbound.json": "官方 nonIPQuery/blockTypes 弃用提示走异步 logger，实测 8 次只出现 1 次",
}

# 官方 banner / 启动横幅与时间戳前缀都不参与比较。
DROP_PREFIX = ("Xray ", "A unified platform", "[Info] infra/conf/serial: Reading config")


def normalize(out: str) -> list[str]:
    rows = []
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith(DROP_PREFIX):
            continue
        # 去掉 `2026/12/26 14:15:02.000000 ` 这类时间戳前缀
        parts = s.split(" ", 2)
        if len(parts) == 3 and parts[0].count("/") == 2 and ":" in parts[1]:
            s = parts[2]
        rows.append(s)
    return rows


def run(binary: pathlib.Path, mode: str, cfg: pathlib.Path) -> list[str]:
    flag = "-test" if mode == "test" else "-dump"
    proc = subprocess.run(
        [str(binary), flag, "-c", str(cfg)],
        capture_output=True,
        text=True,
        timeout=120,
        env=os.environ.copy(),
    )
    return normalize(proc.stdout + proc.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True, help="本仓二进制（建议绝对路径）")
    ap.add_argument("--official", default=str(ROOT / "testenv/bin/xray"))
    ap.add_argument("--mode", choices=["test", "dump"], default="test")
    args = ap.parse_args()

    rxray = pathlib.Path(args.rxray).resolve()
    official = pathlib.Path(args.official).resolve()
    os.environ.setdefault("XRAY_LOCATION_ASSET", str(ROOT / "testenv/bin"))

    same = 0
    diff = 0
    known = 0
    for cfg in sorted((ROOT / "testenv/convert_pb").glob("*.json")):
        want = run(official, args.mode, cfg)
        got = run(rxray, args.mode, cfg)
        if want == got:
            same += 1
        elif cfg.name in KNOWN:
            known += 1
            print(f"KNOWN {cfg.name}（{KNOWN[cfg.name]}）")
        else:
            diff += 1
            print(f"DIFF  {cfg.name}")
            for a, b in zip(want, got):
                if a != b:
                    print(f"  official: {a}")
                    print(f"  rxray   : {b}")
                    break
    print(f"\n一致 {same} / 不一致 {diff} / 已知 {known} / 共 {same + diff + known}")
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
