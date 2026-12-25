#!/usr/bin/env python3
"""protobuf 配置直读（`run -c x.pb -test`）的创建期检查回归。

全量对拍在 `testenv/tools/pbconfig_diff.py`（约 300 条，几分钟），CI 里跑不动；
这里挑几条**只在创建期才会报错**的配置，把这条链的关键分支钉住：

  A `[pbc-create]`      hysteria / masque 服务的传输类型校验
  B `[pbc-dns-create]`  dns 出站的 nameserver 解析错误
  C `[pbc-dns-qtype]`   dns 规则 `qType` 的 PortList 口径（逗号串合法）

这几条正是 2026-12-25 那次修复的对象：pb 分支原来只查 wire 解码与类型 id，
这几份配置会被判成 `Configuration OK.`，而官方是 `Failed to start: …`。

用法：
    python3 testenv/e2e/pbconfig_e2e.py
    RXRAY_BIN=/path/to/rxray python3 testenv/e2e/pbconfig_e2e.py
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
REPO = os.path.dirname(ROOT)
BIN = os.environ.get("RXRAY_BIN") or os.path.join(REPO, "target", "debug", "rxray")
TOOL = os.path.join(ROOT, "tools", "pbconfig_diff.py")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")

CASES = [
    (
        "[pbc-create] hysteria/masque 服务的传输校验与官方一致",
        "rx-hysteria-server.json,rx-masque-server.json",
    ),
    (
        "[pbc-dns-create] dns 出站 nameserver 解析错误与官方一致",
        "rx-client-dns-useip.json,rx-client-dns-ipmatch.json",
    ),
    ("[pbc-dns-qtype] dns 规则 qType 的 PortList 口径一致", "rx-dns-outbound.json"),
]

ok = 0
fail = 0


def run_only(names):
    proc = subprocess.run(
        [sys.executable, TOOL, "--rxray", BIN, "--modes", "test", "--only", names],
        capture_output=True,
        text=True,
        cwd=REPO,
        env={**os.environ, "RXRAY_BIN": BIN},
    )
    out = proc.stdout + proc.stderr
    tail = next((l.strip() for l in reversed(out.splitlines()) if "一致" in l), out.strip()[-200:])
    return proc.returncode == 0, tail


def main():
    for name, path in (("rxray", BIN), ("官方", OFFICIAL)):
        if not os.path.exists(path):
            print(f"SKIP: {name}二进制不存在：{path}")
            print("\nRESULT ok=0 fail=0")
            return 0

    global ok, fail
    for name, names in CASES:
        try:
            passed, detail = run_only(names)
        except Exception as exc:  # noqa: BLE001 - 任何异常都算这条用例失败
            passed, detail = False, f"异常：{exc}"
        if passed:
            ok += 1
            print(f"  PASS {name}")
        else:
            fail += 1
            print(f"  FAIL {name} {detail}")
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
