#!/usr/bin/env python3
"""`convert pb` / `convert json` 字节级对拍（config 双向转换）。

两条链本身在 `testenv/tools/` 里已经是可单独跑的脚本，这里只做 e2e 包装，
让它们进 `run_e2e.py` / CI 的常规回归：

  A `[cv-pb-bytes]`   JSON → `convert pb`：全量配置的 pb 与官方逐字节一致
  B `[cv-json-bytes]` pb → `convert json`：反序列化回 JSON 与官方逐字节一致（不带 `-t`；
    本地想连 `-t` 一起查就跑 `convert_json_diff.py --types both`）

A 覆盖「官方会实体化默认值」的一层（配置里没写的字段，pb 里有实体）；
B 覆盖反向的 `pb2conf`。B 的 pb 统一由官方生成，差异只可能出在反序列化侧。

用法：
    python3 testenv/e2e/convert_pbjson_e2e.py
    RXRAY_BIN=/path/to/rxray python3 testenv/e2e/convert_pbjson_e2e.py
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
REPO = os.path.dirname(ROOT)
BIN = os.environ.get("RXRAY_BIN") or os.path.join(REPO, "target", "debug", "rxray")
TOOLS = os.path.join(ROOT, "tools")

ok = 0
fail = 0


def case(name, fn):
    global ok, fail
    try:
        passed, detail = fn()
    except Exception as exc:  # noqa: BLE001 - e2e 里任何异常都算这条用例失败
        passed, detail = False, f"异常：{exc}"
    if passed:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def run_tool(script, *extra):
    env = {**os.environ, "RXRAY_BIN": BIN}
    proc = subprocess.run(
        [sys.executable, os.path.join(TOOLS, script), "--rxray", BIN, *extra],
        capture_output=True,
        text=True,
        cwd=REPO,
        env=env,
    )
    return proc.returncode, proc.stdout + proc.stderr


def summary(output):
    """成功时只取最后那行「一致 N / 不一致 M / …」；失败时把 DIFF 行一起带上，好定位。"""
    lines = output.strip().splitlines()
    tail = next((l.strip() for l in reversed(lines) if "一致" in l), "")
    diffs = [l.strip() for l in lines if l.startswith("DIFF")]
    if diffs:
        return "；".join(diffs[:3]) + (f"（{tail}）" if tail else "")
    return tail or (lines[-1] if lines else "(无输出)")


def main():
    if not os.path.exists(BIN):
        print(f"SKIP: rxray 二进制不存在：{BIN}")
        print("\nRESULT ok=0 fail=0")
        return 0

    def pb_bytes():
        rc, out = run_tool("convert_pb_diff.py")
        return rc == 0, summary(out)

    def json_bytes():
        # 只跑不带 `-t` 的一遍：`-t` 仅多注入 type 字段，反序列化主体相同，
        # 全量两遍会把这条用例顶到 2.5 分钟，CI 的 240s 上限下不划算。
        rc, out = run_tool("convert_json_diff.py", "--types", "plain")
        return rc == 0, summary(out)

    case("[cv-pb-bytes] convert pb 生成的 protobuf 与官方逐字节一致", pb_bytes)
    case("[cv-json-bytes] convert json 反序列化结果与官方逐字节一致", json_bytes)

    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
