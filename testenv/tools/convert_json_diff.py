#!/usr/bin/env python3
"""`convert json` 对拍：一份 protobuf 交给 rxray 与官方反序列化回 JSON，逐字节比对。

与 `convert_pb_diff.py` 正相反，考的是「pb → 官方 conf 结构体 → JSON」这条链
（`pb2conf`）。为了让差异只可能出在反序列化侧，pb 统一由**官方**生成后再喂给两边。

每条用例跑两遍：不带 `-t`（纯 JSON）与带 `-t`（注入 type 信息）。

用法：
    python3 testenv/tools/convert_json_diff.py --rxray $PWD/target/debug/rxray
    python3 testenv/tools/convert_json_diff.py --rxray ... -k xhttp
"""
import argparse
import base64
import glob
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")


def run(binary, args, workdir):
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    proc = subprocess.run(
        [binary] + args, capture_output=True, text=True, cwd=workdir, env=env
    )
    return proc.returncode, proc.stdout, proc.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "target", "debug", "rxray"))
    ap.add_argument(
        "--official",
        default=os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray"),
    )
    ap.add_argument(
        "--sources",
        nargs="*",
        default=[os.path.join(TESTENV, "configs"), os.path.join(TESTENV, "convert_pb")],
        help="要转成 pb 的配置来源（目录或文件）",
    )
    ap.add_argument(
        "--types",
        choices=("both", "plain", "typed"),
        default="both",
        help="跑不带 -t 的、带 -t 的，或两者都跑（默认 both；CI 里用 plain 省一半时间，"
        "因为 -t 只多注入 type 字段，反序列化主体相同）",
    )
    ap.add_argument("-k", "--keyword", default="")
    args = ap.parse_args()

    cfgs = []
    for src in args.sources:
        if os.path.isdir(src):
            cfgs += sorted(
                os.path.join(src, n)
                for n in os.listdir(src)
                if n.endswith(".json") and os.path.isfile(os.path.join(src, n))
            )
        elif os.path.isfile(src):
            cfgs.append(src)
    if args.keyword:
        cfgs = [c for c in cfgs if args.keyword in os.path.basename(c)]

    workdir = tempfile.mkdtemp(prefix="convert-json-")
    pb = os.path.join(workdir, "in.pb")
    same = diff = both_fail = 0
    bad = []
    suffixes = {"both": ("", "-t"), "plain": ("",), "typed": ("-t",)}[args.types]
    for cfg in cfgs:
        for suffix in suffixes:
            if os.path.exists(pb):
                os.remove(pb)
            rc, _, _ = run(args.official, ["convert", "pb", "-o", pb, cfg], workdir)
            if rc != 0 or not os.path.exists(pb):
                both_fail += 1
                continue
            tm = os.path.join(workdir, "tm.json")
            with open(pb, "rb") as fh:
                raw = fh.read()
            with open(tm, "w") as fh:
                json.dump(
                    {
                        "type": "xray.core.Config",
                        "value": base64.b64encode(raw).decode(),
                    },
                    fh,
                )
            flags = ["convert", "json"] + (["-t"] if suffix else [])
            orc, oout, oerr = run(args.official, flags + [tm], workdir)
            rrc, rout, rerr = run(args.rxray, flags + [tm], workdir)
            label = os.path.basename(cfg) + suffix
            if orc != rrc or oout != rout:
                bad.append((label, orc, rrc, oout, rout, oerr, rerr))
                diff += 1
            else:
                same += 1

    for label, orc, rrc, oout, rout, oerr, rerr in bad[:8]:
        print(f"DIFF {label}: 退出码 官方={orc} rxray={rrc}，输出 {len(oout)} vs {len(rout)} 字节")
        ol, rl = oout.splitlines(), rout.splitlines()
        for i in range(min(len(ol), len(rl))):
            if ol[i] != rl[i]:
                print(f"  首个差异 行{i + 1}:\n    官方 : {ol[i]}\n    rxray: {rl[i]}")
                break
        else:
            print(f"  行数不同：官方 {len(ol)} 行 / rxray {len(rl)} 行")
        if oerr.strip() or rerr.strip():
            print(f"  官方 stderr: {oerr.strip()[:200]}")
            print(f"  rxray stderr: {rerr.strip()[:200]}")
    total = same + diff + both_fail
    print(f"\n一致 {same} / 不一致 {diff} / 生成阶段就失败 {both_fail} / 共 {total}")
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
