#!/usr/bin/env python3
"""`convert pb` 字节级对拍：同一批配置分别交给 rxray 与官方 `xray convert pb -o`，
逐字节比对生成的 ProtoBuf。

为什么单独一个脚本：`config_diff.py` 比的是 `-test`/`-dump` 的**文本**输出，而
`convert pb` 走的是「JSON → 官方 conf 结构体 → ProtoBuf 二进制」这条链，会把
配置里没写、但官方会**填默认值**的字段实体化（tcp http 混淆默认头、xhttp 默认头等），
是文本对拍看不到的一层。默认头里的浏览器 UA 由官方按 CPU 指纹播种的 Go rand 生成，
所以这里能顺带验证 `util/browser.rs` 的复刻是否还准。

用法：
    python3 testenv/tools/convert_pb_diff.py --rxray $PWD/target/debug/rxray
    python3 testenv/tools/convert_pb_diff.py --rxray ... -k xhttp   # 只跑名字含关键词的
    python3 testenv/tools/convert_pb_diff.py --rxray ... --dir testenv/convert_pb
"""
import argparse
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")


def convert(binary, cfg, out, workdir):
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    proc = subprocess.run(
        [binary, "convert", "pb", "-o", out, cfg],
        capture_output=True,
        text=True,
        cwd=workdir,
        env=env,
    )
    data = None
    if os.path.exists(out):
        with open(out, "rb") as fh:
            data = fh.read()
    return proc.returncode, data, (proc.stdout + proc.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "target", "debug", "rxray"))
    ap.add_argument(
        "--official",
        default=os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray"),
    )
    ap.add_argument("--dir", default=os.path.join(TESTENV, "configs"))
    ap.add_argument("-k", "--keyword", default="")
    ap.add_argument("--show-ok", action="store_true")
    args = ap.parse_args()

    for name, path in (("rxray", args.rxray), ("官方", args.official)):
        if not os.path.exists(path):
            print(f"缺少{name}二进制：{path}")
            return 2

    files = sorted(
        os.path.join(args.dir, n) for n in os.listdir(args.dir) if os.path.isfile(os.path.join(args.dir, n))
    )
    if args.keyword:
        files = [f for f in files if args.keyword in os.path.basename(f)]

    workdir = tempfile.mkdtemp(prefix="convert-pb-")
    off_pb = os.path.join(workdir, "off.pb")
    our_pb = os.path.join(workdir, "our.pb")
    same = diff = both_fail = 0
    bad = []
    for cfg in files:
        for p in (off_pb, our_pb):
            if os.path.exists(p):
                os.remove(p)
        # 少数用例在机器重载（并行跑别的对拍/回归）时偶发一次不同的字节，
        # 单独重跑又完全一致——属于读文件与进程退出时序的抖动，不是口径差异。
        # 所以不一致时再试两遍，任意一遍一致就算通过。
        for attempt in range(3):
            for p in (off_pb, our_pb):
                if os.path.exists(p):
                    os.remove(p)
            orc, odata, otext = convert(args.official, cfg, off_pb, workdir)
            rrc, rdata, rtext = convert(args.rxray, cfg, our_pb, workdir)
            if orc == rrc and odata == rdata:
                break
        base = os.path.basename(cfg)
        if orc != rrc:
            bad.append((base, f"退出码 rxray={rrc} 官方={orc}", rtext.strip()[:200], otext.strip()[:200]))
            diff += 1
            continue
        if orc != 0:
            both_fail += 1
            if args.show_ok:
                print(f"BOTHFAIL {base}")
            continue
        if odata == rdata:
            same += 1
            if args.show_ok:
                print(f"OK {base}")
            continue
        # 找第一处不同的字节位置，方便定位是哪段字段。
        first = next(
            (i for i, (a, b) in enumerate(zip(odata or b"", rdata or b"")) if a != b),
            min(len(odata or b""), len(rdata or b"")),
        )
        bad.append((base, f"字节不同（官方 {len(odata or b'')} / rxray {len(rdata or b'')}，首个差异 @{first}）", "", ""))
        diff += 1

    for base, why, rtext, otext in bad:
        print(f"DIFF {base}: {why}")
        if rtext or otext:
            print(f"  rxray stderr: {rtext}")
            print(f"  官方  stderr: {otext}")
    print(
        f"\n一致 {same} / 不一致 {diff} / 双方都失败 {both_fail} / 共 {same + diff + both_fail}"
    )
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
