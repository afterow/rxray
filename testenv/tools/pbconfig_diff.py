#!/usr/bin/env python3
"""protobuf 配置直读对拍：`run -c <config.pb> -test` / `-dump`。

前面几个维度都是「JSON 进、JSON 或 pb 出」，这一条考的是**把 pb 当配置输入**
（`format_of(path) == protobuf` → `pb2conf` → 官方 conf 结构体 → 校验/回显），
和 `convert json` 只比反序列化结果不同，它还会走一遍 `-test` 的校验链与
`-dump` 的零值补全。

pb 统一由官方 `convert pb` 从 `testenv/configs` 生成，差异只可能出在 pb 读取侧。

用法：
    python3 testenv/tools/pbconfig_diff.py --rxray $PWD/target/debug/rxray
    python3 testenv/tools/pbconfig_diff.py --rxray ... -k hysteria
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? ")
KEEP_DEBUG = False


def strip_ts(text):
    """与 `config_diff.py` 同口径的归一化：去时间戳、版本横幅与 `[Info]` 读文件行。

    版本横幅两边必然不同（`rxray-0.1.0` / 官方提交号）；`[Info] …Reading config`
    描述的是「在读哪个文件」，我们喂的是临时 pb 路径，不参与比较。
    """
    out = []
    for raw in text.splitlines():
        line = TS.sub("", raw.rstrip("\r"))
        if line.startswith("Xray ") or line.startswith("A unified platform"):
            continue
        if line.startswith("[Info] "):
            continue
        # 官方这条 burst observatory 告警在创建期由 goroutine 打出，`-test` 退出时
        # 有时来得及有时来不及（同一份配置两种结果），按噪声过滤。
        if "app/observatory/burst: health check interval is too small" in line:
            continue
        # 官方 `[Debug]` 运行期日志走异步 buffered logger，进程退出时会丢掉尾部几行
        # （`app/log: Logger started`、`app/proxyman/inbound: creating stream worker`），
        # 与 `dir_diff.py` 同口径默认过滤，`--keep-debug` 才比。
        if not KEEP_DEBUG and "[Debug]" in line:
            continue
        out.append(line)
    return "\n".join(out)


def run(binary, args, workdir):
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    proc = subprocess.run(
        [binary] + args, capture_output=True, text=True, cwd=workdir, env=env
    )
    return proc.returncode, strip_ts(proc.stdout), strip_ts(proc.stderr)


def first_diff(a, b):
    al, bl = a.splitlines(), b.splitlines()
    for i in range(min(len(al), len(bl))):
        if al[i] != bl[i]:
            return f"行{i + 1}\n    官方 : {al[i][:160]}\n    rxray: {bl[i][:160]}"
    return f"行数不同：官方 {len(al)} / rxray {len(bl)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "target", "debug", "rxray"))
    ap.add_argument(
        "--official",
        default=os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray"),
    )
    ap.add_argument("--dir", default=os.path.join(TESTENV, "configs"))
    ap.add_argument(
        "--modes",
        default="test,dump",
        help="逗号分隔：test（-test）、dump（-dump）",
    )
    ap.add_argument(
        "--keep-debug",
        action="store_true",
        help="保留官方 [Debug] 运行期日志行（默认过滤，见 strip_ts 注释）",
    )
    ap.add_argument(
        "--only",
        default="",
        help="逗号分隔的文件名，只跑这几条（e2e 里用，把最贵的创建期检查钉住）",
    )
    ap.add_argument("-k", "--keyword", default="")
    args = ap.parse_args()

    global KEEP_DEBUG
    KEEP_DEBUG = args.keep_debug
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    cfgs = sorted(
        os.path.join(args.dir, n)
        for n in os.listdir(args.dir)
        if n.endswith(".json") and os.path.isfile(os.path.join(args.dir, n))
    )
    if args.keyword:
        cfgs = [c for c in cfgs if args.keyword in os.path.basename(c)]
    if args.only:
        wanted = {n.strip() for n in args.only.split(",") if n.strip()}
        cfgs = [c for c in cfgs if os.path.basename(c) in wanted]

    workdir = tempfile.mkdtemp(prefix="pbconfig-")
    pb = os.path.join(workdir, "in.pb")
    counts = {m: {"same": 0, "diff": 0, "skip": 0} for m in modes}
    bad = []
    for cfg in cfgs:
        if os.path.exists(pb):
            os.remove(pb)
        rc, _, err = run(args.official, ["convert", "pb", "-o", pb, cfg], workdir)
        if rc != 0 or not os.path.exists(pb):
            for m in modes:
                counts[m]["skip"] += 1
            continue
        base = os.path.basename(cfg)
        for mode in modes:
            flag = f"-{mode}"
            def once():
                orc, oout, oerr = run(args.official, ["run", "-c", pb, flag], workdir)
                rrc, rout, rerr = run(args.rxray, ["run", "-c", pb, flag], workdir)
                return orc, oout, oerr, rrc, rout, rerr

            # 机器重载时两边偶发「一方少一行异步日志」（官方 buffered logger 退出时丢），
            # 单跑又能对上；不一致就再试两遍，仍然不一致才算真差异。
            for attempt in range(3):
                orc, oout, oerr, rrc, rout, rerr = once()
                if orc == rrc and oout == rout and oerr == rerr:
                    break
            if orc == rrc and oout == rout and oerr == rerr:
                counts[mode]["same"] += 1
                continue
            counts[mode]["diff"] += 1
            detail = first_diff(oout, rout) if oout != rout else f"退出码 {orc}/{rrc}"
            if oerr != rerr:
                detail += f"；stderr 差异：{first_diff(oerr, rerr)}"
            bad.append((base, flag, detail))

    for base, flag, detail in bad[:10]:
        print(f"DIFF {base} {flag}: {detail}")
    parts = [
        f"{m}: 一致 {counts[m]['same']} / 不一致 {counts[m]['diff']} / 跳过 {counts[m]['skip']}"
        for m in modes
    ]
    print("\n" + "；".join(parts) + f"（共 {len(cfgs)} 条）")
    return 0 if all(c["diff"] == 0 for c in counts.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
