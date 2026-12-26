#!/usr/bin/env python3
"""`convert pb` 错误文案对拍：同一批配置分别交给 rxray 与官方 `xray convert pb`，
比对退出码、stdout/stderr 全部文本（时间戳归一化）。

为什么单独一个脚本：`convert_pb_diff.py` 只比成功路径的字节，而官方 convert 的
解码期错误（`failed to load config: … > failed to decode config: …`）与 Build 期
错误（`failed to load config: infra/conf: …`）各有独立包装，属于文本对拍范畴。

用法：
    python3 testenv/tools/convert_err_diff.py --rxray $PWD/target/debug/rxray
    python3 testenv/tools/convert_err_diff.py --rxray ... -k fakedns
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
TS = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ ", re.M)

FREEDOM = {"protocol": "freedom", "settings": {}}
SOCKS = {"inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}], "outbounds": [FREEDOM]}


def base(**kw):
    cfg = json.loads(json.dumps(SOCKS))
    cfg.update(kw)
    return cfg


# (名字, 文件内容文本, 是否已知差异)
CASES = [
    ("语法错-缺引号", '{bogus', None),
    ("语法错-尾逗号", '{"inbounds": [],}', None),
    ("语法错-截断", '{"inbounds": [', None),
    ("端口类型错", json.dumps(base(inbounds=[{"port": "x", "protocol": "socks"}])), None),
    ("端口范围错", json.dumps(base(inbounds=[{"port": "1-99999", "protocol": "socks"}])), None),
    ("inbounds 类型错", json.dumps(base(inbounds=1)), None),
    ("出站协议未知", json.dumps(base(inbounds=[{"port": 1080, "protocol": "nope", "settings": {}}])), None),
    ("dns clientIp 控制字符",
     json.dumps(base(dns={"servers": ["8.8.8.8"], "clientIp": "\u0001"})), None),
    ("fakedns 元素非对象", json.dumps(base(fakedns=[1])), None),
    ("fakedns 单对象", json.dumps(base(fakeDns={"ipPool": "10.0.0.0/8", "poolSize": 8})), None),
    ("fakedns 空数组", json.dumps(base(fakeDns=[])), None),
    ("fakedns 元素 null", json.dumps(base(fakeDns=[None])),
     "官方在 FakeDNSConfig.Build 上 nil 解引用 panic，本仓不复刻崩溃"),
    ("geodata cron 非法", json.dumps(base(geodata={"cron": "* * * * 60"})), None),
    ("xhttp headers.host",
     json.dumps(base(inbounds=[{"port": 1080, "protocol": "vless", "settings": {},
                                "streamSettings": {"network": "xhttp",
                                                   "xhttpSettings": {"headers": {"host": "a.com"}}}}])), None),
    ("version min 过高", json.dumps(base(version={"min": "99.0"})), None),
    ("路径不存在", None, None),  # 特殊：文件不存在
    ("目录当作配置", "@dir", None),
    ("扩展名不认", "@noext", None),
    ("toml 数组未闭合", "inbounds = [\n", None),
    ("toml 键非法", '{"a":}\n', None),
    ("yaml 语法错", "a: [\n", None),
    ("yaml 根是标量", "plain scalar\n", None),
    ("yaml 嵌套类型错", 'inbounds: 1\n', None),
]


def run(binary, path, out, workdir):
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.run([binary, "convert", "pb", "-o", out, path],
                       capture_output=True, text=True, cwd=workdir, env=env)
    text = TS.sub("", p.stdout + p.stderr)
    # 官方 `Reading config` 走异步 logger，错误退出路径上常被丢弃；两侧都过滤。
    lines = [l for l in text.splitlines() if "infra/conf/serial: Reading config" not in l]
    return p.returncode, "\n".join(lines).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "target", "debug", "rxray"))
    ap.add_argument("--official", default=os.path.join(TESTENV, "bin", "xray"))
    ap.add_argument("-k", "--keyword", default="")
    args = ap.parse_args()

    workdir = tempfile.mkdtemp(prefix="convert-err-")
    same = diff = known = 0
    bad = []
    for name, body, known_reason in CASES:
        if args.keyword and args.keyword not in name:
            continue
        if body is None:
            path = os.path.join(workdir, "missing.json")
        elif body == "@dir":
            path = os.path.join(workdir, "confdir.json")
            os.makedirs(path, exist_ok=True)
        elif body == "@noext":
            path = os.path.join(workdir, "plainconf")
            with open(path, "w") as fh:
                fh.write("{}")
        else:
            ext = ".toml" if name.startswith("toml") else (".yaml" if name.startswith("yaml") else ".json")
            path = os.path.join(workdir, "c" + ext)
            with open(path, "w") as fh:
                fh.write(body)
        # 两侧用同一个输出文件名，避免 `Output ProtoBuf file is …` 这行本身不同。
        out = os.path.join(workdir, "out.pb")
        if os.path.exists(out):
            os.remove(out)
        orc, otext = run(args.official, path, out, workdir)
        if os.path.exists(out):
            os.remove(out)
        rrc, rtext = run(args.rxray, path, out, workdir)
        if orc == rrc and otext == rtext:
            same += 1
            continue
        if known_reason:
            known += 1
            print(f"KNOWN {name}（{known_reason}）")
            continue
        diff += 1
        bad.append((name, orc, otext, rrc, rtext))
    for name, orc, otext, rrc, rtext in bad:
        print(f"DIFF {name}: rc 官方={orc} rxray={rrc}")
        print(f"  官方: {otext[:400]}")
        print(f"  rxray: {rtext[:400]}")
    print(f"\n一致 {same} / 不一致 {diff} / 已知 {known} / 共 {same + diff + known}")
    return 0 if diff == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
