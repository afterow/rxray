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
    # 空输入：官方 convert 也先过 `failed to decode config: &{…}`，再 `… failed to read config file > EOF`。
    ("空文件", "@empty", None),
    ("纯空白", "   \n\t\n", None),
    ("只有注释", "// only comment\n", None),
    # strict 模式（`xray.json.strict`）空输入换成 `failed to parse remote JSON config`。
    ("strict 空文件", "@empty:strict", None),
    ("strict 只有注释", "// only comment\n:strict", None),
]

# `convert json`（TypedMessage pb → json）方向的错误文案：官方这一段是 `json.Unmarshal`，
# 措辞与位置前缀都和 serial 层不同（`unexpected end of JSON input`、无 `at line … char …`）。
# (名字, 内容, 已知原因)；`@pbgood` 表示用官方 `convert pb` 现生成一份合法的 core.Config pb。
JSON_CASES = [
    ('json-核心配置 pb 无 Any 包装', '@pbgood', None),
    ('json-非 pb 内容', 'notpb', None),
    ('json-空文件', '@empty', None),
    ('json-json 文件当 pb', '@json', None),
    ('json-顶层数组', '[]', None),
    ('json-顶层字符串', '"x"', None),
    ('json-顶层数字', '1', None),
    ('json-顶层 bool', 'true', None),
    ('json-type 是数字', '{"type": 123, "value": ""}', None),
    ('json-type 是 bool', '{"type": true, "value": ""}', None),
    ('json-type 是数组', '{"type": ["a"], "value": ""}', None),
    ('json-type 是对象', '{"type": {"a": 1}, "value": ""}', None),
    ('json-type 是 null', '{"type":null,"value":""}', None),
    ('json-value 是数字', '{"type": "xray.common.net.PortList", "value": 123}', None),
    ('json-value 是 bool', '{"type": "xray.common.net.PortList", "value": true}', None),
    ('json-value 元素超范围', '{"type": "xray.common.net.PortList", "value": [300]}', None),
    ('json-value 元素负数', '{"type": "xray.common.net.PortList", "value": [-1]}', None),
    ('json-value 元素浮点', '{"type": "xray.common.net.PortList", "value": [1.5]}', None),
    ('json-value 元素是字符串', '{"type": "xray.common.net.PortList", "value": ["a"]}', None),
    ('json-value 元素是对象', '{"type": "xray.common.net.PortList", "value": [{"a": 1}]}', None),
    ('json-value base64 非法字符', '{"type": "xray.common.net.PortList", "value": "!!!"}', None),
    ('json-value base64 长度不足', '{"type": "xray.common.net.PortList", "value": "AAA"}', None),
    ('json-value base64 padding 位置错', '{"type": "xray.common.net.PortList", "value": "A==="}', None),
    ('json-value base64 padding 后杂质', '{"type": "xray.common.net.PortList", "value": "AA=A"}', None),
    ('json-value base64 无 padding 长尾', '{"type": "xray.common.net.PortList", "value": "YWJjZA"}', None),
    ('json-value base64 非标准字母表', '{"type": "xray.common.net.PortList", "value": "_w=="}', None),
    ('json-value base64 含空格', '{"type": "xray.common.net.PortList", "value": "YW Jj"}', None),
    ('json-未知类型', '{"type": "a.b.C", "value": ""}', None),
    ('json-缺 type', '{"val":1}', None),
]

# `-o` 目标不可写时走 `os.WriteFile` 的 `open <path>: <reason>`。
# (名字, 目标, 已知原因)
OUT_CASES = [
    ("输出到目录", "@dir", None),
    ("输出到不存在的目录", "@nodir", None),
    ("输出到只读文件", "@readonly", None),
]

# 多输入混用：官方 `core.GetMergedConfig` 只允许一个 protobuf 配置文件。
# (名字, 输入占位列表, 已知原因)；`@cfg` 是合法的 JSON 配置，`@pb` 是现生成的合法 pb。
MIX_CASES = [
    ("混用 json+pb", ["@cfg", "@pb"], None),
    ("两个 pb", ["@pb", "@pb"], None),
    ("json+不存在的 pb", ["@cfg", "@missingpb"], None),
    ("多 json 合并", ["@cfg", "@cfg2"], None),
]


def run(binary, sub, path, out, workdir, strict=False):
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    if strict:
        env["XRAY_JSON_STRICT"] = "true"
    argv = [binary, "convert", "pb", "-o", out, path] if sub == "pb" else [binary, "convert", "json", path]
    p = subprocess.run(argv, capture_output=True, text=True, cwd=workdir, env=env)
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

    def cmp(name, sub, path, known_reason, strict=False, out=None):
        nonlocal same, diff, known
        # 两侧用同一个输出文件名，避免 `Output ProtoBuf file is …` 这行本身不同。
        if out is None:
            out = os.path.join(workdir, "out.pb")
        for target in ("official", "rxray"):
            if os.path.isfile(out):
                os.remove(out)
            binary = args.official if target == "official" else args.rxray
            rc, text = run(binary, sub, path, out, workdir, strict)
            if target == "official":
                orc, otext = rc, text
            else:
                rrc, rtext = rc, text
        if orc == rrc and otext == rtext:
            same += 1
            return
        if known_reason:
            known += 1
            print(f"KNOWN {name}（{known_reason}）")
            return
        diff += 1
        bad.append((name, orc, otext, rrc, rtext))

    # `convert json` 用的合法 pb：现让官方生成一份（内容随本仓无关）。
    good_pb = os.path.join(workdir, "good.pb")
    good_cfg = os.path.join(workdir, "good.json")
    with open(good_cfg, "w") as fh:
        fh.write(json.dumps(SOCKS))
    subprocess.run([args.official, "convert", "pb", "-o", good_pb, good_cfg],
                   capture_output=True, text=True, cwd=workdir,
                   env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")})

    for name, body, known_reason in CASES:
        if args.keyword and args.keyword not in name:
            continue
        strict = name.endswith(":strict") or (isinstance(body, str) and body.endswith(":strict"))
        if isinstance(body, str) and body.endswith(":strict"):
            body = body[: -len(":strict")]
        if body is None:
            path = os.path.join(workdir, "missing.json")
        elif body == "@empty":
            path = os.path.join(workdir, "empty.json")
            open(path, "w").close()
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
        cmp(name, "pb", path, known_reason, strict)

    for name, body, known_reason in JSON_CASES:
        if args.keyword and args.keyword not in name:
            continue
        if body == "@pbgood":
            path = good_pb
        elif body == "@json":
            path = good_cfg
        elif body == "@empty":
            path = os.path.join(workdir, "empty.pb")
            open(path, "w").close()
        else:
            path = os.path.join(workdir, "jinput.pb")
            with open(path, "w") as fh:
                fh.write(body)
        cmp(name, "json", path, known_reason)

    out_cfg = os.path.join(workdir, "outcfg.json")
    with open(out_cfg, "w") as fh:
        fh.write(json.dumps(SOCKS))
    for name, target, known_reason in OUT_CASES:
        if args.keyword and args.keyword not in name:
            continue
        if target == "@dir":
            out = os.path.join(workdir, "outdir")
            os.makedirs(out, exist_ok=True)
        elif target == "@nodir":
            out = os.path.join(workdir, "nodir", "out.pb")
        else:
            out = os.path.join(workdir, "ro.pb")
            with open(out, "w") as fh:
                fh.write("")
            os.chmod(out, 0o400)
        cmp(name, "pb", out_cfg, known_reason, out=out)

    for name, items, known_reason in MIX_CASES:
        if args.keyword and args.keyword not in name:
            continue
        cfg2 = os.path.join(workdir, "mix2.json")
        with open(cfg2, "w") as fh:
            fh.write(json.dumps({"inbounds": [{"port": 1081, "protocol": "socks", "settings": {}}]}))
        files = []
        for it in items:
            files.append({"@cfg": out_cfg, "@cfg2": cfg2, "@pb": good_pb, "@missingpb": os.path.join(workdir, "missing.pb")}[it])
        out = os.path.join(workdir, "mix.pb")
        for target in ("official", "rxray"):
            if os.path.isfile(out):
                os.remove(out)
            binary = args.official if target == "official" else args.rxray
            argv = [binary, "convert", "pb", "-o", out, *files]
            p = subprocess.run(argv, capture_output=True, text=True, cwd=workdir,
                               env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")})
            text = TS.sub("", p.stdout + p.stderr)
            text = "\n".join(
                l for l in text.splitlines() if "infra/conf/serial: Reading config" not in l
                and "infra/conf: [" not in l
            ).strip()
            if target == "official":
                orc, otext = p.returncode, text
            else:
                rrc, rtext = p.returncode, text
        if orc == rrc and otext == rtext:
            same += 1
        elif known_reason:
            known += 1
            print(f"KNOWN {name}（{known_reason}）")
        else:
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
