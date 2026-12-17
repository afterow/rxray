#!/usr/bin/env python3
"""多配置合并与 `-confdir` 口径对拍。

`configfmt_e2e.py` 已覆盖 yaml/toml 与 confdir 的基本形态；本脚本专攻
「多来源合成的语义」：

  1  `mc-two-json`         `-c a.json -c b.json`：两边的 inbound 都保留、顺序稳定
  2  `mc-override`         后一个文件的标量覆盖前一个（`log.loglevel`）
  3  `mc-three`            三个文件连续合并
  4  `mc-same-tag`         同 tag 入站被后者更新（`updated inbound with tag`）
  5  `mc-yaml-json`        yaml 与 json 混合合并
  6  `mc-toml-json`        toml 与 json 混合合并
  7  `mc-confdir-mixed`    confdir 混放 json/yaml/toml 与非配置扩展名
  8  `mc-confdir-plus-c`   `-confdir` 与 `-c` 同时给（`-c` 先、confdir 后按名排序）
  9  `mc-confdir-empty`    空 confdir → rc23
  10 `mc-confdir-missing`  confdir 不存在 → rc23
  11 `mc-c-missing`        `-c` 指向不存在的文件 → rc23
  12 `mc-c-dir`            `-c` 指向目录 → 官方按 `os.ReadFile` 报错
  13 `mc-dump-merge`       `-dump` 下同一组合并结果的输出
  14 `mc-inbounds-shape`   合并前的类型错（inbounds 是对象）不被后续文件掩盖
  15 `mc-legacy-loglevel`  顶层旧式 `loglevel` 与 `log.loglevel` 并存时的优先级

全部用例只走配置期路径（`-test` / `-dump`），不监听端口。
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? ", re.M)
VER_RE = re.compile(r"^Xray \S+ \(.*\)( \S+)? \(.*\)$")
# 配置文件路径带临时目录前缀，归一化后再比。
TMP_RE = re.compile(r"Reading config: &\{Name:[^}]*Format:(\w+)\}")


def normalize(text, tmp):
    text = TS_RE.sub("", text)
    if tmp:
        text = text.replace(tmp, "<tmp>")
    text = TMP_RE.sub(r"Reading config: &{Name:<tmp> Format:\1}", text)
    lines = []
    for ln in text.splitlines():
        # 官方日志是异步的，失败/成功退出时随机丢 Info 行，不做比对。
        if ln.startswith("[Info] "):
            continue
        lines.append("<version>" if VER_RE.match(ln) else ln)
    return "\n".join(lines).strip()


def run(binary, args, tmp):
    proc = subprocess.run(
        [binary] + args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        cwd=tmp,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")},
    )
    return proc.returncode, normalize(proc.stdout + proc.stderr, tmp)


A_JSON = {
    "log": {"loglevel": "warning"},
    "inbounds": [
        {
            "tag": "i1",
            "port": 10001,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "network": "tcp"},
        }
    ],
}
B_JSON = {
    "inbounds": [
        {
            "tag": "i2",
            "port": 10002,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "network": "tcp"},
        }
    ],
    "outbounds": [{"tag": "o1", "protocol": "freedom", "settings": {}}],
}
C_JSON = {"log": {"loglevel": "info"}}
DUP_JSON = {
    "inbounds": [
        {
            "tag": "i1",
            "port": 10009,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "network": "tcp"},
        }
    ]
}
# 用 warning 而不是 debug：官方 logger 异步输出，`[Debug]` 行在退出时
# 会随机丢失，属于已知的日志丢行而非配置语义差异。
YAML = "log:\n  loglevel: warning\n"
TOML = '[[inbounds]]\ntag = "t1"\nport = 10003\nprotocol = "dokodemo-door"\n'
SHAPE_JSON = {"inbounds": {"tag": "bad"}}
LEGACY_JSON = {"loglevel": "debug", "log": {"error": "/tmp/mc-err.log"}}


def write(tmp, name, content):
    path = os.path.join(tmp, name)
    os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) else None
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(content if isinstance(content, str) else json.dumps(content))
    return name


CASES = [
    ("mc-two-json", ["run", "-test", "-c", "a.json", "-c", "b.json"]),
    ("mc-override", ["run", "-test", "-c", "a.json", "-c", "c.json"]),
    ("mc-three", ["run", "-test", "-c", "a.json", "-c", "b.json", "-c", "c.json"]),
    ("mc-same-tag", ["run", "-test", "-c", "a.json", "-c", "dup.json"]),
    ("mc-yaml-json", ["run", "-test", "-c", "y.yaml", "-c", "b.json"]),
    ("mc-toml-json", ["run", "-test", "-c", "t.toml", "-c", "b.json"]),
    ("mc-confdir-mixed", ["run", "-test", "-confdir", "dir"]),
    ("mc-confdir-plus-c", ["run", "-test", "-c", "c.json", "-confdir", "dir"]),
    ("mc-confdir-empty", ["run", "-test", "-confdir", "empty"]),
    ("mc-confdir-missing", ["run", "-test", "-confdir", "nope"]),
    ("mc-c-missing", ["run", "-test", "-c", "nope.json"]),
    ("mc-c-dir", ["run", "-test", "-c", "dir"]),
    ("mc-dump-merge", ["run", "-dump", "-c", "a.json", "-c", "b.json"]),
    ("mc-inbounds-shape", ["run", "-test", "-c", "shape.json", "-c", "b.json"]),
    ("mc-legacy-loglevel", ["run", "-test", "-c", "legacy.json", "-c", "a.json"]),
]


def main():
    tmp = tempfile.mkdtemp(prefix="mergeconf-")
    try:
        write(tmp, "a.json", A_JSON)
        write(tmp, "b.json", B_JSON)
        write(tmp, "c.json", C_JSON)
        write(tmp, "dup.json", DUP_JSON)
        write(tmp, "shape.json", SHAPE_JSON)
        write(tmp, "legacy.json", LEGACY_JSON)
        write(tmp, "y.yaml", YAML)
        write(tmp, "t.toml", TOML)
        write(tmp, "dir/z.json", A_JSON)
        write(tmp, "dir/a.yaml", YAML)
        write(tmp, "dir/m.toml", TOML)
        write(tmp, "dir/readme.txt", "not a config")
        os.makedirs(os.path.join(tmp, "empty"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "dir"), exist_ok=True)
    except Exception as exc:  # noqa: BLE001 - fixture 出错直接报出来
        print(f"fixture 准备失败: {exc}")
        return 1
    passed = failed = 0
    try:
        for name, args in CASES:
            rc_a, out_a = run(BIN, args, tmp)
            rc_b, out_b = run(OFFICIAL, args, tmp)
            if rc_a == rc_b and out_a == out_b:
                passed += 1
                print(f"  PASS {name}  [rc {rc_a}]")
            else:
                failed += 1
                print(f"  FAIL {name}  [rc {rc_a}/{rc_b}]")
                for line_a, line_b in zip(out_a.splitlines(), out_b.splitlines()):
                    if line_a != line_b:
                        print(f"    rxray  : {line_a}")
                        print(f"    official: {line_b}")
                        break
                else:
                    print(f"    rxray  行数 {len(out_a.splitlines())} / 官方 {len(out_b.splitlines())}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
