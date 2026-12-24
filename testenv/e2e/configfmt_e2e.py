#!/usr/bin/env python3
"""YAML/TOML 配置全链路端到端（批次 314）。

覆盖 `-c` / `-confdir` / `-format` / 默认探测 / stdin / 多文件合并 / `-dump` / 错误链：

  1  `[cf-yaml-dump-eq]`   yaml 与等价 json 的 `-dump` 输出一致
  2  `[cf-toml-dump-eq]`   toml 与等价 json 的 `-dump` 输出一致
  3  `[cf-yaml-test]`      `-test` yaml 通过，且 `Reading config: &{Name:… Format:yaml}`
  4  `[cf-toml-test]`      `-test` toml 通过，且 `Format:toml`
  5  `[cf-yaml-missing]`   缺 yaml 文件 → rc23 + `failed to read config: &{Name:… Format:yaml} > open`
  6  `[cf-txt-dump]`       不支持的扩展名 `-dump` → `{}`、rc0（MergeConfigFromFiles 跳过）
  7  `[cf-txt-test]`       不支持的扩展名 `-test` → rc23 + `core: Failed to get format of`
  8  `[cf-confdir-mixed]`  `-confdir` 混合 json+yaml 正常合并
  9  `[cf-confdir-fmt-json]`  `-format json` 只收 json|jsonc
  10 `[cf-confdir-fmt-yaml]`  `-format yaml` 只收 yaml|yml
  11 `[cf-confdir-empty]`  空 confdir → 继续默认探测 → 读 stdin EOF rc23
  12 `[cf-stdin-ok]`       stdin 喂 `{}` 的 `-test` 通过
  13 `[cf-stdin-empty]`    空 stdin `-dump` → `failed to read config file > EOF`
  14 `[cf-comment-only]`   只有注释的 json 剥注释后为空 → 官方 `failed to read config file > EOF`
  15 `[cf-empty-file]`     零字节 json → `failed to read config file > EOF`
  16 `[cf-yaml-syntax]`    yaml 语法错 → `failed to convert yaml to json`
  17 `[cf-toml-syntax]`    toml 语法错 → `failed to convert toml to map`（单行位置前缀）
  18 `[cf-pb-dump-skip]`   `.pb` 在 `-dump` 里被静默跳过（输出 `{}`、rc 0）
  19 `[cf-strict-comment]`  `XRAY_JSON_STRICT=true` 下注释文件报 `failed to parse remote JSON config`
  20 `[cf-strict-empty]`    strict 下空文件报 `unexpected end of JSON input`（非 EOF）
  21 `[cf-strict-ok]`       strict 下无注释文件照常 `Configuration OK.`
  22 `[cf-strict-dump]`     strict 的错误链在 `-dump` 上也一样
  23 `[cf-strict-yaml]`     strict 只影响 json，yaml 仍宽松解码
  24 `[cf-strict-value-1]`  `XRAY_JSON_STRICT=1` 不算启用（精确 `true` 才生效）
  25 `[cf-strict-lower]`    小写 `xray.json.strict=true` 同样生效
  26 `[cf-strict-multi]`    strict 多文件合并时任一文件带注释即报错

全部用例都是配置期路径（`-test` / `-dump` 不监听端口），无网络依赖。
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def rxray(args, cwd=None, stdin_data=None, extra_env=None):
    env = {k: v for k, v in os.environ.items()
           if k not in ("XRAY_JSON_STRICT", "xray.json.strict")}
    env["XRAY_LOCATION_ASSET"] = ASSET
    if extra_env:
        env.update(extra_env)
    p = subprocess.run(
        [BIN] + args, capture_output=True, text=True, env=env,
        cwd=cwd, input=stdin_data, timeout=60,
    )
    return p.returncode, p.stdout, p.stderr


JSON_CFG = {"log": {"loglevel": "warning"}, "dns": {"servers": ["1.2.3.4"]},
            "outbounds": [{"tag": "d", "protocol": "freedom"}]}

YAML_CFG = """log:
  loglevel: warning
dns:
  servers:
    - "1.2.3.4"
outbounds:
  - tag: d
    protocol: freedom
"""

TOML_CFG = """[log]
loglevel = "warning"

[dns]
servers = ["1.2.3.4"]

[[outbounds]]
tag = "d"
protocol = "freedom"
"""


def dump_of(path, cwd):
    rc, out, _ = rxray(["run", "-c", path, "-dump"], cwd=cwd)
    return rc, out.strip()


def main():
    tmp = tempfile.mkdtemp(prefix="cf-e2e-")
    try:
        j = os.path.join(tmp, "tj.json")
        y = os.path.join(tmp, "tj.yaml")
        t = os.path.join(tmp, "tj.toml")
        for path, text in ((j, json.dumps(JSON_CFG)), (y, YAML_CFG), (t, TOML_CFG)):
            with open(path, "w") as f:
                f.write(text)

        rc_j, dump_j = dump_of(j, tmp)
        rc_y, dump_y = dump_of(y, tmp)
        rc_t, dump_t = dump_of(t, tmp)
        check("[cf-yaml-dump-eq]", rc_j == rc_y == 0 and dump_j == dump_y,
              f"rc={rc_j}/{rc_y}\njson={dump_j}\nyaml={dump_y}")
        check("[cf-toml-dump-eq]", rc_j == rc_t == 0 and dump_j == dump_t,
              f"rc={rc_j}/{rc_t}\njson={dump_j}\ntoml={dump_t}")

        rc, out, _ = rxray(["run", "-c", y, "-test"], cwd=tmp)
        check("[cf-yaml-test]",
              rc == 0 and "Configuration OK." in out and "Format:yaml}" in out, out)
        rc, out, _ = rxray(["run", "-c", t, "-test"], cwd=tmp)
        check("[cf-toml-test]",
              rc == 0 and "Configuration OK." in out and "Format:toml}" in out, out)

        miss = os.path.join(tmp, "nope.yaml")
        rc, out, _ = rxray(["run", "-c", miss, "-test"], cwd=tmp)
        check("[cf-yaml-missing]",
              rc == 23 and "failed to read config: &{Name:" in out
              and "Format:yaml}" in out and "open " in out, out)

        txt = os.path.join(tmp, "tj.txt")
        with open(txt, "w") as f:
            f.write(json.dumps(JSON_CFG))
        rc, out, _ = rxray(["run", "-c", txt, "-dump"], cwd=tmp)
        check("[cf-txt-dump]", rc == 0 and out.strip() == "{}", f"rc={rc} {out!r}")
        rc, out, _ = rxray(["run", "-c", txt, "-test"], cwd=tmp)
        check("[cf-txt-test]",
              rc == 23 and "core: Failed to get format of" in out, out)

        cd = os.path.join(tmp, "cd")
        os.makedirs(cd)
        with open(os.path.join(cd, "a.json"), "w") as f:
            f.write(json.dumps({"log": {"loglevel": "warning"},
                                "outbounds": [{"tag": "fromjson", "protocol": "freedom"}]}))
        with open(os.path.join(cd, "b.yaml"), "w") as f:
            f.write('outbounds:\n  - tag: fromyaml\n    protocol: blackhole\n')
        rc, out, _ = rxray(["run", "-confdir", cd, "-dump"], cwd=tmp)
        check("[cf-confdir-mixed]",
              rc == 0 and "fromjson" in out and "fromyaml" in out, f"rc={rc} {out}")

        rc, out, _ = rxray(["run", "-confdir", cd, "-format", "json", "-dump"], cwd=tmp)
        check("[cf-confdir-fmt-json]",
              rc == 0 and "fromjson" in out and "fromyaml" not in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-confdir", cd, "-format", "yaml", "-dump"], cwd=tmp)
        check("[cf-confdir-fmt-yaml]",
              rc == 0 and "fromyaml" in out and "fromjson" not in out, f"rc={rc} {out}")

        ed = os.path.join(tmp, "empty-dir")
        os.makedirs(ed)
        rc, out, _ = rxray(["run", "-confdir", ed, "-dump"], cwd=tmp, stdin_data="")
        check("[cf-confdir-empty]",
              rc == 23 and "Format:json} > infra/conf/serial: failed to read config file > EOF" in out,
              f"rc={rc} {out}")

        rc, out, _ = rxray(["run", "-test"], cwd=tmp, stdin_data="{}\n")
        check("[cf-stdin-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-dump"], cwd=tmp, stdin_data="")
        check("[cf-stdin-empty]",
              rc == 23 and "failed to read config file > EOF" in out, f"rc={rc} {out}")

        cmt = os.path.join(tmp, "cmt.json")
        with open(cmt, "w") as f:
            f.write("// only a comment\n")
        rc, out, _ = rxray(["run", "-c", cmt, "-test"], cwd=tmp)
        check("[cf-comment-only]",
              rc == 23 and "failed to read config file > EOF" in out, f"rc={rc} {out}")

        emp = os.path.join(tmp, "empty.json")
        open(emp, "w").close()
        rc, out, _ = rxray(["run", "-c", emp, "-test"], cwd=tmp)
        check("[cf-empty-file]",
              rc == 23 and "failed to read config file > EOF" in out, f"rc={rc} {out}")

        bady = os.path.join(tmp, "bad.yaml")
        with open(bady, "w") as f:
            f.write("[log\n")
        rc, out, _ = rxray(["run", "-c", bady, "-test"], cwd=tmp)
        check("[cf-yaml-syntax]",
              rc == 23 and "failed to convert yaml to json >" in out, f"rc={rc} {out}")

        badt = os.path.join(tmp, "bad.toml")
        with open(badt, "w") as f:
            f.write("[log\n")
        rc, out, _ = rxray(["run", "-c", badt, "-dump"], cwd=tmp)
        check("[cf-toml-syntax]",
              rc == 23 and "failed to convert toml to map > (" in out, f"rc={rc} {out}")

        pb = os.path.join(tmp, "fake.pb")
        with open(pb, "wb") as f:
            f.write(b"\x01\x02")
        rc, out, _ = rxray(["run", "-c", pb, "-dump"], cwd=tmp)
        check("[cf-pb-dump-skip]", rc == 0 and out.strip() == "{}", f"rc={rc} {out!r}")

        cmt = os.path.join(tmp, "cmt.json")
        with open(cmt, "w") as f:
            f.write('{\n // c\n "log": {"loglevel": "warning"}\n}\n')
        strict = {"XRAY_JSON_STRICT": "true"}
        rc, out, _ = rxray(["run", "-c", cmt, "-test"], cwd=tmp, extra_env=strict)
        check("[cf-strict-comment]",
              rc == 23 and "failed to parse remote JSON config >" in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", emp, "-test"], cwd=tmp, extra_env=strict)
        check("[cf-strict-empty]",
              rc == 23 and "failed to parse remote JSON config > unexpected end of JSON input" in out,
              f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", j, "-test"], cwd=tmp, extra_env=strict)
        check("[cf-strict-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", cmt, "-dump"], cwd=tmp, extra_env=strict)
        check("[cf-strict-dump]",
              rc == 23 and "failed to parse remote JSON config >" in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", y, "-test"], cwd=tmp, extra_env=strict)
        check("[cf-strict-yaml]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", cmt, "-test"], cwd=tmp,
                           extra_env={"XRAY_JSON_STRICT": "1"})
        check("[cf-strict-value-1]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", cmt, "-test"], cwd=tmp,
                           extra_env={"xray.json.strict": "true"})
        check("[cf-strict-lower]",
              rc == 23 and "failed to parse remote JSON config >" in out, f"rc={rc} {out}")
        rc, out, _ = rxray(["run", "-c", j, "-c", cmt, "-test"], cwd=tmp, extra_env=strict)
        check("[cf-strict-multi]",
              rc == 23 and "failed to parse remote JSON config >" in out, f"rc={rc} {out}")

        # strict 走官方 `json.Unmarshal`：不剥注释、整个输入必须恰好一个值、错误不带位置串。
        def _strict_case(label, body, needle):
            q = os.path.join(tmp, label + ".json")
            with open(q, "wb") as f:
                f.write(body)
            rc, out, _ = rxray(["run", "-c", q, "-test"], cwd=tmp, extra_env=strict)
            check(f"[{label}]", rc == 23 and needle in out, f"rc={rc} {out}")

        _strict_case("cf-strict-comment-token", b'{"inbounds": /* x */ \xff}',
                     "failed to parse remote JSON config > invalid character '/' looking for beginning of value")
        _strict_case("cf-strict-trailing-comment",
                     b'{"inbounds":[{"protocol":"socks","port":10800,"settings":{}}],'
                     b'"outbounds":[{"protocol":"freedom","settings":{}}]}\n// t\n\xff',
                     "failed to parse remote JSON config > invalid character '/' after top-level value")
        _strict_case("cf-strict-trailing-byte",
                     b'{"inbounds":[{"protocol":"socks","port":10800,"settings":{}}],'
                     b'"outbounds":[{"protocol":"freedom","settings":{}}]}\xff',
                     "failed to parse remote JSON config > invalid character '\\xff' after top-level value")
        _strict_case("cf-strict-bom", b'\xef\xbb\xbf// c\n',
                     "invalid character '\\ufeff' looking for beginning of value")

        # ===== YAML：plain scalar 缩进续行折叠、map 后接序列项、%YAML 版本指令 =====
        def _yaml_case(label, body, want_rc, needle):
            q = os.path.join(tmp, label + ".yaml")
            with open(q, "wb") as f:
                f.write(body)
            rc, out, _ = rxray(["run", "-c", q, "-test"], cwd=tmp)
            check(f"[{label}]", rc == want_rc and needle in out, f"rc={rc} {out}")

        _yaml_case("cf-yaml-fold-continuation", b"log:\n  loglevel: a\n    b\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-map-then-seq", b"a: 1\n- c\n",
                   23, "yaml: line 1: did not find expected key")
        _yaml_case("cf-yaml-yaml12", b"%YAML 1.2\n---\na: 1\n",
                   23, "yaml: found incompatible YAML document")
        _yaml_case("cf-yaml-yaml11-ok", b"%YAML 1.1\n---\nlog:\n  loglevel: warning\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-tab-after-inline", b"a: 1\n\tb: 2\n",
                   23, "yaml: line 2: found a tab character that violates indentation")
        _yaml_case("cf-yaml-tab-first-token", b"\tlog: 1\n",
                   23, "failed to convert yaml to json > yaml: found character that cannot start any token")
        _yaml_case("cf-yaml-end-marker-truncates", b"a: 1\n...\n[bad\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-end-marker-only", b"# c\n...\n",
                   23, "yaml: line 1: did not find expected node content")
        _yaml_case("cf-yaml-tag-str", b"log:\n  loglevel: !!str 5\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-tag-int", b'log:\n  loglevel: !!int "5"\n',
                   23, "json: cannot unmarshal number into Go struct field Config.log.loglevel of type string")
        _yaml_case("cf-yaml-tag-bool", b"log:\n  loglevel: !!bool true\n",
                   23, "json: cannot unmarshal bool into Go struct field Config.log.loglevel of type string")
        _yaml_case("cf-yaml-tag-null", b"log:\n  loglevel: !!null\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-multi-doc", b"log:\n  loglevel: warning\n---\nlog: 1\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-tag-then-anchor", b"a: !!str &x 5\nb: *x\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-binary-tag", b"log:\n  loglevel: !!binary d2FybmluZw==\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-block-indent-indicator", b"log:\n  loglevel: |2\n      a\n    b\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-block-tab-in-content", b"log:\n  loglevel: |\n\twarning\n",
                   23, "yaml: line 3: found a tab character where an indentation space is expected")
        _yaml_case("cf-yaml-block-indent-short", b"log:\n  loglevel: |2\n   warning\n",
                   23, "yaml: line 2: did not find expected key")
        _yaml_case("cf-yaml-flow-multiline-map", b"log: {\n  loglevel: warning\n}\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-flow-multiline-seq",
                   b"inbounds: [\n  {protocol: socks, port: 10800, settings: {}}\n]\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-flow-multiline-scalar-seq", b"a: [\n  1,\n  2\n]\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-flow-multiline-trailing-comma",
                   b"log: {\n  loglevel: warning,\n}\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-flow-unterminated", b"log: {\n  loglevel: warning\n",
                   23, "yaml: line 2: did not find expected ',' or '}'")
        _yaml_case("cf-yaml-flow-inline-comment", b"a: [1, # c\n  2]\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-flow-map-comment", b"log: { # c\n  loglevel: warning\n}\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-fold-blank", b"log:\n  loglevel: >\n    x\n\n    y\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-fold-more-indented", b"log:\n  loglevel: >\n    x\n     y\n    z\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-fold-leading-blank", b"log:\n  loglevel: >\n\n    x\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-tag-directive",
                   b"%TAG !e! tag:example.com,2000:app/\n---\nlog: {loglevel: !e!foo bar}\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-tag-directive-default",
                   b"%TAG !! tag:yaml.org,2002:\n---\nlog: {loglevel: !!str 5}\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-tag-undefined-handle", b"a: 1\nb: !e!x\n",
                   23, "yaml: line 1: found undefined tag handle")
        _yaml_case("cf-yaml-flow-tag",
                   b"inbounds: [{protocol: socks, port: 10800, settings: {}, tag: !!str 9}]\n",
                   0, "Configuration OK.")
        # flow mapping 两项之间少逗号：行号指向缺逗号的键值行。
        _yaml_case("cf-yaml-flow-map-missing-comma-eof",
                   b"a: {b: 1\nc: 2\n",
                   23, "yaml: line 1: did not find expected ',' or '}'")
        _yaml_case("cf-yaml-flow-map-missing-comma-closed",
                   b"a: {b: 1\nc: 2}\n",
                   23, "yaml: line 1: did not find expected ',' or '}'")
        _yaml_case("cf-yaml-flow-map-missing-comma-nested",
                   b"a: {b: 1\n  c: 2}\n",
                   23, "yaml: line 1: did not find expected ',' or '}'")
        # 值折行与 sequence 折行合法。
        _yaml_case("cf-yaml-flow-value-wrap", b"a: {b: hello\n  world}\n",
                   0, "Configuration OK.")
        # 块标量缩进指示符：0 与其它的两类文案，第 1 行不带行号。
        _yaml_case("cf-yaml-block-indent-zero", b"a: |0\n  x\n",
                   23, "yaml: found an indentation indicator equal to 0")
        _yaml_case("cf-yaml-block-indent-zero-line2", b"a:\n  b: |0\n    x\n",
                   23, "yaml: line 2: found an indentation indicator equal to 0")
        _yaml_case("cf-yaml-block-indent-two-digit", b"a: |10\n  x\n",
                   23, "yaml: did not find expected comment or line break")
        _yaml_case("cf-yaml-block-indent-letter", b"a: |x\n  x\n",
                   23, "yaml: did not find expected comment or line break")
        _yaml_case("cf-yaml-block-indent-two", b"a: |2\n   x\n",
                   0, "Configuration OK.")
        # 值位置上又出现 `key: `。
        _yaml_case("cf-yaml-value-extra-colon", b"a: b: c\n",
                   23, "yaml: mapping values are not allowed in this context")
        _yaml_case("cf-yaml-value-extra-colon-line2", b"a:\n  b: c: d\n",
                   23, "yaml: line 2: mapping values are not allowed in this context")
        _yaml_case("cf-yaml-value-merge-extra-colon", b"a: <<: 1\n",
                   23, "yaml: mapping values are not allowed in this context")
        # 块内容缩进不足：报在最后一个内容行。
        _yaml_case("cf-yaml-block-short-indent", b"a: |\n  x\n b\n",
                   23, "yaml: line 2: did not find expected key")
        _yaml_case("cf-yaml-block-short-indent-deep", b"a: |\n    x\n  y\n",
                   23, "yaml: line 2: did not find expected key")

        # 嵌套深度：官方上限 10000 层，超出报 `exceeded max depth` 带位置串。
        _deep_ok = os.path.join(tmp, "cf-deep-200.json")
        with open(_deep_ok, "wb") as f:
            f.write(b'{"log":{"loglevel":"warning"},"x":' + b"[" * 200 + b"]" * 200 + b"}")
        _rc, _out, _ = rxray(["run", "-c", _deep_ok, "-test"], cwd=tmp)
        check("[cf-json-deep-200]", _rc == 0 and "Configuration OK." in _out, _out[-120:])
        _deep_bad = os.path.join(tmp, "cf-deep-10000.json")
        with open(_deep_bad, "wb") as f:
            f.write(b'{"log":{"loglevel":"warning"},"x":' + b"[" * 10000 + b"]" * 10000 + b"}")
        _rc, _out, _ = rxray(["run", "-c", _deep_bad, "-test"], cwd=tmp)
        check("[cf-json-deep-10000]",
              _rc == 23 and "at line 1 char 10034 > exceeded max depth" in _out, _out[-160:])

        # dump 字符串转义：U+2028 落成 `\u2028`（Go encoding/json 行为）。
        _esc = os.path.join(tmp, "cf-dump-u2028.json")
        with open(_esc, "w", encoding="utf-8") as f:
            json.dump({"outbounds": [{"protocol": "freedom", "tag": "a\u2028b"}]}, f)
        _rc, _out = dump_of(_esc, tmp)
        check("[cf-dump-u2028-escape]", _rc == 0 and "a\\u2028b" in _out, _out[-80:])
        _yaml_case("cf-yaml-block-keep-blank", b"log:\n  loglevel: |+\n    a\n\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-block-inner-hash", b"log:\n  loglevel: |\n    # c\n",
                   0, "Configuration OK.")
        _yaml_case("cf-yaml-block-in-seq", b"a:\n- |+\n  x\n\nb: 1\n",
                   0, "Configuration OK.")

        # ===== TOML：值后多余 token、Inf/NaN 拒绝 =====
        def _toml_case(label, body, needle):
            q = os.path.join(tmp, label + ".toml")
            with open(q, "wb") as f:
                f.write(body)
            rc, out, _ = rxray(["run", "-c", q, "-test"], cwd=tmp)
            check(f"[{label}]", rc == 23 and needle in out, f"rc={rc} {out}")

        _toml_case("cf-toml-trailing-int", b"log = 1 2\n",
                   "(1, 9): unexpected token Integer")
        _toml_case("cf-toml-trailing-string", b'log = 1 "x"\n',
                   "(1, 10): unexpected token String")
        _toml_case("cf-toml-inf", b"log = inf\n",
                   "failed to convert map to json > json: unsupported value: +Inf")
        _toml_case("cf-toml-nan", b"log = nan\n",
                   "failed to convert map to json > json: unsupported value: NaN")
        # 裸日期日越界：go-toml 交给 time.Parse，按该月实际天数（含闰年）判。
        _toml_case("cf-toml-date-day-overflow", b"d = 1979-02-30\n",
                   '(1, 5): parsing time "1979-02-30": day out of range')
        _toml_case("cf-toml-date-day-overflow-apr", b"d = 1979-04-31\n",
                   '(1, 5): parsing time "1979-04-31": day out of range')
        _toml_case("cf-toml-date-day-overflow-leap", b"d = 2000-02-30\n",
                   '(1, 5): parsing time "2000-02-30": day out of range')
        _toml_case("cf-toml-date-day-overflow-nonleap", b"d = 1900-02-29\n",
                   '(1, 5): parsing time "1900-02-29": day out of range')
        # 合法裸日期也过不了 map→JSON，列号指向值末字节。
        _toml_case("cf-toml-bare-date-valid", b"d = 2000-02-29\n",
                   "(1, 15): parsing error: incorrect date/time separation character: ")
        _toml_case("cf-toml-bare-date-valid-dashed", b"d = 1979-02-28\n",
                   "(1, 15): parsing error: incorrect date/time separation character: ")
        # 数字越界文案：剥掉 `_` 与进制前缀后按 strconv 的字面量转述。
        _toml_case("cf-toml-overflow-u64", b"d = 18446744073709551616\n",
                   '(1, 5): strconv.ParseUint: parsing "18446744073709551616": value out of range')
        _toml_case("cf-toml-overflow-i64", b"d = -9223372036854775809\n",
                   '(1, 5): strconv.ParseInt: parsing "-9223372036854775809": value out of range')
        _toml_case("cf-toml-overflow-plus", b"d = +9223372036854775808\n",
                   '(1, 5): strconv.ParseUint: parsing "+9223372036854775808": invalid syntax')
        _toml_case("cf-toml-overflow-hex", b"d = 0xFFFFFFFFFFFFFFFFF\n",
                   '(1, 5): strconv.ParseUint: parsing "FFFFFFFFFFFFFFFFF": value out of range')
        _toml_case("cf-toml-overflow-underscore", b"d = 99_999_999_999_999_999_999\n",
                   '(1, 5): strconv.ParseUint: parsing "99999999999999999999": value out of range')
        _toml_case("cf-toml-overflow-float", b"d = 1e400\n",
                   '(1, 5): strconv.ParseFloat: parsing "1e400": value out of range')

        # ===== 批次 471：YAML/TOML 语法错末句与位置（矩阵 A1–A10，纯配置期）=====
        def write_b471(name, text):
            p = os.path.join(tmp, name)
            with open(p, "w") as f:
                f.write(text)
            return p

        # 样本与 artifacts/logs/b471-oracle-cases 逐字一致（y3 的 tab 必须是真实制表符）。
        y1 = write_b471("b471-y1.yaml",
                        "log:\n  loglevel: warning\noutbounds:\n"
                        "  - protocol: freedom\n    tag: direct\n"
                        "  - protocol: blackhole\n   tag: badindent\n")
        y2 = write_b471("b471-y2.yaml",
                        'log:\n  loglevel: "warning\n'
                        "outbounds:\n  - protocol: freedom\n    tag: direct\n")
        y3 = write_b471("b471-y3.yaml",
                        "log:\n  loglevel: warning\noutbounds:\n"
                        "\t- protocol: freedom\n    tag: direct\n")
        y4 = write_b471("b471-y4.yaml",
                        "outbounds:\n  - protocol: freedom\n    tag: direct\n"
                        "    settings: {a: 1, b: 2\n")
        t1 = write_b471("b471-t1.toml", '[log]\nloglevel "warning"\n')
        t2 = write_b471("b471-t2.toml",
                        '[log]\nloglevel = "warning"\nloglevel = "info"\n')
        t3 = write_b471("b471-t3.toml", "[log]\nloglevel = 123\n")
        t4 = write_b471("b471-t4.toml",
                        '[outbounds]\nprotocol = "freedom"\nport = 12abc\n')
        y_cases = [("y1", y1, "yaml: line 6: did not find expected '-' indicator"),
                   ("y2", y2, "yaml: line 6: found unexpected end of stream"),
                   ("y3", y3, "yaml: line 4: found character that cannot start any token"),
                   ("y4", y4, "yaml: line 4: did not find expected ',' or '}'")]
        t_cases = [("t1", t1, "(2, 10): was expecting token =, but got keys cannot contain new lines instead"),
                   ("t2", t2, "(3, 1): The following key was defined twice: log.loglevel"),
                   ("t4", t4, "(3, 10): parsing error: no value can start with a")]

        def norm_out(p, out):
            return out.replace(p, "<CFG>")

        # A1–A4：YAML 四例末句逐字（行号随固定样本，可逐字）。
        for cid, p, tail in y_cases:
            rc, out, _ = rxray(["run", "-c", p, "-test"], cwd=tmp)
            n = norm_out(p, out)
            check(f"[cf-b471-{cid}-yaml-tail]",
                  rc == 23 and f"failed to convert yaml to json > {tail}" in n,
                  f"rc={rc} tail={tail!r} out={n[-400:]}")

        # A5：YAML 错误链外层前缀固定（路径/Name 动态段归一化后锁结构）。
        chain_ok = True
        chain_detail = []
        for cid, p, _ in y_cases:
            rc, out, _ = rxray(["run", "-c", p, "-test"], cwd=tmp)
            n = norm_out(p, out)
            cond = (rc == 23
                    and "failed to load config files: [<CFG>]" in n
                    and "failed to decode config: &{Name:<CFG> Format:yaml}" in n
                    and "failed to convert yaml to json >" in n)
            chain_ok = chain_ok and cond
            chain_detail.append(f"{cid}:{cond}")
        check("[cf-b471-a5-yaml-chain-prefix]", chain_ok, " ".join(chain_detail))

        # A6/A7/A8：TOML 解析期三类语法错末句逐字（pelletier 形态 (line, col)）。
        for cid, p, tail in t_cases:
            rc, out, _ = rxray(["run", "-c", p, "-test"], cwd=tmp)
            n = norm_out(p, out)
            check(f"[cf-b471-{cid}-toml-tail]",
                  rc == 23 and f"failed to convert toml to map > {tail}" in n,
                  f"rc={rc} tail={tail!r} out={n[-400:]}")

        # A9：t3 类型错发生在转换后 JSON 阶段，锁前缀坐标与末段结构体路径（位置随转换格式可变）。
        rc, out, _ = rxray(["run", "-c", t3, "-test"], cwd=tmp)
        n = norm_out(t3, out)
        check("[cf-b471-a9-t3-type-mismatch]",
              rc == 23
              and "failed to read config file at line 1 char 22 >" in n
              and "json: cannot unmarshal number into Go struct field Config.log.loglevel of type string" in n,
              f"rc={rc} out={n[-500:]}")

        # A10：-dump 横切——y/t 八例 dump 均 rc23，无 Reading、无最外层 Failed to start，
        # 错误链以 infra/conf/serial: failed to decode config: 起始。
        dump_ok = True
        dump_detail = []
        for cid, p, _ in y_cases + t_cases:
            rc, out, _ = rxray(["run", "-c", p, "-dump"], cwd=tmp)
            n = norm_out(p, out).lstrip()
            cond = (rc == 23
                    and "Reading config:" not in out
                    and "Failed to start: main: failed to load config files" not in out
                    and n.startswith("infra/conf/serial: failed to decode config:"))
            dump_ok = dump_ok and cond
            dump_detail.append(f"{cid}:{cond}")
        check("[cf-b471-a10-dump-no-outer]", dump_ok, " ".join(dump_detail))

        # A11：解析阶段就失败的七例**不**打 Reading config（官方该行是异步 logger，
        # 失败退出时丢行）；t3 的类型错发生在解码成功之后，所以才有 Reading 且 Format 对。
        read_ok = True
        read_detail = []
        for cid, p, _ in y_cases + t_cases:
            rc, out, _ = rxray(["run", "-c", p, "-test"], cwd=tmp)
            cond = rc == 23 and "Reading config:" not in out
            read_ok = read_ok and cond
            read_detail.append(f"{cid}:{cond}")
        rc, out, _ = rxray(["run", "-c", t3, "-test"], cwd=tmp)
        cond = rc == 23 and "Reading config: &{Name:" in out and "Format:toml}" in out
        read_ok = read_ok and cond
        read_detail.append(f"t3:{cond}")
        check("[cf-b471-a11-test-reading-format]", read_ok, " ".join(read_detail))

        # A12：YAML 官方诊断只有 `line N`、没有 `char M`（硬边界：不扩散到列号；
        # 注意 "character" 单词含 char 子串，必须用 `char <数字>` 位置形态判断）。
        no_char = True
        for cid, p, _ in y_cases:
            rc, out, _ = rxray(["run", "-c", p, "-test"], cwd=tmp)
            tail = out.split("failed to convert yaml to json >", 1)[-1]
            if "yaml: line " not in tail or re.search(r"char\s+\d+", tail):
                no_char = False
        check("[cf-b471-a12-yaml-line-only-no-char]", no_char, "YAML 末句应只含 line、不含 char 位置")

        print(f"\n{ok}/{ok + fail} configfmt cases passed")
        return 0 if fail == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
