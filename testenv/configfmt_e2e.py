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
  14 `[cf-comment-only]`   只有注释的 json 等于空配置（`Configuration OK.`）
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

ROOT = os.path.dirname(os.path.abspath(__file__))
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
        check("[cf-comment-only]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out}")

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

        print(f"\n{ok}/{ok + fail} configfmt cases passed")
        return 0 if fail == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
