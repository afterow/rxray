#!/usr/bin/env python3
"""启动期配置探测端到端（批次 315）。

覆盖官方 `main/run.go:getConfigFilePath(verbose)` 的探测链与 `Using …` 日志行
（`log.Println` → **stderr**、无 `[Info]` 前缀，仅 `run`/`-test` 打印，`-dump` 不打印）：

  1  `[cp-cwd-json]`       cwd 有 `config.json` → 用绝对路径，stderr `Using default config:  <path>`
  2  `[cp-cwd-yaml]`       只有 `config.yaml` → 同上，`Format:yaml`
  3  `[cp-cwd-priority]`   同时有 json + yaml → json 优先（yaml 的 tag 不出现）
  4  `[cp-env-confdir]`     `XRAY_LOCATION_CONFDIR` → `Using confdir from env: <dir>` + 合并两条
  5  `[cp-env-confdir-dump]` 同上但 `-dump`：stderr 无 `Using`，合并结果一致
  6  `[cp-arg-confdir]`     `-confdir` → `Using confdir from arg: <dir>`
  7  `[cp-arg-missing-env]`  arg 目录不存在 → 回落到 env confdir
  8  `[cp-env-config]`      `XRAY_LOCATION_CONFIG` → `Using config from env:  <dir>/config.json`
  9  `[cp-lower-env]`       小写 `xray.location.config` 同样生效
  10 `[cp-lower-confdir]`   小写 `xray.location.confdir` 同样生效
  11 `[cp-stdin]`           全无 → `Using config from STDIN` + 读 stdin
  12 `[cp-env-config-nofile]` env config 目录没有 config.json → 继续回落 stdin
  13 `[cp-c-plus-env-confdir]` `-c` 与 env confdir 同时给 → 前者在前、confdir 追加
  14 `[cp-confdir-format]`  `-confdir … -format json` 只收 json|jsonc
  15 `[cp-dump-no-log]`     `-dump` 走同一探测链但不打任何 `Using` 行
  16 `[cp-confdir-case]`    `-confdir` 的扩展名匹配区分大小写（`U.JSON` 不收录）

stdout/stderr 分开比较；失败路径 (rc != 0) 的 `Reading config` 行是官方异步日志竞态（见
KNOWN-DIFF），两侧都过滤掉再比。
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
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
        print(f"  FAIL {name}\n{detail}")


def norm(text, rc):
    text = re.sub(r"^Xray .*$", "<VER>", text, flags=re.M)
    text = re.sub(r"^A unified platform.*$", "<SUB>", text, flags=re.M)
    text = re.sub(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6}", "<TS>", text)
    # 官方 `Reading config` 是异步 `errors.LogInfo`，无论成功/失败都可能在 `os.Exit` 前丢失
    # （批次 314 起记录在 KNOWN-DIFF）；本脚本只比对探测行与其后的结果，Reading 行由
    # configfmt_e2e 断言。
    text = re.sub(r"^<TS> \[Info\] infra/conf/serial: Reading config: .*$", "", text, flags=re.M)
    # `prepend outbound with tag` 同样是异步 `errors.LogInfo`（confdir 合并时打），
    # 官方在成功路径上也可能在退出前丢掉这一行（批次 341 的 cp-env-confdir 抖动）。
    text = re.sub(r"^<TS> \[Info\] infra/conf: \[.*\] prepend outbound with tag: .*$", "", text, flags=re.M)
    # `blackhole` 弃用告警走异步 logger：官方高负载退出时可能整行丢掉（config_diff 已登记），
    # 两边都抹掉这条再比，避免把日志竞态判成行为差异。
    text = re.sub(r"^<TS> \[Warning\] common/errors: This feature \"blackhole\".*$", "", text, flags=re.M)
    return [ln for ln in text.splitlines() if ln.strip() != ""]


def main():
    tmp = tempfile.mkdtemp(prefix="cp-e2e-")
    wd = os.path.join(tmp, "wd")
    d2 = os.path.join(tmp, "d2")
    cd = os.path.join(tmp, "cd")
    for d in (wd, d2, cd):
        os.makedirs(d)
    with open(os.path.join(d2, "config.json"), "w") as f:
        f.write('{"log":{"loglevel":"warning"},"outbounds":[{"tag":"envd2","protocol":"freedom"}]}\n')
    with open(os.path.join(cd, "a.json"), "w") as f:
        f.write('{"outbounds":[{"tag":"fromjson","protocol":"freedom"}]}\n')
    with open(os.path.join(cd, "b.yaml"), "w") as f:
        f.write('outbounds:\n  - tag: fromyaml\n    protocol: blackhole\n')
    with open(os.path.join(cd, "U.JSON"), "w") as f:
        f.write('{"outbounds":[{"tag":"uppercase","protocol":"freedom"}]}\n')

    base_env = {k: v for k, v in os.environ.items() if not k.lower().startswith("xray.location")}
    base_env["XRAY_LOCATION_ASSET"] = ASSET

    def prep_cwd(mode):
        for name in ("config.json", "config.yaml"):
            p = os.path.join(wd, name)
            if os.path.exists(p):
                os.remove(p)
        if mode == "json":
            shutil.copy(os.path.join(d2, "config.json"), os.path.join(wd, "config.json"))
        elif mode == "yaml":
            with open(os.path.join(wd, "config.yaml"), "w") as f:
                f.write("outbounds:\n  - tag: fromyamlwd\n    protocol: blackhole\n")
        elif mode == "both":
            shutil.copy(os.path.join(d2, "config.json"), os.path.join(wd, "config.json"))
            with open(os.path.join(wd, "config.yaml"), "w") as f:
                f.write("outbounds:\n  - tag: fromyamlwd\n    protocol: blackhole\n")

    def run(binary, args, env_extra, stdin_data=b""):
        env = {**base_env, **env_extra}
        p = subprocess.run(
            [binary] + args, capture_output=True, cwd=wd, env=env, input=stdin_data, timeout=60,
        )
        return p.returncode, p.stdout.decode(), p.stderr.decode()

    def same(name, args, cwd_mode=None, env_extra=None, stdin_data=b"", dump_body=None):
        prep_cwd(cwd_mode)
        env_extra = env_extra or {}
        r = run(BIN, args, env_extra, stdin_data)
        o = run(OFFICIAL, args, env_extra, stdin_data)
        detail = (
            f"rc={r[0]}/{o[0]}\n[our stdout]\n{r[1]}[off stdout]\n{o[1]}"
            f"[our stderr]\n{r[2]}[off stderr]\n{o[2]}"
        )
        cond = r[0] == o[0] and norm(r[1], r[0]) == norm(o[1], o[0]) \
            and norm(r[2], r[0]) == norm(o[2], o[0])
        if dump_body:
            cond = cond and dump_body in r[1]
        check(name, cond, detail)

    same("[cp-cwd-json]", ["run", "-test"], "json")
    same("[cp-cwd-yaml]", ["run", "-test"], "yaml")
    same("[cp-cwd-priority]", ["run", "-dump"], "both", dump_body='"tag": "envd2"')
    same("[cp-env-confdir]", ["run", "-test"], None, {"XRAY_LOCATION_CONFDIR": cd})
    same("[cp-env-confdir-dump]", ["run", "-dump"], None, {"XRAY_LOCATION_CONFDIR": cd},
         dump_body='"tag": "fromyaml"')
    same("[cp-arg-confdir]", ["run", "-confdir", cd, "-test"])
    same("[cp-arg-missing-env]", ["run", "-confdir", os.path.join(tmp, "nope"), "-test"],
         None, {"XRAY_LOCATION_CONFDIR": cd})
    same("[cp-env-config]", ["run", "-test"], None, {"XRAY_LOCATION_CONFIG": d2})
    same("[cp-lower-env]", ["run", "-test"], None, {"xray.location.config": d2})
    same("[cp-lower-confdir]", ["run", "-test"], None, {"xray.location.confdir": cd})
    same("[cp-stdin]", ["run", "-test"], None, None, b"{}\n")
    same("[cp-env-config-nofile]", ["run", "-test"], None, {"XRAY_LOCATION_CONFIG": wd})
    same("[cp-c-plus-env-confdir]", ["run", "-c", os.path.join(d2, "config.json"), "-dump"],
         None, {"XRAY_LOCATION_CONFDIR": cd}, dump_body='"tag": "fromyaml"')
    same("[cp-confdir-format]", ["run", "-confdir", cd, "-format", "json", "-test"])

    prep_cwd("json")
    r = run(BIN, ["run", "-dump"], {})
    check("[cp-dump-no-log]", r[0] == 0 and "Using " not in r[2] and "config.json" not in r[2],
          f"rc={r[0]} stderr={r[2]!r}")

    r = run(BIN, ["run", "-confdir", cd, "-dump"], {})
    o = run(OFFICIAL, ["run", "-confdir", cd, "-dump"], {})
    check("[cp-confdir-case]",
          r[0] == o[0] == 0 and "uppercase" not in r[1] and "uppercase" not in o[1],
          f"rc={r[0]}/{o[0]} our={r[1][:120]!r}")

    print(f"\n{ok}/{ok + fail} config-probe cases passed")
    shutil.rmtree(tmp, ignore_errors=True)
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
