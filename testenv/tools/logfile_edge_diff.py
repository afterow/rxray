#!/usr/bin/env python3
"""日志文件与级别边界对拍（官方 vs rxray）。

官方 `app/log/log.go` + `common/log/logger.go`（v26.11.9）语义：
- 文件 handler 用 `os.OpenFile(path, O_APPEND|O_WRONLY|O_CREATE, 0o600)`：
  已有内容**追加**、不截断；新文件权限 0600；
- 打开失败（目录不存在 / 无写权限）在 `New` 阶段就报错，进程不进入运行期，
  文案 `failed to initialize access logger > …` / `failed to initialize error logger > …`；
- `log.access` / `log.error` 相同路径 → 两个 handler 各自 open 一次，都按追加写；
- 相对路径按进程 cwd 解析；
- CLI `-loglevel` 覆盖配置里的 `logLevel`（`main/run.go`）。

对拍内容：rc、stdout、stderr、以及用例里显式检查的文件内容/权限/存在性。

用法：
  python3 testenv/tools/logfile_edge_diff.py [--rxray target/debug/rxray] [-k 过滤] [--verbose]
"""
import argparse
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ")
SID_RE = re.compile(r"\[\d+\]")
PORT_RE = re.compile(r"(?<=:)\d{1,5}\b")


def norm_line(line, tmppfx, port):
    line = line.rstrip("\n")
    line = TS_RE.sub("<TS> ", line)
    line = SID_RE.sub("[SID]", line)
    line = line.replace(tmppfx, "<TMP>")
    line = PORT_RE.sub("<PORT>", line)
    return line


def drop_banner(lines):
    out = list(lines)
    while out and (out[0].startswith("Xray ") and "rxray" in out[0]):
        out.pop(0)
    while out and (out[0].startswith("Xray ") or out[0].startswith("A unified platform")):
        out.pop(0)
    return out


def free_port(start=24200, span=400):
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.02)
    return False


def run_case(binary, case, port):
    """case 字段：
    access / error：字符串，可为 "$ACC"（tmp/acc.log）、"$ERR"、或相对 tmp 的自定义路径；
    args：额外 CLI 参数；
    prepare(tmp)：建目录/预置文件/设权限，返回需检查的附加断言（dict）。
    """
    tmp = tempfile.mkdtemp(prefix="logfile.")
    acc = os.path.join(tmp, "acc.log")
    err = os.path.join(tmp, "err.log")
    logcfg = {}
    for key in ("access", "error", "logLevel", "dnsLog", "maskAddress"):
        if key not in case:
            continue
        v = case[key]
        v = acc if v == "$ACC" else err if v == "$ERR" else v
        logcfg[key] = v
    if "prepare" in case:
        case["prepare"](tmp, acc, err)
    cfg = {
        "log": logcfg,
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    cfg_path = os.path.join(tmp, "cfg.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    argv = [binary, "run", "-c", cfg_path] + case.get("args", [])
    p = subprocess.Popen(
        argv,
        cwd=tmp,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    up = wait_port(port)
    time.sleep(0.2)
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            out, errout = p.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            out, errout = p.communicate()
    else:
        out, errout = p.communicate()

    OPTIONAL = (
        "app/log: Logger closing",
        "Connection closed immediately, likely health check connection",
    )

    def norm(ls):
        return [norm_line(x, tmp, port) for x in ls if not any(o in x for o in OPTIONAL)]

    files = {}
    for name, path in (("acc", acc), ("err", err), ("pre", os.path.join(tmp, "pre.log"))):
        if os.path.exists(path):
            st = os.stat(path)
            files[name] = {
                "mode": oct(stat.S_IMODE(st.st_mode)),
                "lines": norm(open(path, encoding="utf-8", errors="replace").read().splitlines()),
            }
    return {
        "up": up,
        "rc": p.returncode,
        "stdout": norm(drop_banner((out or "").splitlines())),
        "stderr": norm([x for x in (errout or "").splitlines() if not x.startswith("rxray: ")]),
        "files": files,
    }


def prep_prefilled(tmp, acc, err):
    """预置一个已有内容的文件，检查是否被追加而不是截断。"""
    with open(os.path.join(tmp, "pre.log"), "w") as f:
        f.write("OLD-LINE-1\nOLD-LINE-2\n")


def prep_readonly(tmp, acc, err):
    with open(acc, "w") as f:
        f.write("OLD\n")
    os.chmod(acc, 0o400)


CASES = [
    # 追加语义：已有内容必须保留
    {"name": "access 预置内容→追加", "access": "pre.log", "prepare": prep_prefilled, "expect_mode": True},
    {"name": "error 预置内容→追加", "error": "pre.log", "prepare": prep_prefilled, "expect_mode": True},
    # 新文件权限
    {"name": "access 新文件权限", "access": "$ACC", "expect_mode": True},
    {"name": "error 新文件权限", "error": "$ERR", "expect_mode": True},
    # 打开失败：目录不存在
    {"name": "access 目录不存在", "access": "no/such/dir/acc.log"},
    {"name": "error 目录不存在", "error": "no/such/dir/err.log"},
    # 打开失败：只读文件
    {"name": "access 只读文件", "access": "$ACC", "prepare": prep_readonly},
    # 同一路径
    {"name": "access=error 同路径", "access": "$ACC", "error": "$ACC", "expect_mode": True},
    # 相对路径按 cwd 解析
    {"name": "access 相对路径", "access": "rel.log", "expect_rel": True},
    # 隐含目录穿越
    {"name": "access .. 穿越", "access": "../up.log"},
    # CLI -loglevel 覆盖 config
    {"name": "-loglevel 覆盖 config", "logLevel": "debug", "args": ["-loglevel", "error"]},
    {"name": "-loglevel 覆盖为 none", "logLevel": "debug", "args": ["-loglevel", "none"]},
    {"name": "-loglevel bogus", "logLevel": "debug", "args": ["-loglevel", "bogus"]},
    # 大小写
    {"name": "logLevel DEbug 大小写", "logLevel": "DEbug"},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None, help="只跑名字含该子串的用例")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        port = free_port()
        # 每个用例两侧跑之前都把 port 让出来
        off = run_case(OFFICIAL, c, port)
        rx = run_case(rxray, c, port)
        keys = ("up", "rc", "stdout", "stderr", "files")
        diffs = [k for k in keys if off.get(k) != rx.get(k)]
        if not diffs:
            ok += 1
            print(f"OK   {c['name']}")
            continue
        bad.append(c["name"])
        print(f"DIFF {c['name']}")
        for k in diffs:
            print(f"  --- official {k}")
            print(f"  +++ rxray    {k}")
            o = off.get(k)
            r = rx.get(k)
            if isinstance(o, list) or isinstance(r, list):
                for line in o or []:
                    print(f"   -{line}")
                for line in r or []:
                    print(f"   +{line}")
            else:
                print(f"   -{o}")
                print(f"   +{r}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
