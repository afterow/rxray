#!/usr/bin/env python3
"""批次 440 e2e：路由规则的 dispatcher 文案（`default route` / `taking detour` /
`Hit route rule`）与 `ruleTag`。

官方 `app/dispatcher/default.go:455-475`：
* `PickRoute` 没命中 → `app/dispatcher: default route for <dest>`；
* 命中且规则没有 `ruleTag` → `taking detour [<out>] for [<dest>]`；
* 命中且规则有 `ruleTag` → `Hit route rule: [<ruleTag>] so taking detour [<out>] for [<dest>]`。
access 行命中规则时用 `in -> out`。本脚本对官方与 rxray 各跑四种配置（无 routing /
命中默认出站 / 命中带 ruleTag / 命中非默认出站），逐字比对去时间戳、去 port 后的文案。
"""
import os, json

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

ok = 0
fail = 0
FAILS = []


def check(label, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        FAILS.append(f"{label}: {detail}")
        print(f"FAIL {label}: {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def echo_server(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def h(c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(d)
                finally:
                    c.close()

            threading.Thread(target=h, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def freedom(tag, default=False):
    return {
        "tag": tag,
        "protocol": "freedom",
        "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
    }


CASES = {
    # 没有任何 routing 段：官方走默认出站 → default route
    "no-routing": {"outbounds": [freedom("out")], "routing": None},
    # 命中默认出站，规则无 ruleTag → taking detour
    "hit-default": {
        "outbounds": [freedom("out")],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "out"}]},
    },
    # 命中默认出站，规则带 ruleTag → Hit route rule
    "hit-default-tag": {
        "outbounds": [freedom("out")],
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "out", "ruleTag": "r1"}]
        },
    },
    # 命中非默认出站 alt，带 ruleTag
    "hit-alt-tag": {
        "outbounds": [freedom("out"), freedom("alt")],
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "alt", "ruleTag": "r2"}]
        },
    },
}


def run(binary, case):
    d = tempfile.mkdtemp()
    port, echo = free_port(), free_port()
    cfg = {
        "log": {"loglevel": "info", "access": "acc.log", "error": ""},
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": {}}],
        "outbounds": case["outbounds"],
    }
    if case["routing"] is not None:
        cfg["routing"] = case["routing"]
    path = os.path.join(d, "c.json")
    json.dump(cfg, open(path, "w"))
    e = echo_server(echo)
    logp = os.path.join(d, "l.log")
    out = open(logp, "w")
    p = subprocess.Popen([binary, "run", "-c", path], stdout=out, stderr=subprocess.STDOUT, cwd=d, text=True)
    time.sleep(1.3)
    try:
        s = socket.create_connection(("127.0.0.1", port), 3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"ping")
        s.recv(10)
        time.sleep(0.4)
        s.close()
    except Exception as ex:
        print(f"   {binary} dial err {ex}")
    time.sleep(0.9)
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    out.close()
    e.close()
    log = open(logp).read()
    accp = os.path.join(d, "acc.log")
    acc = open(accp).read() if os.path.exists(accp) else ""
    return log, acc, echo


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ")
SID = re.compile(r"^\[\d+\] ")


def dispatcher_lines(log):
    out = []
    for line in log.splitlines():
        if "app/dispatcher:" not in line:
            continue
        t = TS.sub("", line)
        t = t.replace("[Info] ", "")
        t = SID.sub("", t)
        out.append(t)
    return out


def norm(text, echo):
    return text.replace(str(echo), "PORT")


def main():
    print(f"RXRAY_BIN={RXRAY}")
    for name, case in CASES.items():
        o_log, o_acc, o_echo = run(OFFICIAL, case)
        r_log, r_acc, r_echo = run(RXRAY, case)
        o_d = [norm(x, o_echo) for x in dispatcher_lines(o_log)]
        r_d = [norm(x, r_echo) for x in dispatcher_lines(r_log)]
        check(f"{name} dispatcher 文案一致", o_d == r_d, f"o={o_d} r={r_d}")
        check(f"{name} 恰好一条 dispatcher 行", len(r_d) == 1, f"got {r_d}")

        if name == "no-routing":
            check(f"{name} 是 default route", r_d and r_d[0].startswith("app/dispatcher: default route for"), r_d[:1])
            check(f"{name} access 是 >>", " [in >> out]" in r_acc, r_acc[-90:])
        else:
            check(f"{name} 不是 default route", r_d and not r_d[0].startswith("app/dispatcher: default route"), r_d[:1])
            check(f"{name} access 是 ->", " [in ->" in r_acc, r_acc[-90:])

        if name == "hit-default":
            check("hit-default 文案", r_d[:1] == ["app/dispatcher: taking detour [out] for [tcp:127.0.0.1:PORT]"], r_d[:1])
        if name == "hit-default-tag":
            check(
                "hit-default-tag 文案",
                r_d[:1] == ["app/dispatcher: Hit route rule: [r1] so taking detour [out] for [tcp:127.0.0.1:PORT]"],
                r_d[:1],
            )
        if name == "hit-alt-tag":
            check(
                "hit-alt-tag 文案",
                r_d[:1] == ["app/dispatcher: Hit route rule: [r2] so taking detour [alt] for [tcp:127.0.0.1:PORT]"],
                r_d[:1],
            )
            check("hit-alt-tag access 出站", "[in -> alt]" in r_acc, r_acc[-90:])

    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
