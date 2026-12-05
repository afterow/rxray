#!/usr/bin/env python3
"""批次 439 e2e：observatory 探活。

官方 `app/observatory/observer.go`：按 `subjectSelector` 选出站，每个成员用 HTTP GET
`probeURL`（默认 https://www.google.com/generate_204）探活，成功打
`the outbound <tag> is alive:<秒>`，失败打 `the outbound <tag> is dead: GET request failed:…`；
没有成员时每轮打 `no outbound matches subjectSelector [<tags>]`。本脚本对官方与 rxray
各跑一遍（freedom 出站 + 本地 204 服务），并逐字比对去掉时间戳后的日志。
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


def http204(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def h(c):
                try:
                    c.recv(4000)
                    c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                finally:
                    c.close()

            threading.Thread(target=h, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def run(binary, obs, wait):
    d = tempfile.mkdtemp()
    cfg = {
        "log": {"loglevel": "info", "access": "none", "error": ""},
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1", "port": free_port(), "settings": {}}],
        "outbounds": [
            {
                "tag": "out",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
            }
        ],
        "observatory": obs,
    }
    path = os.path.join(d, "c.json")
    json.dump(cfg, open(path, "w"))
    logp = os.path.join(d, "l.log")
    out = open(logp, "w")
    p = subprocess.Popen([binary, "run", "-c", path], stdout=out, stderr=subprocess.STDOUT, cwd=d, text=True)
    time.sleep(wait)
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    out.close()
    text = open(logp).read()
    return [l for l in text.splitlines() if "app/observatory:" in l]


def strip_ts(line):
    m = re.match(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ", line)
    return line[m.end():] if m else line


ALIVE_RE = re.compile(r"\[Info\] app/observatory: the outbound out is alive:(\d\.\d+(?:e-\d+)?)$")
DEAD_RE = re.compile(r"\[Info\] app/observatory: the outbound out is dead: GET request failed:")
NOMATCH = "[Warning] app/observatory: no outbound matches subjectSelector [nope]"


def main():
    print(f"RXRAY_BIN={RXRAY}")
    hp = free_port()
    e = http204(hp)
    result = {}
    try:
        alive_obs = {
            "subjectSelector": ["out"],
            "probeURL": f"http://127.0.0.1:{hp}/generate_204",
            "probeInterval": "2s",
        }
        for label, binary in (("official", OFFICIAL), ("rxray", RXRAY)):
            result[label] = run(binary, alive_obs, 5.2)
    finally:
        e.close()

    for label in ("official", "rxray"):
        lines = result[label]
        check(f"{label} alive 至少两轮", len(lines) >= 2, f"got {len(lines)}")
        check(f"{label} alive 文案", all(ALIVE_RE.match(strip_ts(l)) for l in lines), lines[:1])
        check(f"{label} alive 秒数为正", all(float(ALIVE_RE.match(strip_ts(l)).group(1)) < 5 for l in lines), "")

    for label, binary in (("official", OFFICIAL), ("rxray", RXRAY)):
        dead = run(
            binary,
            {"subjectSelector": ["out"], "probeURL": "http://127.0.0.1:1/x", "probeInterval": "2s"},
            5.2,
        )
        result[f"{label}-dead"] = dead
        check(f"{label} dead 至少两轮", len(dead) >= 2, f"got {len(dead)}")
        check(f"{label} dead 前缀", all(DEAD_RE.search(strip_ts(l)) for l in dead), dead[:1])

    o_dead = [strip_ts(l) for l in result["official-dead"]]
    r_dead = [strip_ts(l) for l in result["rxray-dead"]]
    check("dead 全链路文案一致", o_dead[:1] == r_dead[:1], f"o={o_dead[:1]} r={r_dead[:1]}")

    for label, binary in (("official", OFFICIAL), ("rxray", RXRAY)):
        nm = run(
            binary,
            {"subjectSelector": ["nope"], "probeURL": "http://127.0.0.1:1/x", "probeInterval": "2s"},
            5.2,
        )
        result[f"{label}-nomatch"] = nm
        check(f"{label} nomatch 每轮一条", len(nm) >= 2, f"got {len(nm)}")
        check(f"{label} nomatch 文案", all(strip_ts(l) == NOMATCH for l in nm), nm[:1])

    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
