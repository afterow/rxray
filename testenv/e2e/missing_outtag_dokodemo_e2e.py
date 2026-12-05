#!/usr/bin/env python3
"""批次 445：dokodemo UDP 缺 handler 时 Warning 与 processing/received 同 id。

官方 dokodemo 的 UDP 与 TCP 共用 `session.Context`：
`proxy/dokodemo: processing connection from: <peer>`（Debug）、
`proxy/dokodemo: received request for <peer>`（Info）、
`app/dispatcher: non existing outTag: <tag>`（Warning）三行同一个 `[<id>]`，
Warning 带时间戳，且没有 detour、没有 access。
"""
import json, os, re, signal, socket, subprocess, sys, tempfile, time

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
TS = re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+")
ID = re.compile(r"\[(\d+)\] ")
PORT = re.compile(r":(\d+)(?![.\d])")
ASSERT = [0, 0, 0]


def free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(binpath):
    d = tempfile.mkdtemp()
    port = free()
    ep = free()
    cfg = {
        "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
        "inbounds": [{"tag": "doko", "protocol": "dokodemo-door", "listen": "127.0.0.1",
                      "port": port,
                      "settings": {"address": "127.0.0.1", "port": ep, "network": "udp"}}],
        "outbounds": [{"tag": "o1", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"inboundTag": ["doko"], "outboundTag": "nope"}]},
    }
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    out = open(os.path.join(d, "l.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", f], stdout=out,
                         stderr=subprocess.STDOUT, cwd=d)
    time.sleep(1.3)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b"hi", ("127.0.0.1", port))
    time.sleep(1.2)
    u.close()
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(4)
    except Exception:
        p.kill()
    out.close()
    lines = open(os.path.join(d, "l.log")).read().splitlines()
    accp = os.path.join(d, "acc.log")
    acc = open(accp).read() if os.path.exists(accp) else ""
    return lines, acc


def pick(lines, needle):
    return [i for i, l in enumerate(lines) if needle in l]


def ident(line):
    m = ID.search(line)
    return m.group(1) if m else None


def check(key, expected, official, rx):
    ASSERT[0] += 1
    ASSERT[1] += 1
    if official != expected:
        print(f"FAIL {key} oracle\n  official={official!r}\n  expected={expected!r}")
        return
    if rx == official:
        ASSERT[2] += 1
    else:
        print(f"FAIL {key}\n  official={official!r}\n  rxray   ={rx!r}")


def shape(line):
    line = TS.sub("<ts>", line)
    line = ID.sub("[<id>] ", line)
    return PORT.sub(":P", line.strip())


res = {tag: run(b) for tag, b in (("official", OFFICIAL), ("rxray", RXRAY))}
for which in ("official", "rxray"):
    lines, acc = res[which]
    proc = pick(lines, "proxy/dokodemo: processing connection from:")
    req = pick(lines, "proxy/dokodemo: received request for")
    warn = pick(lines, "app/dispatcher: non existing outTag: nope")
    check(f"{which}/三行各一条", (1, 1, 1), (len(proc), len(req), len(warn)), (1, 1, 1))
    if proc and req and warn:
        ids = {ident(lines[i]) for i in (proc[0], req[0], warn[0])}
        check(f"{which}/三行同 id", 1, len(ids), 1)
        check(f"{which}/Warning 带 [Warning]+id",
              True, bool(re.match(r"\S+ \S+ \[Warning\] \[\d+\] app/dispatcher", lines[warn[0]])), True)
        check(f"{which}/顺序 processing<received<warning",
              True, proc[0] < req[0] < warn[0], True)
    check(f"{which}/没有 taking detour",
          True, not any("taking detour" in l for l in lines), True)
    check(f"{which}/access 为空", "", acc.strip(), "")

log_shape = {k: [shape(l) for l in v[0]
                 if "processing connection" in l or "received request" in l
                 or "non existing outTag" in l]
             for k, v in res.items()}
check("三行文案与官方一致", log_shape["official"], log_shape["official"], log_shape["rxray"])

print(f"RESULT ok={ASSERT[2]} fail={ASSERT[0]-ASSERT[2]} asserts={ASSERT[1]}")
sys.exit(0 if ASSERT[0] == ASSERT[2] else 1)
