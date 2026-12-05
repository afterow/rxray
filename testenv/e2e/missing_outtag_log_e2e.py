#!/usr/bin/env python3
"""批次 444：缺 handler 的 `non existing outTag` Warning 带连接 ctx id、排在 connect 行之后。

官方 `app/dispatcher/default.go:455-475` 的缺 handler 分支用 `errors.LogWarning(ctx, ...)`，
日志形如 `<ts> [Warning] [<id>] app/dispatcher: non existing outTag: nope`，id 与该连接
`proxy/socks: TCP Connect request to ...` 的 id 相同；顺序在 connect 行之后，且没有
`taking detour`、没有 access。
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
    cfg = {
        "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": port, "settings": {}}],
        "outbounds": [{"tag": "o1", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"inboundTag": ["in"], "outboundTag": "nope"}]},
    }
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    out = open(os.path.join(d, "l.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", f], stdout=out,
                         stderr=subprocess.STDOUT, cwd=d)
    time.sleep(1.3)
    try:
        s = socket.create_connection(("127.0.0.1", port), 3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x35")
        try:
            s.recv(10)
        except Exception:
            pass
        s.close()
    except Exception as ex:
        print(f"  {os.path.basename(binpath)} dial err {ex}")
    time.sleep(1.0)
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
    conn = pick(lines, "proxy/socks: TCP Connect request to")
    warn = pick(lines, "app/dispatcher: non existing outTag: nope")
    check(f"{which}/connect 行唯一", 1, len(conn), 1)
    check(f"{which}/warning 行唯一", 1, len(warn), 1)
    if conn and warn:
        c, w = lines[conn[0]], lines[warn[0]]
        check(f"{which}/warning 带 [Warning]+id",
              True, bool(re.match(r"\S+ \S+ \[Warning\] \[\d+\] app/dispatcher", w)), True)
        check(f"{which}/warning 与 connect 同 id", True, ident(w) == ident(c) and ident(w) is not None, True)
        check(f"{which}/connect 在 warning 之前", True, conn[0] < warn[0], True)
    check(f"{which}/没有 taking detour",
          True, not any("taking detour" in l for l in lines), True)
    check(f"{which}/access 为空", "", acc.strip(), "")

# 官方与 rxray 去时间戳/id/端口后的两行逐字一致
log_shape = {k: [shape(l) for l in v[0] if "TCP Connect request" in l or "non existing outTag" in l]
             for k, v in res.items()}
check("两行文案与官方一致", log_shape["official"], log_shape["official"], log_shape["rxray"])

print(f"RESULT ok={ASSERT[2]} fail={ASSERT[0]-ASSERT[2]} asserts={ASSERT[1]}")
sys.exit(0 if ASSERT[0] == ASSERT[2] else 1)
