#!/usr/bin/env python3
"""批次 442：dispatcher 的 `outTag` 取规则目标（balancer 取成员）与缺 tag 语义。

官方 `app/dispatcher/default.go:455-475`：`outTag := route.GetOutboundTag()`——
balancer 命中时是该次 `PickOutbound()` 选出的成员，freedom 规则命中时是 freedom 自己的 tag；
`outTag` 没有对应 handler 时只打 `non existing outTag: <tag>`（Warning），
不打 `taking detour`，也不写 access。
"""
import json, os, re, signal, socket, subprocess, sys, tempfile, threading, time

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
TS = re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+")
INFO = re.compile(r"\[(Info|Warning)\] ")
SID = re.compile(r"\[\d+\] ")
PORT = re.compile(r":(\d+)(?![.\d])")
ASSERT = [0, 0, 0]


def free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def tcp_echo(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)
    s.settimeout(0.3)

    def loop():
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=lambda c=c: (c.sendall(c.recv(64)), c.close()),
                             daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


def run(binpath, case):
    d = tempfile.mkdtemp()
    port = free()
    ep = free()
    stop = threading.Event()
    echo = tcp_echo(ep, stop)
    cfg = {
        "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
        "inbounds": [{"tag": "in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": port, "settings": {}}],
        "outbounds": [
            {"tag": "o1", "protocol": "freedom", "settings": {"finalRules": [
                {"action": "allow", "ip": ["127.0.0.0/8"]}]}},
            {"tag": "o2", "protocol": "freedom", "settings": {"finalRules": [
                {"action": "allow", "ip": ["127.0.0.0/8"]}]}},
        ],
        "routing": {"rules": case["rules"]},
    }
    if case.get("balancers"):
        cfg["routing"]["balancers"] = case["balancers"]
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    out = open(os.path.join(d, "l.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", f], stdout=out,
                         stderr=subprocess.STDOUT, cwd=d)
    time.sleep(1.3)
    got = b""
    try:
        s = socket.create_connection(("127.0.0.1", port), 3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + ep.to_bytes(2, "big"))
        rep = s.recv(10)
        if rep[1] == 0:
            s.sendall(b"hi")
            s.settimeout(3)
            got = s.recv(64)
        s.close()
    except Exception as ex:
        print(f"  {case['name']}/{os.path.basename(binpath)} dial err {ex}")
    time.sleep(1.0)
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(4)
    except Exception:
        p.kill()
    out.close()
    echo.close()
    stop.set()
    log = open(os.path.join(d, "l.log")).read()
    accp = os.path.join(d, "acc.log")
    acc = open(accp).read() if os.path.exists(accp) else ""
    log = "\n".join(l for l in log.splitlines()
                    if "app/dispatcher:" in l or "non existing outTag" in l)
    log = INFO.sub("", SID.sub("", TS.sub("", log)))
    acc = "\n".join(l for l in acc.splitlines() if " accepted tcp:" in l)
    acc = TS.sub("", acc)
    return (got, PORT.sub(":P", log.strip()), PORT.sub(":P", acc.strip()))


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


CASES = [
    {"name": "missing",
     "rules": [{"inboundTag": ["in"], "outboundTag": "nope"}],
     "log": "app/dispatcher: non existing outTag: nope",
     "acc": ""},
    {"name": "balancer",
     "balancers": [{"tag": "b", "selector": ["o1"], "strategy": {"type": "random"}}],
     "rules": [{"inboundTag": ["in"], "balancerTag": "b", "ruleTag": "rb"}],
     "log": "app/dispatcher: Hit route rule: [rb] so taking detour [o1] for [tcp:127.0.0.1:P]",
     "acc": "from tcp:127.0.0.1:P accepted tcp:127.0.0.1:P [in -> o1]"},
    {"name": "freedom-tag",
     "rules": [{"inboundTag": ["in"], "outboundTag": "o2"}],
     "log": "app/dispatcher: taking detour [o2] for [tcp:127.0.0.1:P]",
     "acc": "from tcp:127.0.0.1:P accepted tcp:127.0.0.1:P [in -> o2]"},
]

for case in CASES:
    res = {tag: run(b, case) for tag, b in (("official", OFFICIAL), ("rxray", RXRAY))}
    echo_expect = b"" if case["name"] == "missing" else b"hi"
    for key, idx, expect in (("echo", 0, echo_expect), ("log", 1, case["log"]),
                             ("access", 2, case["acc"])):
        check(f"{case['name']}/{key}", expect, res["official"][idx], res["rxray"][idx])

print(f"RESULT ok={ASSERT[2]} fail={ASSERT[0]-ASSERT[2]} asserts={ASSERT[1]}")
sys.exit(0 if ASSERT[0] == ASSERT[2] else 1)
