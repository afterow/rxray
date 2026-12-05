#!/usr/bin/env python3
"""批次 441：UDP 侧 dispatcher 三态文案与 access 箭头。

官方 `app/dispatcher/default.go:455-475`：未命中规则 `default route` + `>>`；
命中无 `ruleTag` `taking detour` + `->`；命中有 `ruleTag`
`Hit route rule: [<tag>] so taking detour` + `->`。
覆盖 socks UDP（经 freedom）与 dokodemo UDP 两条路径 × 三种规则形态。
端口每轮不同，比对前把 `:port` 归一化成 `:P`。
"""
import json, os, re, signal, socket, subprocess, sys, tempfile, threading, time

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
TS = re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+")
INFO = re.compile(r"\[Info\] ")
SID = re.compile(r"\[\d+\] ")
PORT = re.compile(r":(\d+)(?![.\d])")
ASSERT = [0, 0, 0]


def free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.3)

    def loop():
        while not stop.is_set():
            try:
                d, a = s.recvfrom(2048)
                s.sendto(d, a)
            except socket.timeout:
                continue
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return s


def drive_socks(port, ep):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = s.recv(10)
    rport = int.from_bytes(rep[8:10], "big")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b"\x00\x00\x00\x01\x7f\x00\x00\x01" + ep.to_bytes(2, "big") + b"hi",
             ("127.0.0.1", rport))
    u.settimeout(3)
    try:
        u.recvfrom(2048)
    except Exception:
        pass
    time.sleep(0.4)
    u.close()
    s.close()


def run(binpath, proto, rules):
    d = tempfile.mkdtemp()
    port = free()
    ep = free()
    stop = threading.Event()
    echo = udp_echo(ep, stop)
    if proto == "socks":
        inbound = {"tag": "in", "protocol": "socks", "listen": "127.0.0.1",
                   "port": port, "settings": {"udp": True}}
    else:
        inbound = {"tag": "in", "protocol": "dokodemo-door", "listen": "127.0.0.1",
                   "port": port,
                   "settings": {"address": "127.0.0.1", "port": ep, "network": "udp"}}
    cfg = {
        "log": {"loglevel": "info", "access": "acc.log", "error": ""},
        "inbounds": [inbound],
        "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }
    if rules:
        cfg["routing"] = {"rules": rules}
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    out = open(os.path.join(d, "l.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", f], stdout=out,
                         stderr=subprocess.STDOUT, cwd=d)
    time.sleep(1.3)
    try:
        if proto == "socks":
            drive_socks(port, ep)
        else:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.sendto(b"hi", ("127.0.0.1", port))
            u.settimeout(3)
            try:
                u.recvfrom(2048)
            except Exception:
                pass
            time.sleep(0.4)
            u.close()
    except Exception as ex:
        print(f"  {proto}/{os.path.basename(binpath)} dial err {ex}")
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
    log = "\n".join(l for l in log.splitlines() if "app/dispatcher:" in l)
    log = INFO.sub("", SID.sub("", TS.sub("", log)))
    acc = "\n".join(l for l in acc.splitlines() if " accepted udp:" in l)
    acc = TS.sub("", acc)
    return PORT.sub(":P", log.strip()), PORT.sub(":P", acc.strip())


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
    ("none", None, "app/dispatcher: default route for udp:127.0.0.1:P", ">>"),
    ("hit", [{"inboundTag": ["in"], "outboundTag": "out"}],
     "app/dispatcher: taking detour [out] for [udp:127.0.0.1:P]", "->"),
    ("tag", [{"inboundTag": ["in"], "outboundTag": "out", "ruleTag": "r9"}],
     "app/dispatcher: Hit route rule: [r9] so taking detour [out] for [udp:127.0.0.1:P]", "->"),
]

for proto in ("socks", "dokodemo"):
    for name, rules, text, arrow in CASES:
        res = {tag: run(b, proto, rules)
               for tag, b in (("official", OFFICIAL), ("rxray", RXRAY))}
        check(f"{proto}/{name}/log", text, res["official"][0], res["rxray"][0])
        src = "udp:127.0.0.1:P" if proto == "socks" else "127.0.0.1:P"
        check(f"{proto}/{name}/access",
              f"from {src} accepted udp:127.0.0.1:P [in {arrow} out]",
              res["official"][1], res["rxray"][1])

print(f"RESULT ok={ASSERT[2]} fail={ASSERT[0]-ASSERT[2]} asserts={ASSERT[1]}")
sys.exit(0 if ASSERT[0] == ASSERT[2] else 1)
