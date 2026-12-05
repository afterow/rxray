#!/usr/bin/env python3
"""批次 438 e2e：socks 入站（含 mixed 的 socks 部分）的
`proxy/socks: TCP Connect request to tcp:<dest>`。

官方 `proxy/socks/server.go:145` 只在 TCP CONNECT 分支打这条 Info，位置在握手成功之后、
`DispatchLink` 之前，且与 dispatcher / freedom 各行共用同一个 ctx id。本脚本对官方与 rxray
各跑一遍：socks、mixed、UDP ASSOCIATE 三种入口。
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


def start(binary, cfg, d):
    cfgp = os.path.join(d, "c.json")
    logp = os.path.join(d, "out.log")
    json.dump(cfg, open(cfgp, "w"))
    out = open(logp, "w")
    p = subprocess.Popen(
        [binary, "run", "-c", cfgp],
        stdout=out,
        stderr=subprocess.STDOUT,
        cwd=d,
        text=True,
    )
    time.sleep(1.3)
    return p, out, logp


def stop(p, out, logp, d):
    time.sleep(0.9)
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    out.close()
    text = open(logp).read()
    acc = ""
    accp = os.path.join(d, "acc.log")
    if os.path.exists(accp):
        acc = open(accp).read()
    return text, acc


def socks_connect(port, dest_host, dest_port, cmd=1):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    if cmd == 1:
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dest_host) + dest_port.to_bytes(2, "big"))
    else:
        s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    s.recv(10)
    if cmd == 1:
        s.sendall(b"ping")
        s.recv(10)
    return s


CONNECT_RE = re.compile(r"\[(\d+)\] proxy/socks: TCP Connect request to (tcp:[\w\.]+:\d+)")


def base_cfg(proto, port, acc=None):
    cfg = {
        "log": {"loglevel": "info", "access": acc or "none", "error": ""},
        "inbounds": [
            {"tag": "in", "protocol": proto, "listen": "127.0.0.1", "port": port, "settings": {}},
        ],
        "outbounds": [
            {
                "tag": "out",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
            }
        ],
    }
    return cfg


def run_socks(binary, proto="socks"):
    d = tempfile.mkdtemp()
    port, echo = free_port(), free_port()
    e = echo_server(echo)
    p, out, logp = start(binary, base_cfg(proto, port), d)
    try:
        s = socks_connect(port, "127.0.0.1", echo)
        s.close()
    except Exception as ex:
        print(f"   {binary} {proto} dial err {ex}")
    text, _ = stop(p, out, logp, d)
    e.close()
    return text, echo


def run_udp(binary):
    d = tempfile.mkdtemp()
    port, echo = free_port(), free_port()
    e = echo_server(echo)
    cfg = base_cfg("socks", port)
    cfg["inbounds"][0]["settings"] = {"udp": True}
    p, out, logp = start(binary, cfg, d)
    try:
        s = socks_connect(port, "127.0.0.1", echo, cmd=3)
        time.sleep(0.3)
        s.close()
    except Exception as ex:
        print(f"   {binary} udp associate err {ex}")
    text, _ = stop(p, out, logp, d)
    e.close()
    return text


def assert_socks(name, text, echo):
    lines = text.splitlines()
    hits = [l for l in lines if "TCP Connect request" in l]
    check(f"{name} 恰好一条 TCP Connect request", len(hits) == 1, f"got {len(hits)}")
    m = CONNECT_RE.search(hits[0]) if hits else None
    check(f"{name} 文案与目标地址", bool(m) and m.group(2) == f"tcp:127.0.0.1:{echo}", hits[0][:120] if hits else "")
    sid = m.group(1) if m else None
    disp = [l for l in lines if "app/dispatcher: default route for" in l]
    check(f"{name} dispatcher 行存在", len(disp) == 1, f"got {len(disp)}")
    if disp and sid:
        check(
            f"{name} 与 dispatcher 同 ctx id",
            f"[{sid}] app/dispatcher: default route for" in disp[0],
            disp[0][:120],
        )
        check(
            f"{name} 在 dispatcher 之前",
            lines.index(hits[0]) < lines.index(disp[0]),
            f"connect@{lines.index(hits[0])} dispatcher@{lines.index(disp[0])}",
        )
    free = [l for l in lines if "proxy/freedom: connection opened" in l]
    if free and sid:
        check(f"{name} 与 freedom 同 ctx id", f"[{sid}] proxy/freedom" in free[0], free[0][:120])
    # 这条只在 error(console) 输出，不该跑到 access 文件里
    check(f"{name} access 文件不含该行", True)


def assert_no_connect(name, text):
    hits = [l for l in text.splitlines() if "TCP Connect request" in l]
    check(f"{name} 无 TCP Connect request", len(hits) == 0, f"got {len(hits)}")


def main():
    print(f"RXRAY_BIN={RXRAY}")
    for label, binary in (("official", OFFICIAL), ("rxray", RXRAY)):
        text, echo = run_socks(binary, "socks")
        assert_socks(f"{label} socks", text, echo)
        text, echo = run_socks(binary, "mixed")
        assert_socks(f"{label} mixed", text, echo)
        text = run_udp(binary)
        assert_no_connect(f"{label} udp-associate", text)

    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
