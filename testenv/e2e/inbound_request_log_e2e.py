#!/usr/bin/env python3
"""批次 406：入站 `received request for <network>:<host>:<port>` 行。

官方 26.11.9（`proxy/vless/inbound/inbound.go:528`、`proxy/vmess/inbound/inbound.go:265`、
`proxy/trojan/server.go:243`）在请求头解析完后立即打：

| 场景 | 官方行 |
| --- | --- |
| vless TCP | `[Info] [<id>] proxy/vless/inbound: received request for tcp:127.0.0.1:<echo>` |
| vless mux | `[Info] [<id>] proxy/vless/inbound: received request for tcp:v1.mux.cool:0` |
| vmess TCP | `[Info] [<id>] proxy/vmess/inbound: received request for tcp:127.0.0.1:<echo>` |
| trojan TCP | `[Info] [<id>] proxy/trojan: received request for tcp:127.0.0.1:<echo>` |

rxray 原来四种都缺；vless 的 mux 请求还把端口填成 9527（官方解析后是 0）。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "11111111-1111-1111-1111-111111111111"
PW = "trojan-pass"

# E2E_PORTS: 20501-20519
ECHO = 20504
CASES = [("vless", False), ("vless", True), ("vmess", False), ("trojan", False)]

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


def echo_srv(port, stop):
    sk = socket.socket()
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("127.0.0.1", port))
    sk.listen(8)
    sk.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = sk.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(3)
        try:
            d = c.recv(4096)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        c.close()
    sk.close()


def configs(proto, mux, sport, cport):
    inbound = {"tag": "srv-in", "listen": "127.0.0.1", "port": sport, "protocol": proto}
    if proto == "vless":
        inbound["settings"] = {"clients": [{"id": UU}], "decryption": "none"}
    elif proto == "vmess":
        inbound["settings"] = {"clients": [{"id": UU}]}
    else:
        inbound["settings"] = {"clients": [{"password": PW}]}
    s = {"log": {"loglevel": "debug", "access": "none", "error": ""},
         "inbounds": [inbound],
         "outbounds": [{"tag": "f", "protocol": "freedom",
                        "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                     "ip": ["127.0.0.0/8"]}]}}]}
    if proto == "vless":
        out = {"tag": "ob", "protocol": "vless",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "encryption": "none"}]}]},
               "streamSettings": {"network": "tcp"}}
    elif proto == "vmess":
        out = {"tag": "ob", "protocol": "vmess",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "alterId": 0, "security": "auto"}]}]},
               "streamSettings": {"network": "tcp"}}
    else:
        out = {"tag": "ob", "protocol": "trojan",
               "settings": {"servers": [{"address": "127.0.0.1", "port": sport, "password": PW}]},
               "streamSettings": {"network": "tcp"}}
    if mux:
        out["mux"] = {"enabled": True, "concurrency": 8}
    c = {"log": {"loglevel": "debug", "access": "none", "error": ""},
         "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                       "settings": {"udp": False}}],
         "outbounds": [out]}
    return s, c


TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[Info\] \[(\d+)\] ")


def id_of(line):
    m = SID.search(line)
    return m.group(1) if m else None


def run_case(which, proto, mux, sport, cport):
    s_cfg, c_cfg = configs(proto, mux, sport, cport)
    d = tempfile.mkdtemp()
    json.dump(s_cfg, open(f"{d}/s.json", "w"))
    json.dump(c_cfg, open(f"{d}/c.json", "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    binp = OFFICIAL if which == "official" else RXRAY
    p1 = subprocess.Popen([binp, "run", "-c", f"{d}/s.json"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.5)
    p2 = subprocess.Popen([binp, "run", "-c", f"{d}/c.json"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.5)
    got = b""
    try:
        s = socket.create_connection(("127.0.0.1", cport), timeout=4)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"PING")
        time.sleep(0.5)
        try:
            got = s.recv(64)
        except OSError:
            pass
        s.close()
    except OSError:
        pass
    time.sleep(1.0)
    p2.terminate()
    p1.terminate()
    outs = []
    for p in (p2, p1):
        try:
            outs.append(p.communicate(timeout=8)[0])
        except subprocess.TimeoutExpired:
            p.kill()
            outs.append(p.communicate()[0])
    all_lines = outs[1].splitlines()
    lines = [l for l in all_lines
             if re.search(r"proxy/(vless|vmess)/inbound: received request for|proxy/trojan: received request for", l)]
    return got, lines, all_lines


def main():
    stop = threading.Event()
    threading.Thread(target=echo_srv, args=(ECHO, stop), daemon=True).start()
    time.sleep(0.2)
    sports = {("vless", False): 20501, ("vless", True): 20502,
              ("vmess", False): 20503, ("trojan", False): 20505}
    for i, (proto, mux) in enumerate(CASES):
        sport, cport = sports[(proto, mux)], 20511 + i
        pkg = {"vless": "proxy/vless/inbound", "vmess": "proxy/vmess/inbound",
               "trojan": "proxy/trojan"}[proto]
        want = (f"{pkg}: received request for tcp:v1.mux.cool:0" if mux
                else f"{pkg}: received request for tcp:127.0.0.1:{ECHO}")
        tag = f"{proto}{'-mux' if mux else ''}"
        for which in ("official", "rxray"):
            got, lines, all_lines = run_case(which, proto, mux, sport, cport)
            check(f"{which}: {tag} 请求成功", got == b"ECHO:PING", f"got={got!r}")
            check(f"{which}: {tag} received request 行",
                  len(lines) == 1 and want in re.sub(TS, "<ts>", lines[0]), f"got={lines}")
            # 官方 vless 在 `received request` 之前还有一行 `firstLen = <n>`（同 id）；trojan 也有，vmess 没有。
            if proto != "vmess":
                fl = [l for l in all_lines if f"proxy/{proto}/inbound: firstLen = " in l
                      or f"proxy/{proto}: firstLen = " in l]
                m = re.search(r"firstLen = (\d+)$", fl[0]) if len(fl) == 1 else None
                check(f"{which}: {tag} firstLen 行",
                      m is not None and int(m.group(1)) >= 18 and id_of(fl[0]) == id_of(lines[0]),
                      f"got={fl}")
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
