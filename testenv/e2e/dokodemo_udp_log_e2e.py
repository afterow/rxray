#!/usr/bin/env python3
"""批次 425：dokodemo-door **UDP** 入站的四行日志（processing / received request / access / 出站）。

官方 26.11.9（`proxy/dokodemo/dokodemo.go::Process`，UDP 与 TCP 共用）：
- 每个来源（PacketConn）第一包到达时打一次
  `[Debug] [<id>] proxy/dokodemo: processing connection from: <peer>`、
  `[Info] [<id>] proxy/dokodemo: received request for <peer>`；
- 紧跟 access `from <peer> accepted udp:<dest> [<inTag> >> <outTag>]`（不带 `[id]`）；
- 出站层同 id：direct/freedom 是
  `proxy/freedom: connection opened to udp:<dest>, local endpoint [::]:<port>, remote endpoint <dest>`，
  vless 是 `proxy/vless/outbound: tunneling request to udp:<dest> via <server>`。

rxray 原来：四行全缺（UDP 会话建立时没有任何日志），Direct 分支还用 `0.0.0.0:0` 绑定。

# E2E_PORTS: 23001-23029
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UU = "11111111-1111-1111-1111-111111111111"

ok = 0
fail = 0
ID = re.compile(r"\[(\d+)\]")


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(start, span=30):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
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


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(4096)
            s.sendto(b"ECHO:" + d, a)
        except (OSError, TimeoutError):
            continue
    s.close()


def run(which, mode, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(23001)
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    d = tempfile.mkdtemp()
    extra = []
    outbound = {"tag": "f", "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "network": "udp", "ip": ["127.0.0.0/8"]}]}}
    if mode == "proxy":
        vport = free_port(23021)
        vcfg = {"log": {"loglevel": "warning"},
                "inbounds": [{"tag": "vl-in", "listen": "127.0.0.1", "port": vport, "protocol": "vless",
                              "settings": {"clients": [{"id": UU}], "decryption": "none"}}],
                "outbounds": [{"tag": "f", "protocol": "freedom",
                               "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                                            "ip": ["127.0.0.0/8"]}]}}]}
        json.dump(vcfg, open(os.path.join(d, "v.json"), "w"))
        extra.append(subprocess.Popen([bp, "run", "-c", os.path.join(d, "v.json")],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env))
        outbound = {"tag": "vl", "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": vport,
                                            "users": [{"id": UU, "encryption": "none"}]}]}}
        time.sleep(1.2)
    srv = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "doko", "listen": "127.0.0.1", "port": sport,
                         "protocol": "dokodemo-door",
                         "settings": {"address": "127.0.0.1", "port": echo, "network": "udp"}}],
           "outbounds": [outbound]}
    json.dump(srv, open(os.path.join(d, "s.json"), "w"))
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.6)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(4)
    u.sendto(b"PING", ("127.0.0.1", sport))
    try:
        data, _ = u.recvfrom(4096)
    except OSError:
        data = b""
    peer_port = u.getsockname()[1]
    u.close()
    time.sleep(1.2)
    p.terminate()
    for e in extra:
        e.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    return data, peer_port, lines


def one(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(23015)
    threading.Thread(target=udp_echo, args=(echo, stop), daemon=True).start()

    for mode in ("direct", "proxy"):
        print(f"== {mode}")
        for which in ("official", "rxray"):
            got, peer_port, lines = run(which, mode, echo)
            peer = f"127.0.0.1:{peer_port}"
            proc = one(lines, "proxy/dokodemo: processing connection from:")
            req = one(lines, "proxy/dokodemo: received request for")
            acc = one(lines, f"from {peer} accepted udp:127.0.0.1:{echo}")
            out_tag = "f" if mode == "direct" else "vl"
            check(f"{which} {mode} 回包", got == b"ECHO:PING", repr(got))
            check(f"{which} {mode} processing 行", len(proc) == 1 and "[Debug]" in proc[0]
                  and proc[0].endswith(f"from: {peer}"), str(proc))
            check(f"{which} {mode} received request 行", len(req) == 1 and "[Info]" in req[0]
                  and req[0].endswith(f"for {peer}"), str(req))
            check(f"{which} {mode} access 行", len(acc) == 1 and acc[0].endswith(f"[doko >> {out_tag}]"),
                  str(acc))
            check(f"{which} {mode} processing/received 同 id",
                  proc and req and idof(proc[0]) == idof(req[0]), str(proc) + str(req))
            if mode == "direct":
                opened = one(lines, "proxy/freedom: connection opened to udp:127.0.0.1:%d" % echo)
                check(f"{which} {mode} freedom opened 文案",
                      len(opened) == 1 and f"local endpoint [::]:" in opened[0]
                      and opened[0].endswith(f"remote endpoint 127.0.0.1:{echo}"), str(opened))
                check(f"{which} {mode} freedom opened 同 id",
                      opened and req and idof(opened[0]) == idof(req[0]), str(opened))
            else:
                tun = one(lines, "proxy/vless/outbound: tunneling request to udp:127.0.0.1:%d" % echo)
                check(f"{which} {mode} vless tunneling 行",
                      len(tun) == 1 and " via " in tun[0], str(tun))
                check(f"{which} {mode} vless tunneling 同 id",
                      tun and req and idof(tun[0]) == idof(req[0]), str(tun))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
