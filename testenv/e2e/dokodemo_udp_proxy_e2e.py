#!/usr/bin/env python3
"""批次 433：dokodemo-door UDP → 代理出站（vless / vmess / trojan / shadowsocks）。

官方 26.11.9 一次 UDP 客户端 → dokodemo-door（固定目标）→ 代理出站 → 本地服务端 会打（同一个 ctx id）：
- `[Debug] [<id>] proxy/dokodemo: processing connection from: <peer>`（peer 不带 `udp:` 前缀）
- `[Info] [<id>] proxy/dokodemo: received request for <peer>`
- `[Info] [<id>] app/dispatcher: taking detour [<tag>] for [udp:<dest>]`
- 拨号：vless/vmess/trojan 是 `transport/internet/tcp: dialing TCP to tcp:<server>` + `transport/internet: dialing to tcp:<server>`；
  ss 只有 `transport/internet: dialing to udp:<server>`（无 `dialing TCP`）
- access `from <peer> accepted udp:<dest> [<inTag> -> <outTag>]`（命中规则是 `->`，不是 `>>`）
- `[Info] [<id>] proxy/<pkg>: tunneling request to udp:<dest> via <server>`（ss 是 `UDP:<server>`）

rxray 原来：access 打成 `>>`、没有 taking detour 与拨号行、`tunneling request` 一律标成
`proxy/vless/outbound`，且只有 vless 通路能用（ss / vmess / trojan 直接 `bad addr` 或写错协议）。

# E2E_PORTS: 23371-23398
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
PW = "dk-pass"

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


def free_port(start, span=6):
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
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(4096)
        except OSError:
            continue
        s.sendto(b"ECHO!", a)
    s.close()


def server_cfg(proto, port):
    if proto == "vless":
        inb = {"tag": "vl-in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
               "settings": {"clients": [{"id": UU}], "decryption": "none"}}
    elif proto == "trojan":
        inb = {"tag": "tj-in", "listen": "127.0.0.1", "port": port, "protocol": "trojan",
               "settings": {"clients": [{"password": PW}]}}
    elif proto == "vmess":
        inb = {"tag": "vm-in", "listen": "127.0.0.1", "port": port, "protocol": "vmess",
               "settings": {"clients": [{"id": UU, "security": "auto"}]}}
    else:
        inb = {"tag": "ss-in", "listen": "127.0.0.1", "port": port, "protocol": "shadowsocks",
               "settings": {"method": "aes-128-gcm", "password": PW, "network": "tcp,udp"}}
    return {"log": {"loglevel": "warning", "access": "none", "error": "none"},
            "inbounds": [inb],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def client_out(proto, port):
    if proto == "vless":
        return ("vl", {"tag": "vl", "protocol": "vless",
                       "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                               "users": [{"id": UU, "encryption": "none"}]}]}})
    if proto == "trojan":
        return ("tj", {"tag": "tj", "protocol": "trojan",
                       "settings": {"servers": [{"address": "127.0.0.1", "port": port,
                                                 "password": PW}]}})
    if proto == "vmess":
        return ("vm", {"tag": "vm", "protocol": "vmess",
                       "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                               "users": [{"id": UU, "security": "auto"}]}]}})
    return ("ss", {"tag": "ss", "protocol": "shadowsocks",
                   "settings": {"servers": [{"address": "127.0.0.1", "port": port,
                                             "method": "aes-128-gcm", "password": PW}]}})


def run(which, proto, echo, base):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(base)
    dport = free_port(sport + 3)
    out_tag, out = client_out(proto, sport)
    scfg = server_cfg(proto, sport)
    ccfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "doko", "listen": "127.0.0.1", "port": dport,
                          "protocol": "dokodemo-door",
                          "settings": {"address": "127.0.0.1", "port": echo, "network": "udp"}}],
            "outbounds": [out],
            "routing": {"domainMatcher": "hybrid", "domainStrategy": "AsIs",
                        "rules": [{"type": "field", "network": "udp", "outboundTag": out_tag}]}}
    d = tempfile.mkdtemp()
    json.dump(scfg, open(os.path.join(d, "s.json"), "w"))
    json.dump(ccfg, open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    e = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.2)
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.6)
    t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    t.bind(("127.0.0.1", 0))
    t.settimeout(4)
    got = b""
    try:
        t.sendto(b"HI", ("127.0.0.1", dport))
        got, _ = t.recvfrom(128)
    except OSError:
        pass
    peer_port = t.getsockname()[1]
    t.close()
    time.sleep(1.2)
    p.terminate()
    e.terminate()
    for q in (p, e):
        try:
            q.wait(timeout=6)
        except subprocess.TimeoutExpired:
            q.kill()
    return got, peer_port, lines, sport, dport


def one(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(23396, 2)
    threading.Thread(target=udp_echo, args=(echo, stop), daemon=True).start()
    dest = f"udp:127.0.0.1:{echo}"

    cases = [("vless", "vl", "proxy/vless/outbound", "tcp", "127.0.0.1:{}"),
             ("vmess", "vm", "proxy/vmess/outbound", "tcp", "127.0.0.1:{}"),
             ("trojan", "tj", "proxy/trojan", "tcp", "127.0.0.1:{}"),
             ("ss", "ss", "proxy/shadowsocks", "udp", "UDP:127.0.0.1:{}")]
    base = 23371
    for proto, out_tag, pkg, dial_kind, via_fmt in cases:
        for which in ("official", "rxray"):
            got, peer_port, lines, sport, dport = run(which, proto, echo, base)
            base += 4
            server = f"127.0.0.1:{sport}"
            peer = f"127.0.0.1:{peer_port}"
            proc = one(lines, f"proxy/dokodemo: processing connection from: {peer}")
            req = one(lines, f"proxy/dokodemo: received request for {peer}")
            det = one(lines, f"app/dispatcher: taking detour [{out_tag}] for [{dest}]")
            acc = one(lines, f"from {peer} accepted {dest} [doko -> {out_tag}]")
            tun = one(lines, f"{pkg}: tunneling request to {dest} via {via_fmt.format(sport)}")
            dial_tcp = one(lines, "transport/internet/tcp: dialing TCP to")
            dial_dbg = one(lines, f"transport/internet: dialing to {dial_kind}:{server}")
            check(f"{which} {proto} 回包", got == b"ECHO!", repr(got))
            check(f"{which} {proto} processing connection from", len(proc) == 1 and "[Debug]" in proc[0]
                  and proc[0].endswith(f"from: {peer}"), str(proc))
            check(f"{which} {proto} received request for", len(req) == 1 and req[0].endswith(f"for {peer}"),
                  str(req))
            check(f"{which} {proto} taking detour", len(det) == 1 and det[0].endswith(f"for [{dest}]"), str(det))
            check(f"{which} {proto} access 用 ->", len(acc) == 1, str(acc))
            check(f"{which} {proto} access 不带 >>", not one(lines, f"[doko >> {out_tag}]"),
                  str(one(lines, "[doko >> ")))
            check(f"{which} {proto} tunneling", len(tun) == 1, str(tun))
            if dial_kind == "tcp":
                check(f"{which} {proto} dialing TCP 打服务端", len(dial_tcp) == 1
                      and dial_tcp[0].endswith(f"to tcp:{server}"), str(dial_tcp))
            else:
                check(f"{which} {proto} ss 不得出现 dialing TCP", not dial_tcp, str(dial_tcp))
            check(f"{which} {proto} dialing 行", len(dial_dbg) == 1, str(dial_dbg))
            ids = [idof(x) for x in (proc[0] if proc else "", req[0] if req else "",
                                     det[0] if det else "", tun[0] if tun else "",
                                     dial_dbg[0] if dial_dbg else "")]
            check(f"{which} {proto} 同一 ctx id", len({i for i in ids if i}) == 1, str(ids))
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()
