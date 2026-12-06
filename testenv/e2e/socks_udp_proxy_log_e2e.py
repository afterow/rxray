#!/usr/bin/env python3
"""批次 432：socks UDP associate → proxy 出站（vless/vmess/trojan/ss）的整条 UDP 日志链。

官方（`proxy/socks/server.go:246/266` + `transport/internet/udp` + dispatcher + 各出站）：
- `[Info] [<id>] proxy/socks: client UDP connection from udp:<peer>`（首次包一次）
- `[Debug] [<id>] proxy/socks: send packet to udp:<dest> with <n> bytes`（每包）
- `[Debug] [<id>] transport/internet/udp: dispatch request to: udp:<dest>`
- `[Info] [<id>] transport/internet/udp: establishing new connection for udp:<dest>`
- access `from udp:<peer> accepted udp:<dest> [socks-in -> <tag>]`（命中规则是 `->`）
- `[Info] [<id>] app/dispatcher: taking detour [<tag>] for [udp:<dest>]`
- vless/vmess/trojan：`transport/internet/tcp: dialing TCP to tcp:<server>` +
  `transport/internet: dialing to tcp:<server>`；ss 只有 `transport/internet: dialing to udp:<server>`
- `[Info] [<id>] proxy/<pkg>: tunneling request to udp:<dest> via <server>`（ss 的 via 是 `UDP:<server>`）
- `[Debug] [<id>] proxy/socks: writing back UDP response with <n> bytes`

rxray 这条路径原来一行日志都没有。

# E2E_PORTS: 23301-23399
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
PW = "ss-pass"
ECHO = 23301
ID = re.compile(r"\[(\d+)\]")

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


def free_port(start):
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
    for p in range(start, start + 40):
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
        except OSError:
            continue
        s.sendto(b"ECHO!", a)
    s.close()


def cfgs(proto, sport, cport, out_tag):
    if proto == "vless":
        inb = {"tag": "vl-in", "listen": "127.0.0.1", "port": sport, "protocol": "vless",
               "settings": {"clients": [{"id": UU}], "decryption": "none"}}
        out = {"tag": "vl", "protocol": "vless",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "encryption": "none"}]}]}}
    elif proto == "vmess":
        inb = {"tag": "vm-in", "listen": "127.0.0.1", "port": sport, "protocol": "vmess",
               "settings": {"clients": [{"id": UU}]}}
        out = {"tag": "vm", "protocol": "vmess",
               "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                       "users": [{"id": UU, "security": "auto"}]}]}}
    elif proto == "trojan":
        inb = {"tag": "tr-in", "listen": "127.0.0.1", "port": sport, "protocol": "trojan",
               "settings": {"clients": [{"password": PW}], "decryption": "none"}}
        out = {"tag": "tr", "protocol": "trojan",
               "settings": {"servers": [{"address": "127.0.0.1", "port": sport, "password": PW}]}}
    else:
        inb = {"tag": "ss-in", "listen": "127.0.0.1", "port": sport, "protocol": "shadowsocks",
               "settings": {"method": "aes-128-gcm", "password": PW, "network": "tcp,udp"}}
        out = {"tag": "ss", "protocol": "shadowsocks",
               "settings": {"servers": [{"address": "127.0.0.1", "port": sport,
                                         "method": "aes-128-gcm", "password": PW}]}}
    scfg = {"log": {"loglevel": "warning", "access": "none", "error": "none"},
            "inbounds": [inb], "outbounds": [{"tag": "f", "protocol": "freedom",
                                              "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                                                           "ip": ["127.0.0.0/8"]}]}}]}
    ccfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                          "settings": {"udp": True}}],
            "outbounds": [out],
            "routing": {"domainMatcher": "hybrid", "domainStrategy": "AsIs",
                        "rules": [{"type": "field", "network": "udp", "outboundTag": out["tag"]}]}}
    return scfg, ccfg


def run(which, proto, base):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(base)
    cport = free_port(sport + 3)
    scfg, ccfg = cfgs(proto, sport, cport, None)
    d = tempfile.mkdtemp()
    json.dump(scfg, open(os.path.join(d, "s.json"), "w"))
    json.dump(ccfg, open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    e = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.3)
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.8)
    got = b""
    peer_port = 0
    try:
        c = socket.create_connection(("127.0.0.1", cport), timeout=4)
        c.sendall(b"\x05\x01\x00")
        c.recv(2)
        c.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rel = c.recv(64)
        relay = ("127.0.0.1", int.from_bytes(rel[8:10], "big"))
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t.bind(("127.0.0.1", 0))
        peer_port = t.getsockname()[1]
        t.settimeout(3)
        pkt = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + ECHO.to_bytes(2, "big") + b"HI"
        t.sendto(pkt, relay)
        data, _ = t.recvfrom(128)
        got = data
        t.close()
        c.close()
    except OSError:
        pass
    time.sleep(1.5)
    p.terminate()
    e.terminate()
    for q in (p, e):
        try:
            q.wait(timeout=6)
        except subprocess.TimeoutExpired:
            q.kill()
    return got, peer_port, lines, sport


def one(lines, needle):
    return [l for l in lines if needle in l]


def main():
    stop = threading.Event()
    threading.Thread(target=udp_echo, args=(ECHO, stop), daemon=True).start()
    dest = f"udp:127.0.0.1:{ECHO}"
    cases = [("vless", "vl", "proxy/vless/outbound", "tcp"), ("vmess", "vm", "proxy/vmess/outbound", "tcp"),
             ("trojan", "tr", "proxy/trojan", "tcp"), ("ss", "ss", "proxy/shadowsocks", "udp")]
    base = 23311
    for proto, tag, pkg, net in cases:
        for which in ("official", "rxray"):
            got, peer_port, lines, sport = run(which, proto, base)
            base += 12
            server = f"127.0.0.1:{sport}"
            check(f"{which} {proto} 回包", got.endswith(b"ECHO!"), repr(got))
            greet = one(lines, "proxy/socks: client UDP connection from")
            check(f"{which} {proto} client UDP connection 一次", len(greet) == 1
                  and greet[0].endswith(f"from udp:127.0.0.1:{peer_port}"), str(greet))
            send = one(lines, "proxy/socks: send packet to")
            check(f"{which} {proto} send packet", len(send) == 1
                  and send[0].endswith(f"to {dest} with 2 bytes"), str(send))
            disp = one(lines, "transport/internet/udp: dispatch request to:")
            check(f"{which} {proto} dispatch request", len(disp) == 1 and disp[0].endswith(f"to: {dest}"), str(disp))
            est = one(lines, "transport/internet/udp: establishing new connection for")
            check(f"{which} {proto} establishing", len(est) == 1 and est[0].endswith(f"for {dest}"), str(est))
            acc = one(lines, f"from udp:127.0.0.1:{peer_port} accepted {dest}")
            check(f"{which} {proto} access 行", len(acc) == 1
                  and acc[0].endswith(f"[socks-in -> {tag}]"), str(acc))
            detour = one(lines, "app/dispatcher: taking detour")
            check(f"{which} {proto} taking detour", len(detour) == 1
                  and detour[0].endswith(f"[{tag}] for [{dest}]"), str(detour))
            if net == "tcp":
                d1 = one(lines, "transport/internet/tcp: dialing TCP to")
                check(f"{which} {proto} dialing TCP 打服务端", len(d1) == 1
                      and d1[0].endswith(f"tcp:{server}"), str(d1))
                d2 = one(lines, f"[Debug]") # placeholder
                d2 = [l for l in lines if "transport/internet: dialing to tcp:" in l]
                check(f"{which} {proto} dialing 打服务端", len(d2) == 1
                      and d2[0].endswith(f"to tcp:{server}"), str(d2))
                via = server
            else:
                d1 = [l for l in lines if "transport/internet: dialing to udp:" in l]
                check(f"{which} {proto} dialing to udp 服务端", len(d1) == 1
                      and d1[0].endswith(f"to udp:{server}"), str(d1))
                check(f"{which} {proto} 没有 dialing TCP", not one(lines, "dialing TCP to"), "多余行")
                via = f"UDP:{server}"
            tun = one(lines, f"{pkg}: tunneling request to")
            check(f"{which} {proto} tunneling 文案", len(tun) == 1
                  and tun[0].endswith(f"to {dest} via {via}"), str(tun))
            back = one(lines, "proxy/socks: writing back UDP response with")
            check(f"{which} {proto} writing back", len(back) == 1 and back[0].endswith("with 5 bytes"), str(back))
            ids = {ID.search(l).group(1) for l in greet + send + disp + est + detour + tun + back if ID.search(l)}
            check(f"{which} {proto} 日志同 id", len(ids) == 1, str(ids))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
