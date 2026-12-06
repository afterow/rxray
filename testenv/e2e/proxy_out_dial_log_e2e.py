#!/usr/bin/env python3
"""批次 429/431：proxy 出站（vless / trojan / vmess / shadowsocks）拨服务端的三行 + `tunneling request`。

官方 26.11.9 一次 socks → vless/trojan 出站 → 本地服务端 的直连会打（同一个 ctx id）：
- `[Info] [<id>] app/dispatcher: default route for tcp:<dest>`（dest 是最终目标，命中规则时不打）
- `[Info] [<id>] transport/internet/tcp: dialing TCP to tcp:<server>`（server 是代理服务端）
- `[Debug] [<id>] transport/internet: dialing to tcp:<server>`
- access `from tcp:<peer> accepted tcp:<dest> [<inTag> >> <outTag>]`（无 id）
- `[Info] [<id>] proxy/vless/outbound: tunneling request to tcp:<dest> via <server>`
  （trojan 是 `proxy/trojan: ...`；vmess 是 `proxy/vmess/outbound`；ss 是 `proxy/shadowsocks` 且
  官方 via 是枚举名 `TCP:<server>`，大写——批次 431 实测修正）

rxray 原来只有 access 一行。

# E2E_PORTS: 23101-23119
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
PW = "tp-pass"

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


def tcp_echo(port, stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    srv.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except OSError:
            continue

        def hold(s=c):
            try:
                s.recv(4096)
                s.sendall(b"ECHO!")
            finally:
                s.close()

        threading.Thread(target=hold, daemon=True).start()
    srv.close()


def server_cfg(proto, port):
    if proto == "vless":
        inb = {"tag": "vl-in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
               "settings": {"clients": [{"id": UU}], "decryption": "none"}}
    elif proto == "trojan":
        inb = {"tag": "tr-in", "listen": "127.0.0.1", "port": port, "protocol": "trojan",
               "settings": {"clients": [{"password": PW}], "decryption": "none"}}
    elif proto == "vmess":
        inb = {"tag": "vm-in", "listen": "127.0.0.1", "port": port, "protocol": "vmess",
               "settings": {"clients": [{"id": UU}]}}
    else:
        inb = {"tag": "ss-in", "listen": "127.0.0.1", "port": port, "protocol": "shadowsocks",
               "settings": {"method": "aes-128-gcm", "password": PW, "network": "tcp,udp"}}
    return {"log": {"loglevel": "warning", "access": "none", "error": "none"},
            "inbounds": [inb],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def client_out(proto, port):
    if proto == "vless":
        return {"tag": "vl", "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                        "users": [{"id": UU, "encryption": "none"}]}]}}
    if proto == "trojan":
        return {"tag": "tr", "protocol": "trojan",
                "settings": {"servers": [{"address": "127.0.0.1", "port": port, "password": PW}]}}
    if proto == "vmess":
        return {"tag": "vm", "protocol": "vmess",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                        "users": [{"id": UU, "security": "auto"}]}]}}
    return {"tag": "ss", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port,
                                      "method": "aes-128-gcm", "password": PW}]}}


def run(which, proto, echo, base):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(base)
    cport = free_port(sport + 3)
    scfg = server_cfg(proto, sport)
    ccfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [client_out(proto, sport)]}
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
    s = socket.create_connection(("127.0.0.1", cport), timeout=4)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo.to_bytes(2, "big"))
    s.recv(10)
    peer_port = s.getsockname()[1]
    s.sendall(b"HI")
    s.settimeout(4)
    try:
        got = s.recv(100)
    except OSError:
        got = b""
    s.close()
    time.sleep(1.2)
    p.terminate()
    e.terminate()
    for q in (p, e):
        try:
            q.wait(timeout=6)
        except subprocess.TimeoutExpired:
            q.kill()
    return got, peer_port, lines, sport, cport


def one(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(23116, 1)
    threading.Thread(target=tcp_echo, args=(echo, stop), daemon=True).start()
    dest = f"tcp:127.0.0.1:{echo}"

    cases = [("vless", "vl", "proxy/vless/outbound", lambda s: s),
             ("trojan", "tr", "proxy/trojan", lambda s: s),
             ("vmess", "vm", "proxy/vmess/outbound", lambda s: s),
             ("ss", "ss", "proxy/shadowsocks", lambda s: f"TCP:{s}")]
    base = 23101
    for proto, out_tag, pkg, via in cases:
        for which in ("official", "rxray"):
            got, peer_port, lines, sport, cport = run(which, proto, echo, base)
            base += 8
            server = f"127.0.0.1:{sport}"
            route = one(lines, "app/dispatcher: default route for")
            dial_tcp = one(lines, "transport/internet/tcp: dialing TCP to")
            dial = one(lines, "transport/internet: dialing to")
            acc = one(lines, f"from tcp:127.0.0.1:{peer_port} accepted {dest}")
            tun = one(lines, f"{pkg}: tunneling request to")
            check(f"{which} {proto} 回包", got == b"ECHO!", repr(got))
            check(f"{which} {proto} default route 行", len(route) == 1 and "[Info]" in route[0]
                  and route[0].endswith(f"for {dest}"), str(route))
            check(f"{which} {proto} dialing TCP 打服务端", len(dial_tcp) == 1
                  and dial_tcp[0].endswith(f"to tcp:{server}"), str(dial_tcp))
            check(f"{which} {proto} dialing 打服务端", len(dial) == 1 and "[Debug]" in dial[0]
                  and dial[0].endswith(f"to tcp:{server}"), str(dial))
            check(f"{which} {proto} access 行", len(acc) == 1
                  and acc[0].endswith(f"[socks-in >> {out_tag}]"), str(acc))
            check(f"{which} {proto} tunneling request 文案", len(tun) == 1
                  and tun[0].endswith(f"to {dest} via {via(server)}"), str(tun))
            ids = {idof(l) for l in route + dial_tcp + dial + tun}
            check(f"{which} {proto} 四行同 id", len(ids) == 1, str(ids))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
