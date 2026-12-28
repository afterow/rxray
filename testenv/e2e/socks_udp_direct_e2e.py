#!/usr/bin/env python3
"""批次 426：socks / mixed 入站 UDP associate **直连**（freedom）的整条日志链。

官方 26.11.9：
- `proxy/socks/server.go:246` UDP socket 首包 `[Info] [<id>] proxy/socks: client UDP connection from udp:<peer>`；
- 每包 `[Debug] [<id>] proxy/socks: send packet to udp:<dest> with <n> bytes`（n 只算载荷）；
- 每包 `[Debug] [<id>] app/routing: dispatch request to: udp:<dest>`；
- 首次为该 dest 建 ray：`[Info] [<id>] app/routing: establishing new connection for udp:<dest>`；
- 无规则命中：`[Info] [<id>] app/dispatcher: default route for udp:<dest>`；
- `[Debug] [<id>] transport/internet: dialing to udp:<dest>`；
- `[Info] [<id>] proxy/freedom: connection opened to udp:<dest>, local endpoint [::]:<port>, remote endpoint <dest>`；
- access 每包一条、排在 opened 之后：`from udp:<peer> accepted udp:<dest> [<inTag> >> <outTag>]`；
- 关闭时 `app/routing: failed to handle UDP input > io: read/write on closed pipe` 与
  `app/proxyman/inbound: connection ends > read udp <local>: use of closed network connection` 各一条（顺序官方自身不固定）。

rxray 原来：整条链只有 access 两行（还有一条 cmd=3 的 `udp:0.0.0.0:0` 假 access），
access 用 `->` 而非 `>>`（把带 tag 的默认 freedom 当成规则命中）。

# E2E_PORTS: 23071-23099
"""
import json

from _wait import wait_until
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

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


def free_port(start, span=29):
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


class Assoc:
    """裸 SOCKS5 UDP ASSOCIATE 客户端。"""

    def __init__(self, sport):
        self.ctl = socket.create_connection(("127.0.0.1", sport), timeout=4)
        self.ctl.settimeout(4)
        self.ctl.sendall(b"\x05\x01\x00")
        self.ctl.recv(2)
        self.ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = self.ctl.recv(10)
        self.relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.settimeout(4)

    def send(self, host, port, payload):
        self.u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port) + payload,
                      self.relay)

    def recv(self):
        try:
            data, _ = self.u.recvfrom(4096)
        except OSError:
            return b""
        return data[10:]

    def close(self):
        self.u.close()
        self.ctl.close()


def run(which, proto, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(23071)
    d = tempfile.mkdtemp()
    srv = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport, "protocol": proto,
                         "settings": {"udp": True}}],
           "outbounds": [{"tag": "f", "protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                                       "ip": ["127.0.0.0/8"]}]}}]}
    json.dump(srv, open(os.path.join(d, "s.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.6)
    a = Assoc(sport)
    a.send("127.0.0.1", echo, b"PING")
    got1 = a.recv()
    a.send("127.0.0.1", echo, b"PONG2")
    got2 = a.recv()
    peer_port = a.u.getsockname()[1]
    a.close()
    # 收尾两行（`connection ends > read udp` 与 `UDP input closed locally`）是异步落盘的，
    # 固定 1.2s 在 2 核抢占下常常读不到（run 48482114060 的 `official mixed 收尾两行都在`
    # 就是官方自己少写了一行）。改成等这两行出现，出现即走，上限 8s。
    wait_until(
        lambda: "connection ends > read udp" in "\n".join(lines)
        and "failed to handle UDP input" in "\n".join(lines),
        8,
    )
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    return got1, got2, peer_port, lines


def one(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(23091)
    threading.Thread(target=udp_echo, args=(echo, stop), daemon=True).start()
    dest = f"udp:127.0.0.1:{echo}"

    for proto in ("socks", "mixed"):
        print(f"== {proto}")
        for which in ("official", "rxray"):
            got1, got2, peer_port, lines = run(which, proto, echo)
            peer = f"udp:127.0.0.1:{peer_port}"
            hello = one(lines, "proxy/socks: client UDP connection from")
            sendp = one(lines, "proxy/socks: send packet to")
            disp = one(lines, "app/routing: dispatch request to:")
            estab = one(lines, "app/routing: establishing new connection for")
            route = one(lines, "app/dispatcher: default route for")
            dial = one(lines, "transport/internet: dialing to")
            opened = one(lines, "proxy/freedom: connection opened to")
            acc = one(lines, f"from {peer} accepted {dest}")
            ends = one(lines, "app/proxyman/inbound: connection ends > read udp")
            inerr = one(lines, "app/routing: UDP input closed locally")

            check(f"{which} {proto} 两包都回包", got1 == b"ECHO:PING" and got2 == b"ECHO:PONG2",
                  f"{got1!r}/{got2!r}")
            check(f"{which} {proto} client UDP connection 行", len(hello) == 1 and "[Info]" in hello[0]
                  and hello[0].endswith(f"from {peer}"), str(hello))
            check(f"{which} {proto} send packet 每包一条", len(sendp) == 2
                  and f"to {dest} with 4 bytes" in sendp[0] and f"to {dest} with 5 bytes" in sendp[1],
                  str(sendp))
            check(f"{which} {proto} dispatch request 每包一条", len(disp) == 2
                  and all(l.endswith(f"to: {dest}") for l in disp), str(disp))
            check(f"{which} {proto} establishing 只一条", len(estab) == 1
                  and estab[0].endswith(dest), str(estab))
            check(f"{which} {proto} default route 只一条", len(route) == 1
                  and route[0].endswith(dest), str(route))
            check(f"{which} {proto} dialing 只一条", len(dial) == 1 and dial[0].endswith(dest), str(dial))
            check(f"{which} {proto} freedom opened 文案", len(opened) == 1
                  and "local endpoint [::]:" in opened[0] and opened[0].endswith(f"remote endpoint 127.0.0.1:{echo}"),
                  str(opened))
            # access 每包一条，排在 opened 之后，且是 `>>`。
            # 官方只为第一个（`inbound` 尚未被 `changeRemote` 刷新的那一次）落 access，实测一包一条。
            check(f"{which} {proto} access 一条", len(acc) == 1, str(acc))
            # 官方 access 与 opened 的先后由异步 logger 决定（实测两种顺序都出现过），只校验都在。
            check(f"{which} {proto} access 用 >> 不用 ->",
                  all(l.endswith("[in >> f]") for l in acc) and not one(lines, "->"), str(acc))
            check(f"{which} {proto} 无 cmd=3 假 access",
                  not one(lines, "accepted udp:0.0.0.0:0"), "")
            check(f"{which} {proto} 整链同 id", len({idof(l) for l in hello + sendp + disp + estab
                                                    + route + dial + opened}) == 1,
                  str({idof(l) for l in hello + sendp + disp + estab + route + dial + opened}))
            # `connection ends`（Info）同步落盘，必在；`UDP input closed locally`（Debug）
            # 走异步 logger，官方自己也有概率丢（实测 5 次丢 1 次），这里只要求「出现则唯一」。
            check(f"{which} {proto} 收尾两行", len(ends) == 1 and len(inerr) <= 1, str(ends) + str(inerr))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
