#!/usr/bin/env python3
"""批次 418：shadowsocks-2022 入站的失败分支日志。

官方 26.11.9 实测（`proxy/shadowsocks_2022/inbound.go::processTCP` + `stream.go::InitServerStream`，
错误由 `app/proxyman/inbound` 打收尾行）：
- 读不满 salt+固定头 → `app/proxyman/inbound: connection ends > proxy/shadowsocks_2022: failed to read complete handshake header`
- 固定头 AEAD 失败   → `… > proxy/shadowsocks_2022: failed to decrypt client request header > cipher: message authentication failed`
- 60 秒内 salt 重复  → `… > proxy/shadowsocks_2022: salt not unique`（成功那条仍先打 tunneling + accepted）
- 成功行是 `proxy/shadowsocks_2022: tunneling request to tcp:<host>:<port>`（单 l，与 v1 的 `tunnelling` 不同）

rxray 原来：包名打成 `proxy/shadowsocks`、动词用 v1 的双 l、失败分支只往 stderr 打自定义文本
（`rxray: shadowsocks-2022 header: …`），且完全没有 salt 反重放。

# E2E_PORTS: 22421-22439
"""
import base64
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
PW = base64.b64encode(bytes(range(32))).decode()
WEB = 22421
RELAY = 22422
CLIENT = 22423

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


def tcp_echo(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except OSError:
            continue
        try:
            d = c.recv(1024)
            c.sendall(b"ECHO:" + d)
        finally:
            c.close()
    s.close()


def cfgs(sport, relay, cport):
    s = {"log": {"loglevel": "debug", "access": "", "error": ""},
         "inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": sport,
                       "protocol": "shadowsocks",
                       "settings": {"method": "2022-blake3-aes-256-gcm", "password": PW}}],
         "outbounds": [{"tag": "f", "protocol": "freedom",
                        "settings": {"finalRules": [{"action": "allow"}]}}]}
    c = {"log": {"loglevel": "warning", "access": "none", "error": ""},
         "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                       "settings": {"udp": False}}],
         "outbounds": [{"tag": "ss", "protocol": "shadowsocks",
                        "settings": {"servers": [{"address": "127.0.0.1", "port": relay,
                                                  "method": "2022-blake3-aes-256-gcm", "password": PW}]}}]}
    return s, c


class Relay(threading.Thread):
    def __init__(self, lport, sport, case):
        super().__init__(daemon=True)
        self.lport, self.sport, self.case = lport, sport, case
        self.last = None
        self.stop = threading.Event()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", lport))
        self.srv.listen(16)
        self.srv.settimeout(0.2)

    def run(self):
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except OSError:
                continue
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()
        self.srv.close()

    def handle(self, c):
        try:
            d = c.recv(65536)
            if not d:
                c.close()
                return
            if self.case == "short":
                u = socket.create_connection(("127.0.0.1", self.sport), timeout=5)
                u.sendall(d[:10])
                time.sleep(0.3)
                u.close()
                c.close()
                return
            if self.case == "replay":
                if self.last is None:
                    self.last = d
                else:
                    d = self.last
            if self.case == "garbage":
                d = bytes((i * 37 + 11) % 256 for i in range(59)) + d[59:]
            u = socket.create_connection(("127.0.0.1", self.sport), timeout=5)
            u.sendall(d)
            threading.Thread(target=self.pipe, args=(c, u), daemon=True).start()
            self.pipe(u, c)
        except OSError:
            pass

    @staticmethod
    def pipe(a, b):
        try:
            while True:
                x = a.recv(65536)
                if not x:
                    break
                b.sendall(x)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass


def one_client(cport, dst_port):
    try:
        s = socket.create_connection(("127.0.0.1", cport), timeout=5)
        s.settimeout(3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst_port.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"PING")
        try:
            return s.recv(64)
        finally:
            s.close()
    except OSError:
        return b""


def run(which, case):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(22424)
    relay = free_port(22430)
    cport = free_port(22434)
    s_cfg, c_cfg = cfgs(sport, relay, cport)
    d = tempfile.mkdtemp()
    json.dump(s_cfg, open(os.path.join(d, "s.json"), "w"))
    json.dump(c_cfg, open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    time.sleep(1.4)
    rl = Relay(relay, sport, case)
    rl.start()
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.2)
    got1 = one_client(cport, WEB)
    time.sleep(0.4)
    got2 = one_client(cport, WEB) if case == "replay" else b""
    time.sleep(1.0)
    rl.stop.set()
    p2.terminate()
    p1.terminate()
    try:
        p1.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p1.kill()
    return got1, got2, lines


def main():
    stop = threading.Event()
    threading.Thread(target=tcp_echo, args=(WEB, stop), daemon=True).start()
    pkg = "proxy/shadowsocks_2022:"

    for case in ("short", "replay", "garbage"):
        o1, o2, ol = run("official", case)
        r1, r2, rl = run("rxray", case)
        if case == "replay":
            want = f"app/proxyman/inbound: connection ends > {pkg} salt not unique"
            check("replay: 官方首连成功", b"ECHO:PING" in o1, o1)
            check("replay: rxray 首连成功", b"ECHO:PING" in r1, r1)
            check("replay: 官方重放被拒", o2 == b"", o2)
            check("replay: rxray 重放被拒", r2 == b"", r2)
            check("replay: 官方 salt not unique", any(want in l for l in ol), ol[-6:])
            check("replay: rxray salt not unique", any(want in l for l in rl), rl[-6:])
            tun = f"{pkg} tunneling request to tcp:127.0.0.1:{WEB}"
            check("replay: 官方成功行用单 l tunneling", any(tun in l for l in ol), ol[-8:])
            check("replay: rxray 成功行用单 l tunneling", any(tun in l for l in rl), rl[-8:])
            check("replay: 官方首连 accepted 行",
                  any(f"accepted tcp:127.0.0.1:{WEB} [ss-in >> f]" in l and "from 127.0.0.1:" in l for l in ol), ol[-8:])
            check("replay: rxray 首连 accepted 行",
                  any(f"accepted tcp:127.0.0.1:{WEB} [ss-in >> f]" in l and "from 127.0.0.1:" in l for l in rl), rl[-8:])
        elif case == "short":
            want = f"app/proxyman/inbound: connection ends > {pkg} failed to read complete handshake header"
            check("short: 官方文案", any(want in l for l in ol), ol[-6:])
            check("short: rxray 文案", any(want in l for l in rl), rl[-6:])
            check("short: rxray 无自定义 stderr 行", not any("shadowsocks-2022 header" in l for l in rl), rl[-6:])
        else:
            want = (f"app/proxyman/inbound: connection ends > {pkg} "
                    "failed to decrypt client request header > cipher: message authentication failed")
            check("garbage: 官方文案", any(want in l for l in ol), ol[-6:])
            check("garbage: rxray 文案", any(want in l for l in rl), rl[-6:])
            check("garbage: rxray 无自定义 stderr 行", not any("shadowsocks-2022 header" in l for l in rl), rl[-6:])
        # 包名不能退化成 v1 的 proxy/shadowsocks（无 _2022 后缀）
        check(f"{case}: 官方包名带 _2022", any(pkg in l for l in ol) or case == "short", ol[-4:])
        check(f"{case}: rxray 包名带 _2022", any(pkg in l for l in rl), rl[-4:])

    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
