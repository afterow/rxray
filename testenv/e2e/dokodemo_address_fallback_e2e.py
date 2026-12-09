#!/usr/bin/env python3
"""dokodemo-door 不写 `settings.address` 也能起，并照官方规则回落目标。

官方 `proxy/dokodemo/dokodemo.go:85-110`（`FollowRedirect` 为 false 的分支）：
- `settings.address` 为空 → 目标 IP 取连接本地地址（IPv4 用 `127.0.0.1`，IPv6 用 `::1`）；
- `settings.port` 为 0 → 目标端口取本地端口（监听端口）；
- `settings.portMap[<本地端口>] = "host:port"` 命中时再覆盖一次。

以前 rxray 见到空 address 直接打 `missing settings.address` 并跳过整个入站（连监听都不起），
官方却能正常转发，所以这里四项都对着官方二进制验一遍。

# E2E_PORTS: 23291-23319
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

ok = 0
fail = 0

PREFIX = b"ECHO:"


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TcpEcho(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.port = free_port()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", self.port))
        self.srv.listen(8)
        self.srv.settimeout(20)
        self.hits = 0
        self.start()

    def run(self):
        try:
            while True:
                c, _ = self.srv.accept()
                self.hits += 1
                threading.Thread(target=self.handle, args=(c,), daemon=True).start()
        except OSError:
            pass

    def handle(self, c):
        try:
            c.settimeout(8)
            d = c.recv(4096)
            c.sendall(PREFIX + d)
            c.close()
        except OSError:
            pass


class UdpEcho(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.port = free_port(socket.SOCK_DGRAM)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.settimeout(20)
        self.start()

    def run(self):
        try:
            while True:
                d, peer = self.sock.recvfrom(4096)
                self.sock.sendto(PREFIX + d, peer)
        except OSError:
            pass


def start(binary, cfg):
    d = tempfile.mkdtemp(prefix="dokodemo-")
    path = os.path.join(d, "c.json")
    json.dump(cfg, open(path, "w"))
    p = subprocess.Popen([binary, "run", "-c", path],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    time.sleep(1.6)
    return p


def tcp_roundtrip(lp):
    s = socket.socket()
    s.settimeout(4)
    try:
        s.connect(("127.0.0.1", lp))
        s.sendall(b"HI")
        return s.recv(256)
    except OSError as e:
        return repr(e).encode()
    finally:
        s.close()


def udp_roundtrip(lp):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    try:
        s.sendto(b"HI", ("127.0.0.1", lp))
        return s.recvfrom(256)[0]
    except OSError as e:
        return repr(e).encode()
    finally:
        s.close()


def cfg_for(lp, settings):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "dk", "listen": "127.0.0.1", "port": lp,
                      "protocol": "dokodemo-door", "settings": settings}],
        "outbounds": [{"protocol": "freedom"}],
    }


def case_tcp(binary, name, settings_fn):
    echo = TcpEcho()
    lp = free_port()
    settings = settings_fn(lp, echo.port)
    p = start(binary, cfg_for(lp, settings))
    try:
        return tcp_roundtrip(lp)
    finally:
        p.terminate()


def case_udp(binary, name, settings_fn):
    echo = UdpEcho()
    lp = free_port(socket.SOCK_DGRAM)
    settings = settings_fn(lp, echo.port)
    p = start(binary, cfg_for(lp, settings))
    try:
        return udp_roundtrip(lp)
    finally:
        p.terminate()


def main():
    tcp_cases = [
        ("不写 address", lambda lp, tp: {"port": tp, "network": "tcp"}),
        ("address 写空串", lambda lp, tp: {"address": "", "port": tp, "network": "tcp"}),
        ("portMap 改写目标", lambda lp, tp: {"network": "tcp",
                                          "portMap": {str(lp): f"127.0.0.1:{tp}"}}),
    ]
    for name, fn in tcp_cases:
        ref = case_tcp(OFFICIAL, name, fn)
        mine = case_tcp(RXRAY, name, fn)
        check(f"tcp {name}: 官方回声", ref == PREFIX + b"HI", f"{ref!r}")
        check(f"tcp {name}: rxray 与官方一致", mine == ref, f"{mine!r} vs {ref!r}")

    udp_fn = lambda lp, tp: {"port": tp, "network": "udp"}
    ref = case_udp(OFFICIAL, "udp", udp_fn)
    mine = case_udp(RXRAY, "udp", udp_fn)
    check("udp 不写 address: 官方回声", ref == PREFIX + b"HI", f"{ref!r}")
    check("udp 不写 address: rxray 与官方一致", mine == ref, f"{mine!r} vs {ref!r}")

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
