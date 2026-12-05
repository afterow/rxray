#!/usr/bin/env python3
"""9-217 hysteria 入站的 `streamSettings.sockopt`（v6only / mark / interface 落在监听 socket 上）。

官方 `proxy/hysteria` 的 UDP listener 走 `ListenSystemPacket(ctx, addr, listen, SocketSettings)`，
所以 `sockopt.v6only` 对 hysteria 入站同样生效（`applyInboundSocketOptions` 的 `V6Only`）。
rxray 之前 hysteria 入站在 `PlainUdpSocket::bind` 上直接建 socket，整份 sockopt 被忽略。

A. 入站 `listen:"::"` + `v6only:true`：客户端走 `127.0.0.1` 打不通、走 `[::1]` 打不通要靠 vs B 对照；
   这里断言「v4 客户端拨不通、v6 客户端能拿到 200」。
B. 不配 `v6only`（系统默认双栈）：v4 与 v6 两种客户端地址都能打通。

`RXRAY_BIN=testenv/bin/xray` 可跑官方做对照。
"""

import functools
import http.server
import json
import os
import socket
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _ipv6_required import check as _ipv6_required; _ipv6_required()
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"
AUTH = "hysecret"

WEB = 39800
SRV_A = 39801
SOCKS_A = 39802
SRV_B = 39803
SOCKS_A2 = 39805
SOCKS_B = 39804
SOCKS_B2 = 39806
HOST = [a for a in subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
        if not a.startswith("127.")]
HOST = HOST[0] if HOST else "127.0.0.1"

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


def wait_port(host, port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection((host, port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, sockopt):
    ss = {
        "network": "hysteria", "security": "tls",
        "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
        "hysteriaSettings": {"version": 2, "auth": AUTH},
    }
    if sockopt:
        ss["sockopt"] = sockopt
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "hy-in", "protocol": "hysteria", "listen": "::", "port": port,
            "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
            "streamSettings": ss,
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport, address):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{
            "tag": "hy-out", "protocol": "hysteria",
            "settings": {"version": 2, "address": address, "port": mport},
            "streamSettings": {"network": "hysteria", "security": "tls",
                               "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN,
                                               "alpn": ["h3"]},
                               "hysteriaSettings": {"version": 2, "auth": AUTH}},
        }],
    }


def socks_fetch(socks_port, timeout=12):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise RuntimeError("socks noauth failed")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + WEB.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            raise RuntimeError(f"socks reply {rep}")
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        data = b""
        s.settimeout(timeout)
        while True:
            try:
                chunk = s.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
        return data
    finally:
        s.close()


def fetch(socks_port, tries=2, timeout=12):
    last = b""
    for _ in range(tries):
        try:
            data = socks_fetch(socks_port, timeout)
            last = data
            if b"200 OK" in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.4)
    return last


def run_case(srv_port, sockopt, uport, address, fetch_tries=2, fetch_timeout=12):
    import sys as _sys
    _t0 = time.time()
    def _mark(m):
        if os.environ.get("V6_DEBUG"):
            print(f"    [{m}] +{time.time()-_t0:.1f}s", file=_sys.stderr)
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(srv_port, sockopt))],
                           stdout=open(log, "w"), stderr=subprocess.STDOUT)
    # hysteria 是 UDP 服务，TCP 探针只能证明没有 TCP 监听；等日志里出现 listening 更准。
    end = time.time() + 20
    while time.time() < end:
        text = open(log).read() if os.path.exists(log) else ""
        # 原条件 "hysteria listening" 在官方与 rxray 的日志里都不存在，
        # 导致每次 run_case 都白等满 20s（4 场景 = 80s，占本套件 106s 的绝大部分）。
        # 实际可用的就绪信号是 core 的 started 行。
        if "hysteria listening" in text or "Xray 26.11.9 started" in text:
            break
        time.sleep(0.2)
    _mark("srv listening")
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, srv_port, address))],
                           stdout=open(log, "a"), stderr=subprocess.STDOUT)
    up = wait_port("127.0.0.1", uport)
    _mark("cli up")
    time.sleep(0.8)
    data = fetch(uport, tries=fetch_tries, timeout=fetch_timeout) if up else b""
    _mark("fetch done")
    for p in (cli, srv):
        p.terminate()
    for p in (cli, srv):
        # terminate 后通常 1s 内退出；原来等 6s × 2 进程 × 4 场景 = 48s 白等。
        try:
            p.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            p.kill()
    return data, log


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    web.allow_reuse_address = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print("== A. hysteria 入站 listen:\"::\" + v6only:true ==")
        v6, _ = run_case(SRV_A, {"v6only": True}, SOCKS_A, "::1")
        check("[hy-v6only] v6 客户端（[::1]）数据面通", b"200 OK" in v6, f"data={v6[:120]!r}")
        # 预期打不通：确认拿不到 200 OK 即可，不必等满默认 2×12s。
        v4, _ = run_case(SRV_A, {"v6only": True}, SOCKS_A2, "127.0.0.1",
                        fetch_tries=1, fetch_timeout=3)
        check("[hy-v6only] v4 客户端（127.0.0.1）打不通", b"200 OK" not in v4, f"data={v4[:120]!r}")

        print("== B. hysteria 入站 listen:\"::\" 不配 v6only（双栈） ==")
        v4b, _ = run_case(SRV_B, None, SOCKS_B, "127.0.0.1")
        check("[hy-default] v4 客户端可通", b"200 OK" in v4b, f"data={v4b[:120]!r}")
        v6b, _ = run_case(SRV_B, None, SOCKS_B2, "::1")
        check("[hy-default] v6 客户端可通", b"200 OK" in v6b, f"data={v6b[:120]!r}")
    finally:
        web.shutdown()
        web.server_close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
