#!/usr/bin/env python3
"""9-216 masque 的 `sockopt.v6only`（只在入站生效）。

官方只在 `applyInboundSocketOptions` 里设 `IPV6_V6ONLY`（`sockopt_linux.go` 入站段），
出站 `applyOptions` 完全不碰这个选项。所以：

A. 入站 `listen:"::"` + `v6only:true`：只吃 IPv6，`127.0.0.1` 直连必须被拒；经 `[::1]` 的完整 masque 数据面照常通。
B. 不配 `v6only`：走系统默认（本机 `bindv6only=0`，双栈），`127.0.0.1` 直连可通、数据面通。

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

WEB = 12598
SRV_A = 12599
SOCKS_A = 12600
SRV_B = 12601
SOCKS_B = 12602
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


def wait_addr(host, port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection((host, port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def tcp_probe(host, port, timeout=1.5):
    """能不能建立普通 TCP 连接（只看监听是否吃这个地址族）。"""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, sockopt):
    ss = {
        "network": "masque", "security": "tls",
        "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
        "masqueSettings": {},
    }
    if sockopt:
        ss["sockopt"] = sockopt
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "::", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": ss,
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport, address, host=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{
            "tag": "m", "protocol": "masque",
            "settings": {"address": address, "port": mport},
            "streamSettings": {"network": "masque", "security": "tls",
                               "tlsSettings": {"alpn": ["h2"], "pinnedPeerCertSha256": PIN},
                               "masqueSettings": dict({"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                                      **({"host": host, "path": "/.well-known/masque/ip/*/*/"} if host else {"path": "/.well-known/masque/ip/*/*/"}))},
        }],
    }


def socks_connect(socks_port, host, port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, tries=2, timeout=12):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(socks_port, HOST, WEB, timeout)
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
            s.close()
            last = data
            if b"200 OK" in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.3)
    return last


def run_case(srv_port, sockopt, uport, v4_probe_ok, address="::1", host="localhost"):
    """起服务端 → 趁还活着探 v4/v6 监听行为 → 再起客户端拉数据 → 收摊。"""
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(srv_port, sockopt))],
                           stdout=open(log, "w"), stderr=subprocess.STDOUT)
    started = wait_addr(address, srv_port)
    v6_ok = tcp_probe("::1", srv_port)
    v4_ok = tcp_probe("127.0.0.1", srv_port)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, srv_port, address, host))],
                           stdout=open(log, "a"), stderr=subprocess.STDOUT)
    cli_up = wait_addr("127.0.0.1", uport)
    time.sleep(0.6)
    data = fetch(uport) if cli_up else b""
    for p in (cli, srv):
        p.terminate()
    for p in (cli, srv):
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
    return data, log, {"started": started, "v6": v6_ok, "v4": v4_ok}


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    web.allow_reuse_address = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print("== A. 入站 listen:\"::\" + v6only:true ==")
        data, log, st = run_case(SRV_A, {"v6only": True}, SOCKS_A, v4_probe_ok=False)
        check("[v6only-in] IPv6 监听起来 + 经 [::1] 数据面通", st["started"] and b"200 OK" in data,
              f"st={st} data={data[:120]!r}")
        check("[v6only-in] 127.0.0.1 直连被拒（不再双栈）", st["started"] and not st["v4"])
        check("[v6only-in] [::1] 直连仍可建立 TCP", st["v6"])

        print("== B. 入站 listen:\"::\" 不配 v6only（系统默认双栈） ==")
        data, log, st = run_case(SRV_B, None, SOCKS_B, v4_probe_ok=True)
        check("[v6only-default] IPv6 监听起来 + 数据面通", st["started"] and b"200 OK" in data,
              f"st={st} data={data[:120]!r}")
        check("[v6only-default] 127.0.0.1 直连可通（双栈）", st["v4"])
    finally:
        web.shutdown()
        web.server_close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
