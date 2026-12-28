#!/usr/bin/env python3
"""9-206 masque 与**官方**二进制的端到端互通（h3 / h2，含 salamander）。

历史坑：早先用 `127.0.0.1` 当隧道目标，官方服务端的 netstack 会把 loopback 目标直接丢掉
（`readFromTunnel` 之后永远进不了 freedom），于是「官方↔官方」都拿不到数据，看起来像
「官方 h3 masque 无法互通」。换成宿主 eth0 地址（HTTP 服务绑 0.0.0.0）后四种组合全部通。

用例（目标 = 本机非 loopback IPv4）：
A. 官方服务端 h3 + rxray 客户端；
B. rxray 服务端 h3 + 官方客户端；
C. 官方服务端 h3(salamander) + rxray 客户端(salamander)；
D. rxray 服务端 h3(salamander) + 官方客户端(salamander)；
E. 官方服务端 h2 + rxray 客户端；
F. rxray 服务端 h2 + 官方客户端。
"""

import functools
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY = os.path.join(ROOT, "bin", "xray")
CERT = os.path.abspath(os.path.join(ROOT, "certs", "h3.crt"))
KEY = os.path.abspath(os.path.join(ROOT, "certs", "h3.key"))
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

NEEDLE = b"masque-official-interop"
WEB = 12410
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


def host_ipv4():
    """本机非 loopback 的 IPv4（官方服务端不走 loopback 目标）。"""
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
    except OSError:
        out = []
    for tok in out:
        if tok.count(".") == 3 and not tok.startswith("127.") and not tok.startswith("169.254."):
            return tok
    return ""


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, alpn, tcp_mask=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": [alpn], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
                "finalmask": {"tcp": tcp_mask or []},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "ip": [TARGET + "/32"]}]}}],
    }


def client_cfg(uport, mport, alpn, tcp_mask=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": [alpn], "pinnedPeerCertSha256": PIN},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                          "finalmask": {"tcp": tcp_mask or []}}}],
    }


def wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def fetch(socks_port, needle, tries=2):
    last = b""
    for _ in range(tries):
        try:
            s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
            s.sendall(b"\x05\x01\x00")
            if s.recv(2) != b"\x05\x00":
                raise RuntimeError("socks noauth failed")
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET) + WEB.to_bytes(2, "big"))
            rep = s.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                raise RuntimeError(f"socks reply {rep}")
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(12)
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
            if needle in data:
                return data
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    return last


SALAMANDER = [{"type": "salamander", "settings": {"password": "masque-psk-9"}}]
FRAGMENT = [{"type": "fragment", "settings": {"lengths": ["10-20"], "interval": "1-1", "maxSplit": "2-1"}}]


def run_pair(name, srv_exe, cli_exe, base, alpn="h3", tcp_mask=None, udp_mask=None):
    mport, uport = base, base + 1
    s_cfg = server_cfg(mport, alpn, tcp_mask)
    if udp_mask:
        s_cfg["inbounds"][0]["streamSettings"]["finalmask"]["udp"] = udp_mask
    c_cfg = client_cfg(uport, mport, alpn, tcp_mask)
    if udp_mask:
        c_cfg["outbounds"][0]["streamSettings"]["finalmask"]["udp"] = udp_mask
    srv = subprocess.Popen([srv_exe, "run", "-c", write_cfg(s_cfg)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    cli = subprocess.Popen([cli_exe, "run", "-c", write_cfg(c_cfg)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(uport):
            check(f"[{name}] client socks 监听", False)
            return
        time.sleep(1.0)
        data = fetch(uport, NEEDLE)
        check(f"[{name}] 穿过官方/自研 masque 取回正文", NEEDLE in data, f"data={data[:60]!r}")
    finally:
        for proc in (cli, srv):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        time.sleep(0.3)


def main():
    global TARGET, WEB
    TARGET = host_ipv4()
    if not TARGET:
        print("SKIP: 本机没有非 loopback IPv4，无法验证官方 masque 数据面")
        return 0
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("masque-official-interop\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("0.0.0.0", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()
    try:
        print(f"目标 {TARGET}:{WEB}（HTTP 服务绑 0.0.0.0）")
        print("== A. 官方服务端 h3 + rxray 客户端 ==")
        run_pair("A", XRAY, BIN, 12411)
        print("== B. rxray 服务端 h3 + 官方客户端 ==")
        run_pair("B", BIN, XRAY, 12412)
        print("== C. 官方服务端 h3(salamander) + rxray 客户端 ==")
        run_pair("C", XRAY, BIN, 12413, udp_mask=SALAMANDER)
        print("== D. rxray 服务端 h3(salamander) + 官方客户端 ==")
        run_pair("D", BIN, XRAY, 12414, udp_mask=SALAMANDER)
        print("== E. 官方服务端 h2 + rxray 客户端 ==")
        run_pair("E", XRAY, BIN, 12415, alpn="h2")
        print("== F. rxray 服务端 h2 + 官方客户端 ==")
        run_pair("F", BIN, XRAY, 12416, alpn="h2")
        print("== G. 官方服务端 h2(fragment) + rxray 客户端 ==")
        run_pair("G", XRAY, BIN, 12417, alpn="h2", tcp_mask=FRAGMENT)
    finally:
        jet.shutdown()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
