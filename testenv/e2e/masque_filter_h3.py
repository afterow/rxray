#!/usr/bin/env python3
"""9-208 `finalmask.filter` 在 masque h3（QUIC）入站上的端到端验证。

官方 `hub.go` 里 `filter` 与其它 udp 层共用同一个 `ListenPacket` 包装链，
所以它不止管 h2 的 TCP 监听，也管 h3 的 QUIC socket。此前 rxray 只在 h2 上挂了
filter，h3 上属于「配置期通过、运行期裸跑」。

用例（都是 rxray 两端、loopback 目标）：
A. blockedSourceIPs 命中 127.0.0.1 → 入站把包丢掉，h3 握手不成，隧道不通；
B. allowedSourceIPs 只放 127.0.0.0/8 → 握手成功，TCP 正文取回；
C. allowed + 两端 salamander（filter 与 udp 链同挂一个 socket）→ 仍然通。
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
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

M_BLOCK = 12505
UP_BLOCK = 12506
M_ALLOW = 12507
UP_ALLOW = 12508
M_BOTH = 12509
UP_BOTH = 12510
WEB = 12511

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


def wait_udp(port, timeout=25):
    """h3 入站只在 UDP 上监听，不能用 TCP connect 探活。"""
    end = time.time() + timeout
    while time.time() < end:
        out = subprocess.run(["ss", "-lun"], capture_output=True, text=True).stdout
        if any(f":{port}" in line for line in out.splitlines()):
            return True
        time.sleep(0.2)
    return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, filter_settings, mask=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
                # h3 走 UDP 传输，filter 与其它 udp 层一起挂在 `finalmask.udp` 上。
                "finalmask": {"udp": [{"type": "filter", "settings": filter_settings}] + (mask or []), "tcp": []},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def rxray_client_cfg(uport, mport, mask=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"], "pinnedPeerCertSha256": PIN},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                          "finalmask": {"udp": mask or [], "tcp": []}}}],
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


def fetch(socks_port, needle, tries=2):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(socks_port, "127.0.0.1", WEB)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(8)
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
            pass
        time.sleep(0.3)
    return last


SALAMANDER = [{"type": "salamander", "settings": {"password": "masque-psk-9"}}]


def run_case(name, srv_port, up_port, filter_settings, mask, expect_ok):
    srv_log = open(os.path.join(ROOT, "logs", f"masqfilter-h3-{name}-srv.log"), "w")
    cli_log = open(os.path.join(ROOT, "logs", f"masqfilter-h3-{name}-cli.log"), "w")
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(srv_port, filter_settings, mask))],
                           stdout=srv_log, stderr=srv_log)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(rxray_client_cfg(up_port, srv_port, mask))],
                           stdout=cli_log, stderr=cli_log)
    try:
        if not wait_udp(srv_port):
            check(f"[{name}] 入站已监听", False)
            return
        if not wait_port(up_port):
            check(f"[{name}] client socks 监听", False)
            return
        time.sleep(1.0)
        data = fetch(up_port, b"masque-filter-h3-probe")
        if expect_ok:
            check(f"[{name}] 放行后经 h3 取回正文", b"masque-filter-h3-probe" in data, f"data={data[:80]!r}")
        else:
            check(f"[{name}] 被 filter 拒绝（隧道不通）", b"masque-filter-h3-probe" not in data,
                  f"data={data[:80]!r}")
    finally:
        for proc in (cli, srv):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        srv_log.close()
        cli_log.close()
        time.sleep(0.4)


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("masque-filter-h3-probe\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()
    try:
        print("== A. h3 入站 blocked 命中来源 ==")
        run_case("blocked", M_BLOCK, UP_BLOCK, {"blockedSourceIPs": ["127.0.0.0/8"]}, [], False)
        print("== B. h3 入站 allowed 放行来源 ==")
        run_case("allowed", M_ALLOW, UP_ALLOW, {"allowedSourceIPs": ["127.0.0.0/8"]}, [], True)
        print("== C. h3 入站 allowed + 两端 salamander ==")
        run_case("both", M_BOTH, UP_BOTH, {"allowedSourceIPs": ["127.0.0.0/8"]}, SALAMANDER, True)
    finally:
        jet.shutdown()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
