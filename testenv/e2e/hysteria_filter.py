#!/usr/bin/env python3
"""finalmask.filter 在 hysteria（UDP/QUIC）入站上的端到端验证。

链路：rxray socks -> hysteria(QUIC/H3) -> rxray hysteria 入站 -> echo。
断言：
  1. blockedSourceIPs 命中 127.0.0.1 → 隧道建不起来（SOCKS CONNECT 失败或读回显失败）；
  2. allowedSourceIPs 只放 127.0.0.0/8 → 回显正常。
"""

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
AUTH = "hysecret"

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, filter_settings):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "hy-in",
                "protocol": "hysteria",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                    "finalmask": {"udp": [{"type": "filter", "settings": filter_settings}]},
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}
        ],
    }


def client_cfg(port, socks_port, client_filter=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": socks_port, "settings": {"udp": True}}
        ],
        "outbounds": [
            {
                "tag": "hy-out",
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                    **({"finalmask": {"udp": [{"type": "filter", "settings": client_filter}]}} if client_filter else {}),
                },
            }
        ],
    }


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(10)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_udp_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            out = subprocess.run(["ss", "-lun"], capture_output=True, text=True, timeout=2).stdout
            if any(f":{port}" in line for line in out.splitlines()):
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.3)
    return False


def socks_connect(host, port, timeout=8, socks_port=0):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def run_case(label, port, socks_port, echo_port, filter_settings, expect_blocked, client_filter=None):
    ready = threading.Event()
    echo = echo_server(echo_port, ready)
    ready.wait(3)
    srv_log = open(os.path.join(ROOT, "logs", f"hyfilter-{label}-srv.log"), "w")
    cli_log = open(os.path.join(ROOT, "logs", f"hyfilter-{label}-cli.log"), "w")
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(port, filter_settings))],
                           stdout=srv_log, stderr=srv_log, text=True)
    cli = None
    try:
        if not wait_udp_port(port):
            check(f"[{label}] 服务端已监听", False)
            return
        cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(port, socks_port, client_filter))],
                               stdout=cli_log, stderr=cli_log, text=True)
        if not wait_port(socks_port):
            check(f"[{label}] 客户端 socks 已监听", False)
            return
        time.sleep(0.5)
        try:
            s = socks_connect("127.0.0.1", echo_port, socks_port=socks_port)
        except Exception as e:  # noqa: BLE001
            s = None
            if expect_blocked:
                check(f"[{label}] 被 filter 拒绝（CONNECT 失败）", True)
            else:
                check(f"[{label}] 隧道建立", False, repr(e))
        if s is not None:
            try:
                s.sendall(b"filter-ok\n")
                s.settimeout(8)
                got = s.recv(64)
            except Exception as e:  # noqa: BLE001
                got = b""
                if not expect_blocked:
                    print(f"  debug [{label}] recv: {e!r}")
            finally:
                s.close()
            if expect_blocked:
                check(f"[{label}] 被 filter 拒绝（无回显）", got != b"filter-ok\n", repr(got))
            else:
                check(f"[{label}] 隧道回显正确", got == b"filter-ok\n", repr(got))
    finally:
        for proc in (cli, srv):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        echo.close()
        srv_log.close()
        cli_log.close()
        time.sleep(0.5)


def main():
    print("== 1. blockedSourceIPs 命中本机来源 → 丢弃 ==")
    run_case("blocked", 12467, 12468, 12469, {"blockedSourceIPs": ["127.0.0.0/8"]}, True)
    print("== 2. allowedSourceIPs 只放 127.0.0.0/8 → 正常 ==")
    run_case("allowed", 12470, 12471, 12472, {"allowedSourceIPs": ["127.0.0.0/8"]}, False)
    print("== 3. 客户端侧 filter 丢掉服务端来源 → 建不起隧道 ==")
    run_case("cli-blocked", 12473, 12474, 12475, {}, True, client_filter={"blockedSourceIPs": ["127.0.0.0/8"]})
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
