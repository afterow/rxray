#!/usr/bin/env python3
"""finalmask.filter 在 tcp 传输入站（shadowsocks / socks / http）上的端到端验证。

链路：rxray socks -> rxray shadowsocks 出站 -> rxray shadowsocks 入站(filter) -> echo。
断言：
  1. blockedSourceIPs 命中 127.0.0.1 → 连接被 accept 时丢掉，取不到回显；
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
PW = "p"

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


def server_cfg(port, filter_settings, proto="shadowsocks"):
    if proto == "shadowsocks":
        settings: dict = {"method": "aes-256-gcm", "password": PW}
        tag = "ss-in"
    elif proto == "socks":
        settings = {"udp": False}
        tag = "socks-in"
    else:
        settings = {}
        tag = "http-in"
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": tag,
                "protocol": proto,
                "listen": "127.0.0.1",
                "port": port,
                "settings": settings,
                "streamSettings": {
                    "network": "tcp",
                    "finalmask": {"tcp": [{"type": "filter", "settings": filter_settings}]},
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}
        ],
    }


def client_cfg(port, socks_port, proto="shadowsocks"):
    if proto == "shadowsocks":
        out = {
            "tag": "ss-out",
            "protocol": "shadowsocks",
            "settings": {
    "address": "127.0.0.1",
    "port": port,
    "method": "aes-256-gcm",
    "password": PW
},
        }
    else:
        out = {"tag": f"{proto}-out", "protocol": proto, "settings": {"address": "127.0.0.1", "port": port}}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": socks_port, "settings": {}}
        ],
        "outbounds": [out],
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


def run_case(label, port, socks_port, echo_port, filter_settings, expect_blocked, proto="shadowsocks"):
    ready = threading.Event()
    echo = echo_server(echo_port, ready)
    ready.wait(3)
    srv_log = open(os.path.join(ROOT, "logs", f"tcpfilter-{label}-srv.log"), "w")
    cli_log = open(os.path.join(ROOT, "logs", f"tcpfilter-{label}-cli.log"), "w")
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(port, filter_settings, proto))],
                           stdout=srv_log, stderr=srv_log, text=True)
    cli = None
    try:
        if not wait_port(port):
            check(f"[{label}] 服务端已监听", False)
            return
        cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(port, socks_port, proto))],
                               stdout=cli_log, stderr=cli_log, text=True)
        if not wait_port(socks_port):
            check(f"[{label}] 客户端 socks 已监听", False)
            return
        time.sleep(0.4)
        try:
            s = socks_connect("127.0.0.1", echo_port, socks_port=socks_port)
        except Exception as e:  # noqa: BLE001
            s = None
            if expect_blocked:
                check(f"[{label}] 被 filter 拒绝（CONNECT 失败）", True)
            else:
                check(f"[{label}] 隧道建立", False, repr(e))
        if s is not None:
            got = b""
            try:
                s.sendall(b"tcp-filter-ok\n")
                s.settimeout(5)
                got = s.recv(64)
            except Exception:  # noqa: BLE001
                got = b""
            finally:
                s.close()
            if expect_blocked:
                check(f"[{label}] 被 filter 拒绝（无回显）", got != b"tcp-filter-ok\n", repr(got))
            else:
                check(f"[{label}] 隧道回显正确", got == b"tcp-filter-ok\n", repr(got))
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
        time.sleep(0.4)


def main():
    print("== 1. shadowsocks 入站 blocked 命中本机来源 ==")
    run_case("blocked", 12392, 12393, 12394, {"blockedSourceIPs": ["127.0.0.0/8"]}, True)
    print("== 2. shadowsocks 入站 allowed 放行本机来源 ==")
    run_case("allowed", 12395, 12396, 12397, {"allowedSourceIPs": ["127.0.0.0/8"]}, False)
    print("== 3. socks 入站 blocked 命中本机来源 ==")
    run_case("socks-blocked", 12398, 12399, 12400, {"blockedSourceIPs": ["127.0.0.0/8"]}, True, "socks")
    print("== 4. socks 入站 allowed 放行本机来源 ==")
    run_case("socks-allowed", 12401, 12402, 12403, {"allowedSourceIPs": ["127.0.0.0/8"]}, False, "socks")
    print("== 5. http 入站 blocked 命中本机来源 ==")
    run_case("http-blocked", 12404, 12405, 12406, {"blockedSourceIPs": ["127.0.0.0/8"]}, True, "http")
    print("== 6. http 入站 allowed 放行本机来源 ==")
    run_case("http-allowed", 12407, 12408, 12409, {"allowedSourceIPs": ["127.0.0.0/8"]}, False, "http")
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
