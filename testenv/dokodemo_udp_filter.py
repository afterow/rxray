#!/usr/bin/env python3
"""finalmask.filter 在 dokodemo-door（tunnel）UDP 入站数据面上的端到端验证。

链路：python UDP -> rxray dokodemo-door 入站(network=udp + filter) -> vless 出站
     -> 另一个 rxray 进程的 vless 入站 -> freedom -> UDP echo。
（必须两个进程：单个进程里带 vless 入站会走 `run_server`，那里只服务代理入站。）
断言：
  1. blockedSourceIPs 命中 127.0.0.1 → 报文在 `recv_from` 后直接丢，连会话都不建，收不到回包；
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

ROOT = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(ROOT, "..", "target", "debug", "rxray")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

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


def server_cfg(vless_port):
    """对端：rxray vless 入站 + freedom（server 模式只服务这一个入站）。"""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": "127.0.0.1",
                "port": vless_port,
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {"network": "tcp"},
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
            }
        ],
    }


def client_cfg(port, echo_port, filter_settings, vless_port):
    """被测：rxray dokodemo-door UDP 入站（带 udp filter）+ vless 出站。"""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "doko-in",
                "protocol": "dokodemo-door",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {"network": "udp", "address": "127.0.0.1", "port": echo_port},
                "streamSettings": {
                    "network": "tcp",
                    "finalmask": {"udp": [{"type": "filter", "settings": filter_settings}]},
                },
            }
        ],
        "outbounds": [
            {
                "tag": "vless-out",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": vless_port, "users": [{"id": UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp"},
            }
        ],
    }


def udp_echo(port, ready):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    ready.set()

    def serve():
        while True:
            try:
                data, addr = s.recvfrom(4096)
            except OSError:
                return
            try:
                s.sendto(data, addr)
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    return s


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            c.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def probe(port, payload, timeout=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(payload, ("127.0.0.1", port))
        return s.recvfrom(4096)[0]
    except socket.timeout:
        return None
    finally:
        s.close()


def run_case(name, filter_settings, expect_echo, port, echo_port):
    echo_ready = threading.Event()
    echo = udp_echo(echo_port, echo_ready)
    vless_port = port + 1
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(vless_port))],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(port, echo_port, filter_settings, vless_port))],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(vless_port):
            check(f"{name} vless listen", False)
            return
        time.sleep(0.5)
        got = probe(port, b"ping-" + name.encode())
        if expect_echo:
            check(f"{name} echo", got == b"ping-" + name.encode(), f"got {got}")
        else:
            check(f"{name} dropped", got is None, f"got {got}")

    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
        echo.close()


def main():
    run_case("blocked", {"blockedSourceIPs": ["127.0.0.1/32"]}, False, 39420, 39422)
    run_case("allowed", {"allowedSourceIPs": ["127.0.0.0/8"]}, True, 39430, 39432)
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
