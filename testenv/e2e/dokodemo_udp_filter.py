#!/usr/bin/env python3
"""finalmask.filter 在 dokodemo-door（tunnel）UDP 入站数据面上的端到端验证。

链路 A（代理）：python UDP -> rxray dokodemo-door(network=udp + filter) -> vless 出站(XUDP)
     -> 另一个 rxray 进程的 vless 入站 -> freedom -> UDP echo。
链路 B（直连）：python UDP -> rxray dokodemo-door(network=udp + filter) -> freedom 直连 -> UDP echo
     （routing 判定为 direct 时不再要求代理出站，与官方一致）。
断言：
  1. blockedSourceIPs 命中 127.0.0.1 → 报文在 `recv_from` 后直接丢，连会话都不建，收不到回包；
  2. allowedSourceIPs 只放 127.0.0.0/8 → 回显正常（代理与直连两条链路都要通）。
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
                "settings": {
    "address": "127.0.0.1",
    "port": vless_port,
    "id": UUID,
    "encryption": "none"
},
                "streamSettings": {"network": "tcp"},
            }
        ],
    }


def client_cfg_direct(port, echo_port, filter_settings):
    """被测：dokodemo-door UDP 入站（带 udp filter）+ freedom 直连出站。"""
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
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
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


def wait_udp(port, timeout=20):
    """dokodemo 只有 UDP 监听，不能用 TCP connect 探活，直接看 ss。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = subprocess.run(["ss", "-unap"], capture_output=True, text=True).stdout
        if f":{port} " in out or f":{port}\t" in out:
            return True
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


def run_case(name, filter_settings, expect_echo, port, echo_port, via="vless"):
    echo_ready = threading.Event()
    echo = udp_echo(echo_port, echo_ready)
    vless_port = port + 1
    srv = None
    if via == "vless":
        srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(vless_port))],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cfg = client_cfg(port, echo_port, filter_settings, vless_port)
    else:
        cfg = client_cfg_direct(port, echo_port, filter_settings)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(cfg)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if srv is not None and not wait_port(vless_port):
            check(f"{name} vless listen", False)
            return
        if not wait_udp(port):
            check(f"{name} doko listen", False)
            return
        time.sleep(0.5)
        got = probe(port, b"ping-" + name.encode())
        if expect_echo:
            check(f"{name} echo", got == b"ping-" + name.encode(), f"got {got}")
        else:
            check(f"{name} dropped", got is None, f"got {got}")

    finally:
        cli.kill(); cli.wait()
        if srv is not None:
            srv.kill(); srv.wait()
        echo.close()


def main():
    run_case("blocked", {"blockedSourceIPs": ["127.0.0.1/32"]}, False, 12484, 12486)
    run_case("allowed", {"allowedSourceIPs": ["127.0.0.0/8"]}, True, 12487, 12489)
    run_case("direct-blocked", {"blockedSourceIPs": ["127.0.0.1/32"]}, False, 12491, 12492, via="direct")
    run_case("direct-allowed", {"allowedSourceIPs": ["127.0.0.0/8"]}, True, 12493, 12494, via="direct")
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
