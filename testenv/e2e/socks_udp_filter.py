#!/usr/bin/env python3
"""finalmask.filter 在 socks 入站 UDP associate 数据面上的端到端验证。

链路：python SOCKS5 UDP associate -> rxray socks 入站(udp + filter) -> freedom -> UDP echo。
断言：
  1. blockedSourceIPs 命中 127.0.0.1 → 客户端包在读出来时被丢掉，收不到回包；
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
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {"udp": True},
                "streamSettings": {
                    "network": "tcp",
                    "finalmask": {"udp": [{"type": "filter", "settings": filter_settings}]},
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}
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


def socks_udp_associate(socks_port, timeout=5):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    # cmd=3 (UDP associate)，地址 0.0.0.0:0
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(16)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"UDP associate 被拒: {rep.hex()}")
    atyp = rep[3]
    if atyp == 1:
        host, port = socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big")
    elif atyp == 4:
        host = ":".join(f"{(rep[4 + i * 2] << 8) | rep[5 + i * 2]:04x}" for i in range(8))
        port = int.from_bytes(rep[20:22], "big")
    else:
        s.close()
        raise RuntimeError(f"未知 ATYP {atyp}")
    return s, (host, port)


def run_case(label, port, echo_port, filter_settings, expect_reply):
    ready = threading.Event()
    echo = udp_echo(echo_port, ready)
    ready.wait(3)
    log = open(os.path.join(ROOT, "logs", f"socksudpfilter-{label}.log"), "w")
    proc = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(port, filter_settings))],
                            stdout=log, stderr=log, text=True)
    try:
        if not wait_port(port):
            check(f"[{label}] 服务端已监听", False)
            return
        try:
            ctl, relay = socks_udp_associate(port)
        except Exception as e:  # noqa: BLE001
            check(f"[{label}] UDP associate", False, repr(e))
            return
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(5)
            payload = b"udp-filter-ok\n"
            # SOCKS5 UDP 请求头：RSV(2) + FRAG(1) + ATYP(1)=IPv4 + addr + port + data
            pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big") + payload
            u.sendto(pkt, relay)
            got = b""
            try:
                data, _ = u.recvfrom(4096)
                # 去掉回包头
                off = 4 + (4 if data[3] == 1 else 16 if data[3] == 4 else 0) + 2
                got = data[off:]
            except Exception:  # noqa: BLE001
                got = b""
            finally:
                u.close()
            if expect_reply:
                check(f"[{label}] UDP 回显正确", got == payload, repr(got))
            else:
                check(f"[{label}] 被 filter 拒绝（无回包）", got != payload, repr(got))
        finally:
            ctl.close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        echo.close()
        log.close()
        time.sleep(0.4)


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    print("== 1. socks UDP associate：blocked 命中本机来源 ==")
    run_case("blocked", 12480, 12481, {"blockedSourceIPs": ["127.0.0.0/8"]}, False)
    print("== 2. socks UDP associate：allowed 放行本机来源 ==")
    run_case("allowed", 12482, 12483, {"allowedSourceIPs": ["127.0.0.0/8"]}, True)
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
