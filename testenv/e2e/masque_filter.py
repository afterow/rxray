#!/usr/bin/env python3
"""finalmask.filter 在 masque 入站（TLS h2 + CONNECT-IP）上的端到端验证。

链路：python TLS(h2) 客户端 -> rxray masque 入站(tcp 链 filter)。
断言：
  1. blockedSourceIPs 命中 127.0.0.1 → accept 后立刻丢掉，TLS 握手失败；
  2. allowedSourceIPs 只放 127.0.0.0/8 → TLS(h2) 握手成功。
"""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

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
                "tag": "m-in",
                "protocol": "masque",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                    "finalmask": {"tcp": [{"type": "filter", "settings": filter_settings}]},
                },
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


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


def tls_probe(port):
    """返回 True 表示 TLS(h2) 握手成功。"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=8)
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            return s.selected_alpn_protocol() == "h2"
    except Exception:  # noqa: BLE001
        return False


def run_case(label, port, filter_settings, expect_tls):
    log = open(os.path.join(ROOT, "logs", f"masqfilter-{label}.log"), "w")
    proc = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(port, filter_settings))],
                            stdout=log, stderr=log, text=True)
    try:
        if not wait_port(port):
            check(f"[{label}] 入站已监听", False)
            return
        time.sleep(0.3)
        got = tls_probe(port)
        if expect_tls:
            check(f"[{label}] TLS(h2) 握手成功", got, f"got={got}")
        else:
            check(f"[{label}] 被 filter 拒绝（握手失败）", not got, f"got={got}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()
        time.sleep(0.4)


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    print("== 1. masque 入站 blocked 命中本机来源 ==")
    run_case("blocked", 12503, {"blockedSourceIPs": ["127.0.0.0/8"]}, False)
    print("== 2. masque 入站 allowed 放行本机来源 ==")
    run_case("allowed", 12504, {"allowedSourceIPs": ["127.0.0.0/8"]}, True)
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
