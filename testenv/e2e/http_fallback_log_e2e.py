#!/usr/bin/env python3
"""批次 416：非 SOCKS 首字节时 socks / mixed 入站回退到 HTTP 解析，以及 `malformed HTTP request` 的 Go 引号转义。

官方 26.11.9 实测：
- socks / mixed / http 三种入站收到 `\\x09\\x09\\x09\\r\\n\\r\\n` 都打
  `[Info] [<id>] app/proxyman/inbound: connection ends > proxy/http: failed to read http request > malformed HTTP request "\\t\\t\\t"`
  （Go `%q` 转义），并直接关连接、不回任何报文；
- socks 入站的 HTTP 回退是**可用**的：同一个端口发绝对 URI 请求会被正常代理（access 行 To 为完整 URL）。

rxray 原来：socks 入站对非 0x05/0x04 首字节直接静默关连接；`malformed HTTP request "…"` 用真实制表符原文（未转义）。

# E2E_PORTS: 22201-22239
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
WEB_PORT = 22206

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


def free_port(start):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not ready")


def web_srv(port, stop):
    sk = socket.socket()
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("127.0.0.1", port))
    sk.listen(16)
    sk.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = sk.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(3)
        try:
            c.recv(4096)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHELLO")
        except OSError:
            pass
        c.close()
    sk.close()


def send_raw(port, payload, read=True):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(3)
    s.sendall(payload)
    buf = b""
    if read:
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    break
                buf += d
        except OSError:
            pass
    s.close()
    return buf


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+")


def run(which, proto):
    bp = OFFICIAL if which == "official" else RXRAY
    port = free_port(22201)
    cfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": f"{proto}-in", "listen": "127.0.0.1", "port": port, "protocol": proto,
                         "settings": {"udp": False}}],
           "outbounds": [{"tag": "f", "protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                       "ip": ["127.0.0.0/8"]}]}}]}
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, env=env)
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(TS.sub("", ln.rstrip("\n")))
    threading.Thread(target=pump, daemon=True).start()
    wait_port(port)
    r1 = send_raw(port, b"\x09\x09\x09\r\n\r\n")
    time.sleep(0.4)
    r2 = send_raw(port, b"GARBAGE 1\r\n\r\n")
    time.sleep(0.4)
    r3 = send_raw(port, f"GET http://127.0.0.1:{WEB_PORT}/y HTTP/1.1\r\nHost: 127.0.0.1:{WEB_PORT}\r\nConnection: close\r\n\r\n".encode())
    time.sleep(1.0)
    p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
    return (r1, r2, r3), lines


def main():
    stop = threading.Event()
    threading.Thread(target=web_srv, args=(WEB_PORT, stop), daemon=True).start()
    for which in ("official", "rxray"):
        for proto in ("socks", "mixed", "http"):
            (r1, r2, r3), lines = run(which, proto)
            tag = f"{which}/{proto}"
            check(f"{tag}: 控制字符首行直接关连接", r1 == b"", r1)
            check(f"{tag}: malformed 行用 \\t 转义",
                  any('malformed HTTP request "\\t\\t\\t"' in l for l in lines),
                  [l for l in lines if "malformed" in l])
            check(f"{tag}: GARBAGE 首行报 malformed",
                  any('malformed HTTP request "GARBAGE 1"' in l for l in lines),
                  [l for l in lines if "malformed" in l])
            if proto in ("socks", "mixed"):
                check(f"{tag}: HTTP 回退可用（200 + HELLO）",
                      r3.startswith(b"HTTP/1.1 200 OK") and r3.endswith(b"HELLO"), r3[:80])
                check(f"{tag}: HTTP 回退的 accepted 行 To 为完整 URL",
                      any(f"accepted http://127.0.0.1:{WEB_PORT}/y [{proto}-in >> f]" in l for l in lines),
                      [l for l in lines if "accepted" in l])
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
