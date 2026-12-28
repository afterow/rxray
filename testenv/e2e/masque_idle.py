#!/usr/bin/env python3
"""masque 入站 h2 的空闲关闭（对齐官方 `keepAlive`：`http2IdleTimeout = 30s`）。

官方 `transport/internet/masque/http2_server.go` 的 keepAlive 每 10s 看一次 `lastFrame`：
空闲超过 30s 直接断开；这里用「最后一次读到客户端字节」近似 lastFrame。

断言：
  1. 建好 h2 连接后什么都不发（连服务端的 PING 也不回）→ 30~50s 内被服务端关闭；
  2. 每 5s 发一个 PING（并回应服务端的 PING）→ 45s 后连接依然可用。
"""

import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PORT = 12517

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


def write_cfg():
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": PORT,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    return f.name


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def frame(ftype, flags, stream, payload=b""):
    return struct.pack(">I", len(payload))[1:] + struct.pack(">BB", ftype, flags | 0) + struct.pack(">I", stream & 0x7FFFFFFF) + payload


def connect_h2(port):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection(("127.0.0.1", port), timeout=50)
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    tls.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(0x4, 0, 0))
    return tls


def read_frame(sock, timeout):
    """读一帧；超时返回 None，EOF 返回 b''。"""
    sock.settimeout(timeout)
    try:
        hdr = b""
        while len(hdr) < 3:
            chunk = sock.recv(3 - len(hdr))
            if not chunk:
                return b""
            hdr += chunk
        length = int.from_bytes(hdr, "big")
        rest = b""
        while len(rest) < 1 + 4 + length:
            chunk = sock.recv(1 + 4 + length - len(rest))
            if not chunk:
                return b""
            rest += chunk
        return hdr + rest
    except socket.timeout:
        return None
    except OSError:
        return b""


def case_idle(port):
    start = time.time()
    tls = connect_h2(port)
    # 吃掉服务端 SETTINGS（顺带 ACK）
    first = read_frame(tls, 5)
    if first is None:
        check("idle: server SETTINGS", False, "no frame")
        return
    if first and first[3] == 0x4:
        tls.sendall(frame(0x4, 0x1, 0))
    closed_at = None
    # 静默客户端：读到服务端的 PING 也不回应（官方 lastFrame 只由读帧更新，
    # 一旦回 ACK 就等于重新活跃，永远等不到 30s 空闲）。
    while time.time() - start < 50:
        f = read_frame(tls, 2)
        if f == b"":
            closed_at = time.time() - start
            break
    tls.close()
    check("idle: 30~45s 内关闭", closed_at is not None and 25 <= closed_at <= 50,
          f"closed_at={closed_at}")


def case_active(port):
    start = time.time()
    tls = connect_h2(port)
    first = read_frame(tls, 5)
    if first and first[3] == 0x4:
        tls.sendall(frame(0x4, 0x1, 0))
    last_ping = 0.0
    alive = True
    pong = 0
    while time.time() - start < 45:
        now = time.time()
        if now - last_ping >= 5:
            tls.sendall(frame(0x6, 0, 0, b"12345678"))
            last_ping = now
        f = read_frame(tls, 1)
        if f == b"":
            alive = False
            break
        if f is None:
            continue
        if f[3] == 0x6:
            if (f[4] & 0x1) == 0:
                tls.sendall(frame(0x6, 0x1, 0, f[9:]))
            else:
                pong += 1
    # 最后再发一个 PING 确认仍可用
    final_ok = False
    if alive:
        tls.sendall(frame(0x6, 0, 0, b"abcdefgh"))
        end = time.time() + 3
        while time.time() < end:
            f = read_frame(tls, 0.5)
            if f == b"":
                alive = False
                break
            if f and f[3] == 0x6 and (f[4] & 0x1) == 1:
                final_ok = True
                break
    tls.close()
    check("active: 45s 后连接仍可用", alive and final_ok, f"alive={alive} pong={pong}")


def main():
    cfg = write_cfg()
    p = subprocess.Popen([BIN, "run", "-c", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(PORT):
            check("masque listen", False)
            return 1
        case_idle(PORT)
        case_active(PORT)
    finally:
        p.kill()
        p.wait()
        os.unlink(cfg)
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
