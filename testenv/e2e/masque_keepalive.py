#!/usr/bin/env python3
"""masque 出站 h2 保活（对齐官方 `http2ClientConn.keepAlive`）。

官方默认 45s（`xmux.hKeepAlivePeriod` 可改，负数关闭），tick = max(min(period,15s)/3, 1s)；
空闲超过 period 发 PING，PING 后 15s 内没有帧就判死。rxray 之前完全没有客户端保活：
服务端 30s 空闲就断开（`masque_idle` 已覆盖服务端侧），长空闲链路必掉。

用例（服务端默认 30s 空闲超时）：
  1. `hKeepAlivePeriod: 1`：建隧道拿 200 → 空闲 40s → 同一隧道再发请求仍 200（PING 维持连接）；
  2. `hKeepAlivePeriod: -1`（关闭保活）：同样空闲 40s → 已被服务端关闭，拿不到 200。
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
MPORT = 12530
WEB = 12531
UP = 12532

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


def socks_connect(socks_port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + WEB.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def get(s, timeout=8):
    s.settimeout(timeout)
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def run_case(d, period, expect_alive, slog_path):
    up = UP if expect_alive else UP + 1
    client = {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": up, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h2"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1",
                                                             "xmux": {"hKeepAlivePeriod": period}}}}],
    }
    cp = os.path.join(d, f"client_{period}.json")
    json.dump(client, open(cp, "w"))
    log = open(os.path.join(d, f"client_{period}.log"), "w")
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=log, stderr=subprocess.STDOUT)
    s = None
    try:
        if not wait_port(up):
            check(f"period={period} 客户端监听", False)
            return
        s = socks_connect(up)
        first = get(s)
        check(f"period={period} 首请求 200", b" 200 " in first.split(b"\r\n", 1)[0], f"first={first[:40]!r}")
        print("  ... 空闲 40s（服务端 idle 超时是 30s）")
        time.sleep(40)
        # 目标每回完一条就关（服务端会把 FIN 传给客户端），所以空闲后重新开一条 socks 连接，
        # 而不是复用已经收到 EOF 的那条：这里要验的是「隧道还活着」，不是连接复用。
        try:
            s.close()
        except OSError:
            pass
        try:
            s = socks_connect(up)
            second = get(s)
        except OSError as e:
            second = b""
            print(f"  ... 空闲后读失败: {e}")
        got200 = b" 200 " in second.split(b"\r\n", 1)[0]
        check(f"period={period} 空闲 40s 后仍可用（客户端会重拨，所以按服务端隧道数判定）", got200,
              f"got200={got200}")
        # 服务端每建一条隧道打一行 `masque tunnel addrs ...`（RXRAY_MASQUE_DEBUG=1）：
        # 保活生效时整段只应有一条；关闭保活时服务端 30s 断开，客户端重拨 → 两条。
        assigned = open(slog_path).read().count("masque tunnel addrs")
        check(f"period={period} 服务端隧道数{'=1' if expect_alive else '≥2'}",
              assigned == 1 if expect_alive else assigned >= 2, f"assigned={assigned}")
    finally:
        if s:
            s.close()
        cli.kill(); cli.wait(); log.close()


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("keepalive-probe\n")
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    sp = os.path.join(d, "server.json")
    json.dump(server, open(sp, "w"))

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    slog_path = os.path.join(d, "server.log")
    slog = open(slog_path, "w")
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=slog, stderr=subprocess.STDOUT,
                           env=dict(os.environ, RXRAY_MASQUE_DEBUG="1"))
    try:
        if not wait_port(MPORT):
            check("服务端监听", False)
            return 1
        run_case(d, 1, True, slog_path)
        run_case(d, -1, False, slog_path)
    finally:
        srv.kill(); srv.wait()
        slog.close()
        jet.shutdown()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
