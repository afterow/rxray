#!/usr/bin/env python3
"""masque 入站地址池耗尽 → 503 ServiceUnavailable（对齐官方 `server.go:297-302`）。

官方 `Process`：认证通过、从各地址池给这条隧道分地址；**一个都分不到**就
`sconn.Reject(http.StatusServiceUnavailable, nil)`（"MASQUE: no address left to assign"）。
隧道结束走 `Server.release`，把地址还回池里（`pool.release(addr)`）。

rxray 对应 `handle_stream` 里 `TunnelAddrs::is_empty()` → 503，和 `TunnelAddrs::drop` → `release`。
注意 `/32` 与 `/31` 在官方就被拒（`server == prefix.Addr()` / 广播地址），最小可用是 `/30`（2 个主机地址）。

用例（服务端 `10.0.0.1/30`：官方池口径 first=.1、last=广播(.3).Prev()=.2，server=.1 →
整池只有 10.0.0.2 一个可分配地址）：
  1. 第一条隧道占住 10.0.0.2 → 正常建连；
  2. 第二条 → 客户端日志 `CONNECT-IP request failed: HTTP 503`；
  3. 结束占用者进程（等价官方 `conn.Close()`）后再连 → 地址已归还，建连成功。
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
MPORT = 12526
WEB = 12527
UP = [12528, 12529]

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


def server_cfg(path):
    cfg = {
        "log": {"loglevel": "info"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/30"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    json.dump(cfg, open(path, "w"))


def client_cfg(path, up):
    cfg = {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": up, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h2"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}],
    }
    json.dump(cfg, open(path, "w"))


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


def open_tunnel(socks_port):
    """socks5 CONNECT + 发一个 keep-alive GET，读到 200 才算隧道真的通了（连接继续占住）。"""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return None
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + WEB.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    s.settimeout(8)
    try:
        data = s.recv(4096)
    except OSError:
        data = b""
    if b"200" not in data.split(b"\r\n", 1)[0]:
        s.close()
        return None
    return s


def main():
    d = tempfile.mkdtemp()
    sp = os.path.join(d, "server.json")
    server_cfg(sp)
    import http.server
    import functools
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()
    open(os.path.join(d, "index.html"), "w").write("pool-503-probe\n")

    slog = open(os.path.join(d, "server.log"), "w")
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=slog, stderr=subprocess.STDOUT)
    logs, clis, holds = [], [], []
    try:
        if not wait_port(MPORT):
            check("masque listen", False)
            return 1
        for up in UP:
            cp = os.path.join(d, f"client_{up}.json")
            client_cfg(cp, up)
            log = open(os.path.join(d, f"client_{up}.log"), "w")
            logs.append(log)
            clis.append(subprocess.Popen([BIN, "run", "-c", cp], stdout=log, stderr=subprocess.STDOUT))
        for up in UP:
            check(f"client {up} listen", wait_port(up))

        h0 = open_tunnel(UP[0])
        check("第 1 条隧道建连（占用 10.0.0.2）", bool(h0))
        if h0:
            holds.append(h0)

        h1 = open_tunnel(UP[1])
        check("第 2 条隧道被 503 拒绝", h1 is None)
        time.sleep(0.3)
        for l in logs:
            l.flush()
        log2 = open(os.path.join(d, f"client_{UP[1]}.log")).read()
        check("第 2 条隧道日志含 HTTP 503", "CONNECT-IP request failed: HTTP 503" in log2, "log 里没有 503")

        # 关掉第一条隧道 → 地址归还，第三条应能建连。
        # rxray 的 masque 出站按 outbound 复用一条隧道（池化），只关 socks 连接不会立刻拆隧道，
        # 所以这里把占用者进程整个结束掉，等价于官方客户端 `conn.Close()`。
        if h0:
            h0.close()
            holds.remove(h0)
        clis[0].kill(); clis[0].wait()
        time.sleep(0.8)
        h3 = open_tunnel(UP[1])
        check("释放地址后重连成功", bool(h3))
        if h3:
            holds.append(h3)
    finally:
        for h in holds:
            try:
                h.close()
            except OSError:
                pass
        for c in clis:
            c.kill(); c.wait()
        for l in logs:
            l.close()
        srv.kill(); srv.wait()
        slog.close()
        jet.shutdown()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
