#!/usr/bin/env python3
"""批次 415：`mixed` 入站（SOCKS5 / SOCKS4 / HTTP CONNECT / HTTP 绝对 URI）的端到端行为与日志。

官方 26.11.9 实测：
- socks5 CONNECT：成功应答 + access `from <peer> accepted //<host>:<port> [mixed-in >> f]`
  （From 是 `conn.RemoteAddr()`，无 `tcp:` 前缀；To 是 `request.URL` 的字符串，CONNECT 呈 `//host:port`）；
- socks4 CONNECT：只回一条 `[0,90,0,0,0,0,0,0]`，随后直接是隧道数据（多发一条 socks5 应答是错的）；
- UDP ASSOCIATE（`settings.udp` 未开）：回 `0x07` + rejected 行 + `connection ends > proxy/socks: failed to read request > proxy/socks: UDP is not enabled.`；
- TCP BIND：同上，文本 `TCP bind is not supported.`；
- HTTP CONNECT：`200 Connection established`，accepted 的 To 同样是 `//host:port`；
- HTTP 绝对 URI：原样转发并改写响应头，accepted 的 To 是完整 URL。

# E2E_PORTS: 22001-22039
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
ECHO_PORT = 22005
WEB_PORT = 22006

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


def echo_srv(port, stop):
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

        def one(conn):
            try:
                d = conn.recv(4096)
                conn.sendall(b"ECHO:" + d)
            except OSError:
                pass
            finally:
                conn.close()
        threading.Thread(target=one, args=(c,), daemon=True).start()
    sk.close()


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


def socks5(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(4)
    s.sendall(b"\x05\x01\x00")
    m = s.recv(2)
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO_PORT.to_bytes(2, "big"))
    r = s.recv(10)
    s.sendall(b"S5")
    try:
        body = s.recv(64)
    except OSError:
        body = b""
    s.close()
    return m, r, body


def socks4(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(4)
    s.sendall(b"\x04\x01" + ECHO_PORT.to_bytes(2, "big") + socket.inet_aton("127.0.0.1") + b"\x00")
    r = s.recv(8)
    s.sendall(b"S4")
    try:
        body = s.recv(64)
    except OSError:
        body = b""
    s.close()
    return r, body


def socks_cmd(port, cmd):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(4)
    s.sendall(b"\x05\x01\x00")
    m = s.recv(2)
    s.sendall(bytes([5, cmd, 0, 1]) + socket.inet_aton("0.0.0.0") + (0).to_bytes(2, "big"))
    try:
        r = s.recv(10)
    except OSError:
        r = b""
    s.close()
    return m, r


def http_connect(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(4)
    s.sendall(f"CONNECT 127.0.0.1:{ECHO_PORT} HTTP/1.1\r\nHost: 127.0.0.1:{ECHO_PORT}\r\n\r\n".encode())
    r = s.recv(200)
    s.sendall(b"PING")
    try:
        body = s.recv(64)
    except OSError:
        body = b""
    s.close()
    return r, body


def http_abs(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(4)
    s.sendall(f"GET http://127.0.0.1:{WEB_PORT}/x HTTP/1.1\r\nHost: 127.0.0.1:{WEB_PORT}\r\nConnection: close\r\n\r\n".encode())
    buf = b""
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


def bad_first(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(2)
    s.sendall(b"\x09\x09\x09\r\n\r\n")
    try:
        r = s.recv(64)
    except OSError:
        r = b""
    s.close()
    return r


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+")


def run(which):
    bp = OFFICIAL if which == "official" else RXRAY
    port = free_port(22001)
    cfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "mixed-in", "listen": "127.0.0.1", "port": port, "protocol": "mixed",
                         "settings": {"udp": False}}],
           "outbounds": [{"tag": "f", "protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                       "ip": ["127.0.0.0/8"]}]}}]}
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    wait_port(port)
    out = {}
    out["s5"] = socks5(port)
    out["s4"] = socks4(port)
    out["udp"] = socks_cmd(port, 3)
    out["bind"] = socks_cmd(port, 2)
    out["hc"] = http_connect(port)
    out["ha"] = http_abs(port)
    out["bad"] = bad_first(port)
    time.sleep(1.2)
    p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
    return out, [TS.sub("", l) for l in lines]


def assert_side(tag, out, lines):
    check(f"{tag} socks5: 方法协商 0x00", out["s5"][0] == b"\x05\x00", out["s5"][0])
    check(f"{tag} socks5: 成功应答", out["s5"][1][:4] == b"\x05\x00\x00\x01", out["s5"][1])
    check(f"{tag} socks5: 回包", out["s5"][2] == b"ECHO:S5", out["s5"][2])
    check(f"{tag} socks5: accepted 行（from 无 tcp: 前缀、To 为 //host:port）",
          any(l.startswith("from 127.0.0.1:") and f"accepted //127.0.0.1:{ECHO_PORT} [mixed-in >> f]" in l for l in lines),
          [l for l in lines if "accepted" in l])
    check(f"{tag} socks4: 只回一条 [0,90,…]", out["s4"][0] == b"\x00Z\x00\x00\x00\x00\x00\x00", out["s4"][0])
    check(f"{tag} socks4: 回包不含多余的 socks5 应答", out["s4"][1].startswith(b"ECHO:S4"), out["s4"][1])
    check(f"{tag} udp-assoc: 回 0x07", out["udp"][1] == b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00", out["udp"][1])
    check(f"{tag} udp-assoc: rejected 行",
          any("rejected  proxy/socks: UDP is not enabled." in l for l in lines),
          [l for l in lines if "rejected" in l])
    check(f"{tag} udp-assoc: connection ends 行",
          any("connection ends > proxy/socks: failed to read request > proxy/socks: UDP is not enabled." in l for l in lines),
          [l for l in lines if "connection ends" in l])
    check(f"{tag} tcp-bind: 回 0x07", out["bind"][1] == b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00", out["bind"][1])
    check(f"{tag} tcp-bind: connection ends 行",
          any("connection ends > proxy/socks: failed to read request > proxy/socks: TCP bind is not supported." in l for l in lines),
          [l for l in lines if "connection ends" in l])
    check(f"{tag} http-connect: 200", out["hc"][0].startswith(b"HTTP/1.1 200 Connection established"), out["hc"][0])
    check(f"{tag} http-connect: 回包", out["hc"][1] == b"ECHO:PING", out["hc"][1])
    check(f"{tag} http-connect: accepted 行 To 为 //host:port",
          any(f"accepted //127.0.0.1:{ECHO_PORT} [mixed-in >> f]" in l for l in lines),
          [l for l in lines if "accepted" in l])
    check(f"{tag} http-abs: 200 + HELLO",
          out["ha"].startswith(b"HTTP/1.1 200 OK") and out["ha"].endswith(b"HELLO"), out["ha"][:80])
    check(f"{tag} http-abs: accepted 行 To 为完整 URL",
          any(f"accepted http://127.0.0.1:{WEB_PORT}/x [mixed-in >> f]" in l for l in lines),
          [l for l in lines if "accepted" in l])
    check(f"{tag} bad-first: 连接被关（无应答）", out["bad"] == b"", out["bad"])


def main():
    stop = threading.Event()
    threading.Thread(target=echo_srv, args=(ECHO_PORT, stop), daemon=True).start()
    threading.Thread(target=web_srv, args=(WEB_PORT, stop), daemon=True).start()
    # 后端回显 / web 服务都是线程里起的，必须等它真的 listen 才能让 freedom 出站连上，
    # 否则 http-abs 会拿到 mixed 的 503（CI 上曾因此偶发失败）。
    wait_port(ECHO_PORT)
    wait_port(WEB_PORT)
    for which in ("official", "rxray"):
        out, lines = run(which)
        assert_side(which, out, lines)
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
