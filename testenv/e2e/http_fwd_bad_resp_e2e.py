#!/usr/bin/env python3
"""批次 404：http 入站（forward 代理）遇到非法上游响应时回 503 + Warning。

官方 26.11.9 实测（proxy/http/server.go:270-305 的 responseDone）：

| 上游响应 | 官方行为 |
| --- | --- |
| `ECHO:GET / HTTP/1.1\\r\\n\\r\\n` | 503，`[Warning] proxy/http: failed to read response from <host> > malformed HTTP status code "/"` |
| `HTTP/1.1 abc nope\\r\\n…` | 503，`malformed HTTP status code "abc"` |
| `HTTP/1.1\\r\\n\\r\\n` | 503，`malformed HTTP response "HTTP/1.1"` |
| 直接关闭 | 503，`unexpected EOF` |

四例客户端收到的字节完全相同：
`HTTP/1.1 503 Service Unavailable\\r\\nConnection: close\\r\\nProxy-Connection: close\\r\\nContent-Length: 0\\r\\n\\r\\n`

rxray（b403 及以前）把上游字节原样透传，没有任何 Warning。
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

# E2E_PORTS: 20221-20239
PORTS = {"nothttp": 20221, "badcode": 20222, "onlyproto": 20223, "close": 20224}
INB = {"official": 20231, "rxray": 20232}

REPLY_503 = (b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
             b"Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n")

EXPECT = {
    "nothttp": 'malformed HTTP status code "/"',
    "badcode": 'malformed HTTP status code "abc"',
    "onlyproto": 'malformed HTTP response "HTTP/1.1"',
    "close": "unexpected EOF",
}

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


def bad_srv(port, kind, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(3)
        try:
            c.recv(4096)
            if kind == "nothttp":
                c.sendall(b"ECHO:GET / HTTP/1.1\r\n\r\n")
            elif kind == "badcode":
                c.sendall(b"HTTP/1.1 abc nope\r\nContent-Length: 0\r\n\r\n")
            elif kind == "onlyproto":
                c.sendall(b"HTTP/1.1\r\n\r\n")
            # close：什么都不发，直接关
        except OSError:
            pass
        c.close()
    s.close()


def cfg(port):
    return {"log": {"loglevel": "debug", "access": "none", "error": ""},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": port, "protocol": "http",
                          "settings": {}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d+\]")


def norm_lines(lines):
    out = []
    for l in lines:
        s = SID.sub("[<id>]", TS.sub("<ts>", l))
        s = re.sub(r"^<ts> ", "", s)
        s = s.replace("[Warning] ", "", 1)
        out.append(s)
    return out


def run_case(which, kind):
    port = INB[which]
    d = tempfile.mkdtemp()
    json.dump(cfg(port), open(f"{d}/s.json", "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([OFFICIAL if which == "official" else RXRAY, "run", "-c", f"{d}/s.json"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    got = b""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.settimeout(4)
        target = f"127.0.0.1:{PORTS[kind]}"
        s.sendall(f"GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        while True:
            try:
                b = s.recv(4096)
            except OSError:
                break
            if not b:
                break
            got += b
        s.close()
    except OSError:
        pass
    time.sleep(1.0)
    p.terminate()
    try:
        out = p.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    lines = [l for l in out.splitlines() if "proxy/http" in l]
    return norm_lines(lines), got, out


def main():
    stop = threading.Event()
    for kind, port in PORTS.items():
        threading.Thread(target=bad_srv, args=(port, kind, stop), daemon=True).start()
    time.sleep(0.2)
    for kind in PORTS:
        for which in ("official", "rxray"):
            lines, got, raw = run_case(which, kind)
            check(f"{which}: {kind} 回 503 报文", got == REPLY_503, f"got={got!r}")
            want = f"proxy/http: failed to read response from 127.0.0.1:{PORTS[kind]} > {EXPECT[kind]}"
            check(f"{which}: {kind} Warning 行", any(want in l for l in lines), f"got={lines}")
            if which == "rxray":
                check(f"rxray: {kind} 不再透传上游字节",
                      b"abc nope" not in got and b"ECHO:" not in got, f"got={got!r}")
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
