#!/usr/bin/env python3
"""批次 447：HTTP 入站 origin-form（`GET /x`）的请求行与 400 四件套。

官方 26.11.9 实测（`proxy/http` 只做代理）：origin-form 时 `request.URL.Host` 为空，
先打 `[<id>] proxy/http: request to Method [GET] Host [<Host 头或空>] with URL [/x]`，
再回固定 `400 Bad Request` + `Connection/Proxy-Connection: close` + `Content-Length: 0`，
不拨上游、不写 access。rxray 原来直接按 malformed 拒绝，不回包也不打请求行。

# E2E_PORTS: 23765-23795
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

BAD400 = (b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
          b"Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n")

ok = 0
fail = 0
accepted = 0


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


def watch(port, stop):
    global accepted
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
            accepted += 1
            c.close()
        except (OSError, TimeoutError):
            continue
    s.close()


def cfg(inport):
    return {"log": {"loglevel": "debug", "access": "a.log"},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": inport,
                          "protocol": "http", "settings": {}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def send(inport, text):
    s = socket.create_connection(("127.0.0.1", inport), timeout=5)
    s.settimeout(3)
    s.sendall(text.encode())
    got = b""
    try:
        while len(got) < 200:
            b = s.recv(200)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    return got


def run(which, up, inport):
    global accepted
    accepted = 0
    bp = OFFICIAL if which == "official" else RXRAY
    stop = threading.Event()
    threading.Thread(target=watch, args=(up, stop), daemon=True).start()
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    json.dump(cfg(inport), open(f, "w"))
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    time.sleep(1.6)
    got = {
        "host": send(inport, f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:{up}\r\n\r\n"),
        "noport": send(inport, "GET /x HTTP/1.1\r\nHost: example.test\r\n\r\n"),
        "nohost": send(inport, "GET /x HTTP/1.0\r\n\r\n"),
    }
    time.sleep(1.0)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    stop.set()
    time.sleep(0.4)
    acc = accepted
    apath = os.path.join(d, "a.log")
    acc_lines = open(apath).read().strip() if os.path.exists(apath) else ""
    return got, lines, acc, acc_lines


def main():
    for which, name in (("rxray", "rxray"), ("official", "official")):
        up = free_port(23765)
        inport = free_port(23780)
        got, lines, acc, acc_lines = run(which, up, inport)
        for line in lines:
            if "request to Method" in line:
                print("   ", line[:200])
        check(f"{name} 三条请求行", len([l for l in lines if "with URL [/x]" in l]) == 3,
              str([l for l in lines if "request to Method" in l]))
        check(f"{name} Host 取 Host 头（带端口）",
              any(f"Host [127.0.0.1:{up}] with URL [/x]" in l for l in lines), "")
        check(f"{name} Host 无端口原样", any("Host [example.test] with URL [/x]" in l for l in lines), "")
        check(f"{name} 缺 Host 头为空", any("Host [] with URL [/x]" in l for l in lines), "")
        for k in ("host", "noport", "nohost"):
            check(f"{name} {k} 回 400 四件套", got[k] == BAD400, repr(got[k]))
        check(f"{name} 不拨上游", acc == 0, f"accepted={acc}")
        check(f"{name} 不写 access", acc_lines == "", repr(acc_lines))

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
