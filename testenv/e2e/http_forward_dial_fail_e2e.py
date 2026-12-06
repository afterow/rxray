#!/usr/bin/env python3
"""批次 448：HTTP 入站 forward 上游拨号失败的日志链与 503。

官方 26.11.9 实测（上游端口无监听）：
- `[Info] [<id>] proxy/http: request to Method [GET] Host [...] with URL [...]`
- `[Info] [<id>] app/proxyman/outbound: ... failed to process outbound traffic > proxy/freedom:
  failed to open connection to tcp:<h>:<p> > common/retry: [...]`
- `[Warning] [<id>] proxy/http: failed to read response from <h>:<p> > io: read/write on closed pipe`
三行同 id、顺序固定；客户端拿到 `503` 四件套；access 正常写一行。
CONNECT 拨号失败官方只打 request 行（200 已回），不打出站失败、不补 503。

rxray 原来只打出站失败（且 id 与 request 不同），没有 Warning；CONNECT 还多打出站失败行。

# E2E_PORTS: 23800-23830
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

BAD503 = (b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
          b"Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n")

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


def closed_port(start):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p if p >= start else free_port(start)


def send(inport, text):
    s = socket.create_connection(("127.0.0.1", inport), timeout=5)
    s.settimeout(3)
    s.sendall(text.encode())
    got = b""
    try:
        while len(got) < 300:
            b = s.recv(300)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    return got


def cfg(inport):
    return {"log": {"loglevel": "debug", "access": "a.log"},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": inport,
                          "protocol": "http", "settings": {}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def run(which, inport, mode="GET"):
    bp = OFFICIAL if which == "official" else RXRAY
    dead = closed_port(23800)
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    json.dump(cfg(inport), open(f, "w"))
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET}, cwd=d)
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))
    import threading
    threading.Thread(target=pump, daemon=True).start()
    time.sleep(1.6)
    if mode == "GET":
        got_f = send(inport, f"GET http://127.0.0.1:{dead}/x HTTP/1.1\r\nHost: 127.0.0.1:{dead}\r\n\r\n")
        time.sleep(0.6)
        got_c = b""
    else:
        got_f = b""
        got_c = send(inport, f"CONNECT 127.0.0.1:{dead} HTTP/1.1\r\nHost: 127.0.0.1:{dead}\r\n\r\n")
    time.sleep(2.0)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    time.sleep(0.8)
    apath = os.path.join(d, "a.log")
    access = open(apath).read().strip() if os.path.exists(apath) else ""
    return dead, got_f, got_c, lines, access


ID = re.compile(r"\[(\d+)\]")


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    for which, name in (("rxray", "rxray"), ("official", "official")):
        inport = free_port(23810)
        dead, got_f, got_c, lines, access = run(which, inport, "GET")
        for line in lines:
            if "proxy/http" in line or "outbound" in line:
                print("   ", line[:230])
        req = [l for l in lines if f"request to Method [GET] Host [127.0.0.1:{dead}]" in l]
        ob = [l for l in lines if "failed to process outbound traffic" in l
              and f"tcp:127.0.0.1:{dead}" in l]
        warn = [l for l in lines if f"failed to read response from 127.0.0.1:{dead} > io: read/write on closed pipe" in l]
        check(f"{name} GET 请求/出站/Warning 各至少一条", len(req) == 1 and len(ob) >= 1 and len(warn) == 1,
              f"{len(req)}/{len(ob)}/{len(warn)}")
        if req and ob and warn:
            check(f"{name} GET 三行同 id", idof(req[0]) == idof(ob[0]) == idof(warn[0]),
                  f"{idof(req[0])}/{idof(ob[0])}/{idof(warn[0])}")
            idx = [lines.index(x) for x in (req[0], ob[0], warn[0])]
            check(f"{name} GET 顺序 request<outbound<warning", idx == sorted(idx), str(idx))
            check(f"{name} Warning 前缀", "[Warning]" in warn[0], warn[0][:60])
        check(f"{name} GET 回 503 四件套", got_f == BAD503, repr(got_f))
        check(f"{name} access 含 GET URL", f"http://127.0.0.1:{dead}/x" in access, access)

        # CONNECT 单独一轮：官方同样补出站失败链（无 503、无 failed to read response）
        inport2 = free_port(23820)
        dead2, _, got_c2, lines2, _ = run(which, inport2, "CONNECT")
        cons = [l for l in lines2 if "request to Method [CONNECT]" in l]
        check(f"{name} CONNECT 请求行一条", len(cons) == 1, str(cons))
        check(f"{name} CONNECT 出站失败同 id",
              len([l for l in lines2 if "failed to process outbound traffic" in l]) == 1
              and idof(cons[0]) == idof([l for l in lines2 if "failed to process outbound traffic" in l][0])
              if cons else False, str(lines2[-3:]))
        check(f"{name} CONNECT 回 200 且无 503", got_c2.startswith(b"HTTP/1.1 200 Connection established")
              and b"503" not in got_c2, repr(got_c2[:60]))

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
