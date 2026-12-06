#!/usr/bin/env python3
"""批次 419：HTTP 入站 forward 的 ctx id 贯通。

官方 26.11.9 实测（`proxy/http/server.go` 用 `session.Outbound.FromContext` 的同一个
`session.NewID` 作为 ctx id，`app/proxyman/inbound` 的收尾行也带它）：
- `proxy/http: request to Method [GET] Host [...] with URL [...]`
- `proxy/freedom: connection opened to tcp:<h>:<p>, local endpoint ...`
- `proxy/http: failed to read response from <h>:<p> > <err>`
三行**同一个 id**；不同请求之间 id 不同。

rxray 原来：`request to Method` 用一处 `new_id()`，`failed to read response from` 在
`http_resp_rewrite::RespRewriter` 里另取一个，`connection opened` 又是第三个。

# E2E_PORTS: 22501-22539
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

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


BAD = {
    "nothttp": b"ECHO:GET / HTTP/1.1\r\n\r\n",
    "badcode": b"HTTP/1.1 abc nope\r\nContent-Length: 0\r\n\r\n",
    "onlyproto": b"HTTP/1.1\r\n\r\n",
    "empty": b"",
}
EXPECT = {
    "nothttp": 'malformed HTTP status code "/"',
    "badcode": 'malformed HTTP status code "abc"',
    "onlyproto": 'malformed HTTP response "HTTP/1.1"',
    "empty": "unexpected EOF",
}


def serve(port, body, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        try:
            c.recv(4096)
            if body:
                c.sendall(body)
        except OSError:
            pass
        finally:
            c.close()
    s.close()


def cfg(inport):
    return {"log": {"loglevel": "debug", "access": "none", "error": ""},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": inport,
                          "protocol": "http", "settings": {}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def one_forward(inport, dst):
    """经 http 入站发一条 plain-http forward 请求，读回固定 503（或 200）。"""
    try:
        s = socket.create_connection(("127.0.0.1", inport), timeout=5)
        s.settimeout(3)
        s.sendall(f"GET http://127.0.0.1:{dst}/x HTTP/1.1\r\nHost: 127.0.0.1:{dst}\r\n\r\n".encode())
        got = b""
        try:
            while len(got) < 400:
                b = s.recv(400)
                if not b:
                    break
                got += b
        except OSError:
            pass
        s.close()
        return got
    except OSError as e:
        return f"ERR {e}".encode()


def run(which, ports):
    bp = OFFICIAL if which == "official" else RXRAY
    up, bads, inport = ports
    stop = threading.Event()
    threading.Thread(target=serve, args=(up, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", stop),
                     daemon=True).start()
    for kind, port in bads.items():
        threading.Thread(target=serve, args=(port, BAD[kind], stop), daemon=True).start()
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    json.dump(cfg(inport), open(f, "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", f], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))
    threading.Thread(target=pump, daemon=True).start()
    time.sleep(1.6)
    got = {}
    got["ok"] = one_forward(inport, up)
    for kind, port in bads.items():
        got[kind] = one_forward(inport, port)
    time.sleep(1.0)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    stop.set()
    return got, lines, up, bads


ID = re.compile(r"\[(\d+)\]")


def rows(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    up = free_port(22501)
    bad_ports = {}
    base = 22505
    for kind in BAD:
        bad_ports[kind] = free_port(base)
        base += 4
    inport = free_port(22525)
    ports = (up, bad_ports, inport)

    print("== rxray")
    got_r, lines_r, up, bads = run("rxray", ports)
    for line in lines_r:
        if any(k in line for k in ("proxy/http", "connection opened")):
            print("   ", line[:220])

    # 1. 成功链路：request 行与 freedom opened 行同 id
    req_ok = rows(lines_r, f"request to Method [GET] Host [127.0.0.1:{up}]")
    opened_ok = rows(lines_r, f"connection opened to tcp:127.0.0.1:{up}")
    check("rxray success request 行存在", len(req_ok) == 1, str(req_ok))
    check("rxray success opened 行存在", len(opened_ok) == 1, str(opened_ok))
    check("rxray success 两行同 id", req_ok and opened_ok and idof(req_ok[0]) == idof(opened_ok[0]),
          f"{idof(req_ok[0]) if req_ok else None} vs {idof(opened_ok[0]) if opened_ok else None}")
    check("rxray success 回 200", b"200 OK" in got_r["ok"], repr(got_r["ok"]))

    # 2. 四类坏响应：request 行、failed 行、opened 行三者同 id，错误文本与官方一致
    for kind, port in bads.items():
        req = rows(lines_r, f"request to Method [GET] Host [127.0.0.1:{port}]")
        bad = rows(lines_r, f"failed to read response from 127.0.0.1:{port}")
        op = rows(lines_r, f"connection opened to tcp:127.0.0.1:{port}")
        check(f"rxray {kind} request 行", len(req) == 1, str(req))
        check(f"rxray {kind} failed 行", len(bad) == 1, str(bad))
        check(f"rxray {kind} opened 行", len(op) == 1, str(op))
        if req and bad:
            check(f"rxray {kind} request/failed 同 id", idof(req[0]) == idof(bad[0]),
                  f"{idof(req[0])} vs {idof(bad[0])}")
        if req and op:
            check(f"rxray {kind} request/opened 同 id", idof(req[0]) == idof(op[0]),
                  f"{idof(req[0])} vs {idof(op[0])}")
        if bad:
            check(f"rxray {kind} 错误文本", EXPECT[kind] in bad[0], bad[0])
        check(f"rxray {kind} 回 503", b"503 Service Unavailable" in got_r[kind], repr(got_r[kind]))

    # 3. 不同请求的 id 互不相同
    ids = [idof(l) for l in lines_r if "request to Method" in l]
    check("rxray 5 条 request 行", len(ids) == 5, str(ids))
    check("rxray id 互不相同", len(set(ids)) == len(ids), str(ids))
    check("rxray id 全是数字且为 uint32",
          all(i and i.isdigit() and int(i) < 2 ** 32 for i in ids), str(ids))

    # 4. 官方对照：同样的 id 贯通语义
    print("== official")
    ports_o = (free_port(22531), {k: free_port(22535 + i * 4) for i, k in enumerate(BAD)}, free_port(22555))
    got_o, lines_o, up_o, bads_o = run("official", ports_o)
    req_o = rows(lines_o, "request to Method [GET] Host [127.0.0.1:%d]" % up_o)
    op_o = rows(lines_o, f"connection opened to tcp:127.0.0.1:{up_o}")
    check("official success 两行同 id", req_o and op_o and idof(req_o[0]) == idof(op_o[0]),
          f"{idof(req_o[0]) if req_o else None} vs {idof(op_o[0]) if op_o else None}")
    for kind, port in bads_o.items():
        req = rows(lines_o, f"request to Method [GET] Host [127.0.0.1:{port}]")
        bad = rows(lines_o, f"failed to read response from 127.0.0.1:{port}")
        check(f"official {kind} request/failed 同 id",
              req and bad and idof(req[0]) == idof(bad[0]),
              f"{idof(req[0]) if req else None} vs {idof(bad[0]) if bad else None}")

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
