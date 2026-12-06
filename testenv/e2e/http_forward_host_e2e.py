#!/usr/bin/env python3
"""批次 446：HTTP 入站 forward 请求行的 `Host [...]` 取 URL 的 authority。

官方 26.11.9 实测（Go `http.ReadRequest`）：绝对 URI（`GET http://h:p/x`）时
`req.Host = URL.Host`（含显式端口，忽略 Host 头）；origin-form（`GET /x`）才用 Host 头。
rxray 原来一律取 Host 头，绝对 URI 带端口时会打成 `Host [other.test]`。

# E2E_PORTS: 23731-23762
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
            c.sendall(body)
        except OSError:
            pass
        finally:
            c.close()
    s.close()


def cfg(inport):
    return {"log": {"loglevel": "debug", "access": "none"},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": inport,
                          "protocol": "http", "settings": {}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def send(inport, text):
    try:
        s = socket.create_connection(("127.0.0.1", inport), timeout=5)
        s.settimeout(2)
        s.sendall(text.encode())
        try:
            s.recv(200)
        except OSError:
            pass
        s.close()
    except OSError:
        pass


def run(which, up, inport):
    bp = OFFICIAL if which == "official" else RXRAY
    stop = threading.Event()
    threading.Thread(target=serve, args=(up, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi", stop),
                     daemon=True).start()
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
    # 1) 绝对 URI 带端口，Host 头故意写成别的域名
    send(inport, f"GET http://127.0.0.1:{up}/a HTTP/1.1\r\nHost: other.test\r\n\r\n")
    # 2) 绝对 URI 无端口（http 默认 80，127.0.0.1 上一般无人监听）
    send(inport, "GET http://127.0.0.1/b HTTP/1.1\r\nHost: other.test\r\n\r\n")
    # 3) CONNECT 的 Host 仍是 authority（不受 Host 头影响）
    send(inport, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: other.test\r\n\r\n")
    time.sleep(1.0)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    stop.set()
    time.sleep(0.5)
    return lines


def expect(lines, host, url):
    got = [l for l in lines if f"Host [{host}] with URL [{url}]" in l]
    return len(got) == 1


def main():
    up = free_port(23731)
    inport = free_port(23745)
    for which, name in (("rxray", "rxray"), ("official", "official")):
        my_up = up if which == "rxray" else free_port(23735)
        lines = run(which, my_up, inport if which == "rxray" else free_port(23755))
        for line in lines:
            if "request to Method" in line:
                print("   ", line[:200])
        check(f"{name} 绝对URI带端口取 URL.Host",
              expect(lines, f"127.0.0.1:{my_up}", f"http://127.0.0.1:{my_up}/a"), str(lines[-3:]))
        check(f"{name} 绝对URI无端口忽略 Host 头",
              expect(lines, "127.0.0.1", "http://127.0.0.1/b"), "")
        check(f"{name} CONNECT 取 authority",
              expect(lines, "127.0.0.1:1", "//127.0.0.1:1"), "")
        check(f"{name} 未把 Host 头当请求行 Host",
              not any("Host [other.test]" in l for l in lines), "")

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
