#!/usr/bin/env python3
"""批次 400：HTTP 入站 forward 的响应头改写。

官方 `proxy/http/server.go` 的 `responseDone`：先 `RemoveHopByHopHeaders`，`Content-Length >= 0`
时补 `Proxy-Connection: keep-alive` / `Connection: keep-alive` / `Keep-Alive: timeout=60`，
再由 `response.Write` 输出（`Content-Length` 在最前，其余按头名排序）。

26.11.9 实测四例（客户端 1.1 默认、客户端 `Connection: close`、目标 `Connection: close`、
客户端 HTTP/1.0）**输出完全相同**：

    HTTP/1.1 200 OK
    Content-Length: 2
    Connection: keep-alive
    Keep-Alive: timeout=60
    Proxy-Connection: keep-alive
    X-A: 1

rxray 原来原样透传目标的头（`Connection: keep-alive` 在前、无 `Keep-Alive` / `Proxy-Connection`）。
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
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

# E2E_PORTS: 19981-19984
IN = 19981
TGT = 19982  # 每例 +i，避免上一个 target 线程未释放端口


def serve(stop, conn_close, port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    srv.settimeout(0.2)
    body = (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
            + (b"Connection: close\r\n" if conn_close else b"Connection: keep-alive\r\n")
            + b"X-A: 1\r\nCache-Control: max-age=60\r\n\r\nhi")
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except (OSError, TimeoutError):
            if stop.is_set():
                break
            continue
        try:
            c.recv(4096)
            c.sendall(body)
            time.sleep(0.4)
        except OSError:
            pass
        c.close()
    srv.close()


def cfg(target):
    return {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": IN,
                          "protocol": "http", "settings": {}}],
            "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
            # target 端口只影响客户端请求的 absolute-form，入站本身不关心。
            "_target": target}


CASES = [
    ("client-1.1-default", False, b"HTTP/1.1\r\nHost: h\r\n\r\n"),
    ("client-conn-close", False, b"HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"),
    ("target-conn-close", True, b"HTTP/1.1\r\nHost: h\r\n\r\n"),
    ("client-1.0", False, b"HTTP/1.0\r\nHost: h\r\n\r\n"),
]

WANT = {
    "content-length": "2",
    "cache-control": "max-age=60",
    "connection": "keep-alive",
    "keep-alive": "timeout=60",
    "proxy-connection": "keep-alive",
    "x-a": "1",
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


def fetch(bin_path, conn_close, req, target):
    stop = threading.Event()
    threading.Thread(target=serve, args=(stop, conn_close, target), daemon=True).start()
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg(target), f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    time.sleep(1.4)
    buf = b""
    try:
        s = socket.create_connection(("127.0.0.1", IN), timeout=4)
        s.sendall(req)
        s.settimeout(3)
        while b"hi" not in buf:
            c = s.recv(4096)
            if not c:
                break
            buf += c
        s.close()
    except OSError as e:
        buf = b"ERR " + str(e).encode()
    time.sleep(0.4)
    p.terminate()
    try:
        p.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
    os.unlink(f.name)
    stop.set()
    time.sleep(0.6)
    return buf


def parse(buf):
    """返回 (status 行, [(name, value)], 正文)。"""
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    status = lines[0] if lines else ""
    hdrs = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs.append((k.strip(), v.strip()))
    return status, hdrs, body


def main():
    for i, (name, cc, tail) in enumerate(CASES):
        target = TGT + i
        req = b"GET http://127.0.0.1:%d/x " % target + tail
        a = fetch(OFFICIAL, cc, req, target)
        b = fetch(RXRAY, cc, req, target)
        sa, ha, ba = parse(a)
        sb, hb, bb = parse(b)
        check(f"{name} 状态行两侧相同", sa == sb == "HTTP/1.1 200 OK", f"off={sa} rx={sb}")
        check(f"{name} 官方头集合", dict((k.lower(), v) for k, v in ha) == WANT, f"got={ha}")
        check(f"{name} rxray 头集合", dict((k.lower(), v) for k, v in hb) == WANT, f"got={hb}")
        # 官方 `response.Write` 把 Content-Length 提到最前，其余顺序随 map 迭代（实测会变）。
        check(f"{name} Content-Length 在首个头", ha and ha[0][0].lower() == "content-length"
              and hb and hb[0][0].lower() == "content-length", f"off={ha[:2]} rx={hb[:2]}")
        check(f"{name} 正文两侧相同", ba == bb == b"hi", f"off={ba!r} rx={bb!r}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
