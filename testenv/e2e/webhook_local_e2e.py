#!/usr/bin/env python3
"""路由规则 `webhook` 端到端（`app/router/webhook.go`）。

链路：python socks 客户端 → rxray A（socks 入 + vless 出）→ 被测 B（vless 入,
routing 带 webhook）→ freedom。webhook 在选路命中规则时触发，与转发是否成功无关。

场景：
A. rxray：POST 到达，字段（network / destination / outboundTag / inboundTag / email）
   + 自定义 header 正确
B. rxray：`deduplication` 按 email 去重，重复请求只发一条
C. 官方 xray 同配置：同样发出 POST（行为基准）
D. rxray：Unix socket 形式的 url（`/path.sock:/alert`）
"""
import json
import os
import re
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import http.server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
EMAIL = "a@b"
TARGET = "wh.test"

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Collector:
    def __init__(self):
        self.items = []
        self.lock = threading.Lock()

    def add(self, path, headers, body):
        with self.lock:
            self.items.append((path, headers, body))

    def take(self):
        with self.lock:
            out = list(self.items)
            self.items.clear()
            return out


COLLECT = Collector()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        COLLECT.add(self.path, dict(self.headers), body)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class UnixHTTP:
    """Unix socket 上收 HTTP/1.1 POST，回 200。"""

    def __init__(self, path):
        self.path = path
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        self.srv.listen(8)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    return
                buf += d
            head, _, rest = buf.partition(b"\r\n\r\n")
            lines = head.decode("latin1").split("\r\n")
            path = lines[0].split(" ")[1]
            hdrs = {}
            for line in lines[1:]:
                k, _, v = line.partition(":")
                hdrs[k.strip()] = v.strip()
            n = int(hdrs.get("Content-Length") or 0)
            body = rest
            while len(body) < n:
                d = c.recv(4096)
                if not d:
                    break
                body += d
            COLLECT.add(path, hdrs, body)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        finally:
            c.close()


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def srv_cfg(vless_port, hook):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "vless", "port": vless_port, "listen": "127.0.0.1", "tag": "vin",
            "settings": {"clients": [{"id": UUID, "email": EMAIL}], "decryption": "none"},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"rules": [{
            "type": "field", "domain": [f"full:{TARGET}"],
            "outboundTag": "direct", "webhook": hook,
        }]},
    }


def cli_cfg(vless_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": socks_port, "listen": "127.0.0.1"}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "127.0.0.1", "port": vless_port,
            "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "none"}}],
    }


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def socks_get(socks_port, host, port):
    """socks5 CONNECT 到域名目标，然后再发一个 GET；失败也算（webhook 已在选路时触发）。"""
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=10)
    s.settimeout(8)
    try:
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        h = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"))
        try:
            s.recv(10)
        except OSError:
            pass
        try:
            s.sendall(b"GET / HTTP/1.1\r\nHost: " + h + b"\r\n\r\n")
            s.recv(1024)
        except OSError:
            pass
    except OSError:
        pass
    finally:
        s.close()


def run_case(name, srv_bin, hook, unix_path=None, rounds=1, expect=1):
    vless_port = free_port()
    socks_port = free_port()
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    srv_log = open(f"/tmp/e2e-webhook-{abs(hash(name))}-srv.log", "w")
    cli_log = open(f"/tmp/e2e-webhook-{abs(hash(name))}-cli.log", "w")
    procs.append(subprocess.Popen([srv_bin, "run", "-c", write_cfg(srv_cfg(vless_port, hook))],
                                  env=env, stdout=srv_log, stderr=srv_log))
    procs.append(subprocess.Popen([BIN, "run", "-c", write_cfg(cli_cfg(vless_port, socks_port))],
                                  env=env, stdout=cli_log, stderr=cli_log))
    up = timeout_up = wait_port(socks_port) and wait_port(vless_port)
    time.sleep(0.4)
    COLLECT.take()
    if up:
        for _ in range(rounds):
            socks_get(socks_port, TARGET, 80)
            time.sleep(0.15)
    got = []
    end = time.time() + 6
    while time.time() < end:
        got = COLLECT.take()
        if len(got) >= expect:
            break
        time.sleep(0.2)
    killall()
    return got, up


def main():
    http_port = free_port()
    httpd = http.server.HTTPServer(("127.0.0.1", http_port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    sock_path = os.path.join(tempfile.mkdtemp(prefix="wh-sock-"), "hook.sock")
    UnixHTTP(sock_path)

    hook_http = {
        "url": f"http://127.0.0.1:{http_port}/alert",
        "deduplication": 300,
        "headers": {"X-API-Key": "secret-1"},
    }
    hook_unix = {"url": f"{sock_path}:/alert", "headers": {"X-API-Key": "secret-2"}}

    try:
        print("== A. rxray：基本字段 ==")
        got, up = run_case("rxray-basic", BIN, hook_http, rounds=1)
        check("[webhook-rxray] 进程起得来", up)
        check("[webhook-rxray] 收到一条 POST", len(got) == 1, f"got={len(got)}")
        if got:
            path, headers, body = got[0]
            ev = json.loads(body)
            check("[webhook-rxray] 路径 /alert", path == "/alert", path)
            check("[webhook-rxray] Content-Type=application/json",
                  (headers.get("Content-Type") or "").startswith("application/json"), headers)
            check("[webhook-rxray] 自定义 header 透传", headers.get("X-API-Key") == "secret-1", headers)
            check("[webhook-rxray] network=tcp", ev.get("network") == "tcp", ev)
            check("[webhook-rxray] destination 带域名与端口",
                  ev.get("destination") == f"{TARGET}:80", ev.get("destination"))
            check("[webhook-rxray] outboundTag=direct", ev.get("outboundTag") == "direct", ev)
            check("[webhook-rxray] inboundTag=vin", ev.get("inboundTag") == "vin", ev)
            check("[webhook-rxray] email 取自用户", ev.get("email") == EMAIL, ev.get("email"))
            check("[webhook-rxray] null 字段保留", "routeTarget" in ev and ev["routeTarget"] is None, ev)
            check("[webhook-rxray] ts 是秒级整数",
                  isinstance(ev.get("ts"), int) and ev["ts"] > 1_700_000_000, ev.get("ts"))

        print("== B. rxray：deduplication 按 email 去重 ==")
        got, up = run_case("rxray-dedup", BIN, hook_http, rounds=3, expect=1)
        time.sleep(1.0)
        extra = COLLECT.take()
        check("[webhook-dedup] 三轮请求只发一条", len(got) + len(extra) == 1,
              f"got={len(got) + len(extra)}")

        print("== C. 官方 xray：同配置基准 ==")
        got, up = run_case("official-basic", OFFICIAL, {"url": f"http://127.0.0.1:{http_port}/alert",
                                                       "headers": {"X-API-Key": "secret-1"}}, rounds=1)
        check("[webhook-official] 官方也发出 POST", len(got) == 1, f"got={len(got)}")
        if got:
            ev = json.loads(got[0][2])
            check("[webhook-official] 字段一致（network/destination/outboundTag）",
                  (ev.get("network"), ev.get("destination"), ev.get("outboundTag"))
                  == ("tcp", f"{TARGET}:80", "direct"), ev)

        print("== D. rxray：Unix socket url ==")
        got, up = run_case("rxray-unix", BIN, hook_unix, unix_path=sock_path, rounds=1)
        check("[webhook-unix] 收到一条 POST", len(got) == 1, f"got={len(got)}")
        if got:
            path, headers, body = got[0]
            ev = json.loads(body)
            check("[webhook-unix] socket 内路径 /alert", path == "/alert", path)
            check("[webhook-unix] header 透传", headers.get("X-API-Key") == "secret-2", headers)
            check("[webhook-unix] destination 正确", ev.get("destination") == f"{TARGET}:80", ev)
    finally:
        killall()
    print(f"{'OK' if fail == 0 else 'NG'} ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())