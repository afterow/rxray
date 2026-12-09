#!/usr/bin/env python3
"""`network: "xdrive"` + `service: "template"` 端到端（对象存储走 REST 模板）。

用一个本地 python HTTP 服务冒充网盘：PUT/GET/DELETE 落在内存字典里，LIST 返回
`{"items":[{"name":...}]}`。模板用 `auth.type: "static"` 让所有请求带
`X-Token: {secret0}`，顺带验证 `{folder}`/`{name}`/`{prefix}` 变量替换。

四组交叉（与 xdrive local 用例同构）：
A. rxray 服务端 + rxray 客户端（小载荷 + 32 KiB 多分片）
B. 官方服务端 + rxray 客户端
C. rxray 服务端 + 官方客户端
D. 官方 + 官方（基准）
"""

import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
BULK = 32 * 1024
TOKEN = "s3cr3t"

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
    port = s.getsockname()[1]
    s.close()
    return port


STORE = {}
STORE_LOCK = threading.Lock()
API_PORT = free_port()


class Api(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def handle_one_request(self):
        # 客户端抢跑断开时 python 会甩 ConnectionResetError 的栈，吞掉即可。
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _deny(self, why):
        self.send_response(403)
        self.send_header("Content-Length", "0")
        self.end_headers()
        print(f"  [api] 403 {self.command} {self.path} ({why})")

    def _allowed(self):
        if self.headers.get("X-Token") != TOKEN:
            self._deny("bad token")
            return False
        return True

    def _name(self):
        # /api/obj/<folder>/<name...>
        path = urlparse(self.path).path
        prefix = "/api/obj/"
        if not path.startswith(prefix):
            return None
        rest = path[len(prefix):]
        folder, _, name = rest.partition("/")
        return f"{folder}/{name}" if name else None

    def do_PUT(self):
        if not self._allowed():
            return
        key = self._name()
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with STORE_LOCK:
            STORE[key] = body
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if not self._allowed():
            return
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/list/"):
            folder = parsed.path[len("/api/list/"):]
            prefix = (parse_qs(parsed.query).get("prefix") or [""])[0]
            # 官方约定：list 服务返回的名字是**相对 `{prefix}`** 的（local 后端同理，
            # 只给一层子项名）。这样调用方才能拼 `sessions/<name>`。
            with STORE_LOCK:
                names = [
                    n[len(prefix):].lstrip("/")
                    for n in (
                        k[len(folder) + 1:]
                        for k in STORE
                        if k.startswith(folder + "/") and k[len(folder) + 1:].startswith(prefix)
                    )
                ]
            payload = json.dumps({"items": [{"name": n} for n in sorted(names)]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        key = self._name()
        with STORE_LOCK:
            body = STORE.get(key)
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        if not self._allowed():
            return
        key = self._name()
        with STORE_LOCK:
            STORE.pop(key, None)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


ECHO_PORT = free_port()


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(20)

    def loop():
        while True:
            c, _ = srv.accept()

            def h(c=c):
                # 前缀只发一次：xdrive 按分片投递，同一路数据可能分多次 write 到达，
                # 每段都加前缀会让「完整回声」的长度随分片数变化（CI 上就多出 10 字节）。
                try:
                    first = True
                    while True:
                        d = c.recv(65536)
                        if not d:
                            break
                        c.sendall((b"echo:" if first else b"") + d)
                        first = False
                except OSError:
                    pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def template_obj(folder):
    base = f"http://127.0.0.1:{API_PORT}"
    return {
        "auth": {"type": "static", "header": {"X-Token": "{secret0}"}},
        "put": {"method": "PUT", "url": base + "/api/obj/{folder}/{name}"},
        "get": {"method": "GET", "url": base + "/api/obj/{folder}/{name}"},
        "delete": {"method": "DELETE", "url": base + "/api/obj/{folder}/{name}"},
        "list": {
            "method": "GET",
            "url": base + "/api/list/{folder}?prefix={prefix}",
            "namesRegex": "\"name\":\\s*\"([^\"]+)\"",
        },
    }


def srv_cfg(dec, folder):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "vless",
            "port": 1,
            "listen": "127.0.0.1",
            "tag": "vin",
            "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": dec},
            "streamSettings": {
                "network": "xdrive",
                "xdriveSettings": {
                    "service": "template",
                    "remoteFolder": folder,
                    "secrets": [TOKEN],
                    "template": template_obj(folder),
                },
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def cli_cfg(enc, folder, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": socks_port, "listen": "127.0.0.1"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 1,
                                    "users": [{"id": UUID, "encryption": enc}]}]},
            "mux": {"enabled": True, "concurrency": 8},
            "streamSettings": {
                "network": "xdrive",
                "xdriveSettings": {
                    "service": "template",
                    "remoteFolder": folder,
                    "secrets": [TOKEN],
                    "template": template_obj(folder),
                },
            },
        }],
    }


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def socks_trial(socks_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=20)
    s.settimeout(20)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks greeting"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                  + ECHO_PORT.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 10 or rep[1] != 0:
            return b"", f"socks connect {rep!r}"
        s.sendall(payload)
        got = b""
        while len(got) < len(payload) + 5:
            d = s.recv(65536)
            if not d:
                break
            got += d
        return got, ""
    except OSError as e:
        return b"", f"recv {e}"
    finally:
        s.close()


def vlessenc_pair():
    out = subprocess.check_output([OFFICIAL, "vlessenc"],
                                  env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    text = out.decode()
    decs = re.findall(r'"decryption":\s*"([^"]+)"', text)
    encs = re.findall(r'"encryption":\s*"([^"]+)"', text)
    assert len(decs) == 2 and len(encs) == 2, text[:200]
    return decs[-1], encs[-1]


def _once(dec, enc, srv_bin, cli_bin, tag, payload):
    folder = "pt-" + re.sub(r"[^A-Za-z0-9]+", "-", tag)[:24]
    socks_port = free_port()
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    srv_log = open(f"/tmp/e2e-xdrive-template-{tag}-srv.log", "w")
    cli_log = open(f"/tmp/e2e-xdrive-template-{tag}-cli.log", "w")
    procs.append(subprocess.Popen([srv_bin, "run", "-c", write_cfg(srv_cfg(dec, folder))],
                                  env=env, stdout=srv_log, stderr=srv_log))
    time.sleep(0.5)
    procs.append(subprocess.Popen([cli_bin, "run", "-c", write_cfg(cli_cfg(enc, folder, socks_port))],
                                  env=env, stdout=cli_log, stderr=cli_log))
    up = all(p.poll() is None for p in procs) and wait_port(socks_port)
    got, err = (b"", "port not up")
    if up:
        got, err = socks_trial(socks_port, payload)
        for _ in range(60):
            if got:
                break
            time.sleep(0.2)
            got, err = socks_trial(socks_port, payload)
    killall()
    return got == b"echo:" + payload, f"len={len(got)} got={got[:40]!r} {err}"


def run_case(name, dec, enc, srv_bin, cli_bin, payload):
    tag = re.sub(r"[^A-Za-z0-9]+", "-", name)[:40]
    cond, detail = _once(dec, enc, srv_bin, cli_bin, tag, payload)
    for i in range(2):
        if cond:
            break
        time.sleep(0.6)
        cond, detail = _once(dec, enc, srv_bin, cli_bin, f"{tag}-r{i}", payload)
        detail = "[retry] " + detail
    check(name, cond, detail)


def main():
    threading.Thread(target=tcp_echo, args=(ECHO_PORT,), daemon=True).start()
    api = ThreadingHTTPServer(("127.0.0.1", API_PORT), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    dec, enc = vlessenc_pair()
    print(f"decryption={dec[:40]}... encryption={enc[:40]}... api=:{API_PORT}")
    small = b"hello-xdrive-template"
    bulk = bytes(range(256)) * (BULK // 256)
    try:
        print("== A. rxray 服务端 + rxray 客户端 ==")
        run_case("[xdrive-template-rxray-rxray] 小载荷回声", dec, enc, BIN, BIN, small)
        run_case("[xdrive-template-rxray-rxray] 32KB 完整回声", dec, enc, BIN, BIN, bulk)
        print("== B. 官方服务端 + rxray 客户端 ==")
        run_case("[xdrive-template-official-rxray] 小载荷回声", dec, enc, OFFICIAL, BIN, small)
        print("== C. rxray 服务端 + 官方客户端 ==")
        run_case("[xdrive-template-rxray-official] 小载荷回声", dec, enc, BIN, OFFICIAL, small)
        print("== D. 官方 + 官方（基准）==")
        run_case("[xdrive-template-official-official] 小载荷回声", dec, enc, OFFICIAL, OFFICIAL, small)
    finally:
        killall()
    print(f"{'OK' if fail == 0 else 'NG'} ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
