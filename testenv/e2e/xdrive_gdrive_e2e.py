#!/usr/bin/env python3
"""`network: "xdrive"` + `service: "google-drive"` 端到端。

本地 python 服务同时冒充 OAuth token 端点与 Drive v3：
- `POST /token` 校验 `refresh_token`/`client_id`，返回 `access_token` + `expires_in`；
- `POST /drive/v3/files?fields=id` 建对象（小载荷走 `description` 里的 base64）；
- `POST /upload/drive/v3/files?uploadType=multipart` 解析 multipart/related；
- `GET /drive/v3/files/{id}?alt=media` / `?fields=description`、`DELETE`；
- `GET /drive/v3/files?q=…` 解析 `q` 里的 `name = '…'` 与 `name contains '…'`。

rxray 通过 `RXRAY_XDRIVE_TOKEN_URL` / `RXRAY_XDRIVE_FILES_URL` /
`RXRAY_XDRIVE_UPLOAD_URL` 把三个端点改指向本地，官方二进制没有等价开关，
所以这里只能跑 rxray↔rxray（官方基准由 `#33` 的 s3 用例覆盖同一套 `Storage` 抽象）。
"""

import base64
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
BULK = 32 * 1024
INLINE_LIMIT = 12000
CID = "client-id-1"
CSEC = "client-secret-1"
RTOK = "refresh-token-1"
FOLDER = "folder-root"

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


FILES = {}            # id -> {name, description, data}
ID_SEQ = [0]
TOKENS = ["tok-1"]
LOCK = threading.Lock()
API_PORT = free_port()


class Api(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _auth_ok(self):
        got = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        if got != TOKENS[0]:
            self._json({"error": "bad token"}, 401)
            return False
        return True

    # ---- token ----
    def do_POST_token(self):
        raw = self._body().decode()
        form = dict(urllib.parse.parse_qsl(raw))
        if form.get("client_id") != CID or form.get("refresh_token") != RTOK:
            self._json({"error": "invalid_grant"}, 400)
            return
        self._json({"access_token": TOKENS[0], "expires_in": 3600})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/token":
            return self.do_POST_token()
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))
        if path == "/drive/v3/files":
            if not self._auth_ok():
                return
            meta = json.loads(self._body() or b"{}")
            with LOCK:
                ID_SEQ[0] += 1
                fid = f"f{ID_SEQ[0]}"
                FILES[fid] = {"name": meta.get("name", ""),
                              "description": meta.get("description", ""),
                              "data": None}
            self._json({"id": fid})
            return
        if path == "/upload/drive/v3/files":
            if not self._auth_ok():
                return
            ctype = self.headers.get("Content-Type") or ""
            m = re.search(r"boundary=([^;]+)", ctype)
            raw = self._body()
            parts = raw.split(("--" + (m.group(1) if m else "")).encode())
            meta = json.loads(parts[1].split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0])
            data = parts[2].split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0]
            with LOCK:
                ID_SEQ[0] += 1
                fid = f"f{ID_SEQ[0]}"
                FILES[fid] = {"name": meta.get("name", ""), "description": "", "data": data}
            self._json({"id": fid, "name": meta.get("name", "")})
            return
        self._json({}, 404)

    # ---- list / read ----
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(parsed.query))
        if parsed.path == "/drive/v3/files":
            if not self._auth_ok():
                return
            cond = q.get("q", "")
            exact = re.findall(r"name = '((?:[^'\\]|\\.)*)'", cond)
            contains = re.findall(r"name contains '((?:[^'\\]|\\.)*)'", cond)
            items = []
            with LOCK:
                for fid, f in FILES.items():
                    n = f["name"]
                    if exact and any(n == e.replace("\\'", "'").replace("\\\\", "\\")
                                     for e in exact):
                        items.append({"id": fid, "name": n, "description": f["description"]})
                    elif contains and any(c.replace("\\'", "'").replace("\\\\", "\\") in n
                                          for c in contains):
                        items.append({"id": fid, "name": n, "description": f["description"]})
            self._json({"files": items})
            return
        m = re.match(r"^/drive/v3/files/([^/]+)$", parsed.path)
        if not m:
            self._json({}, 404)
            return
        if not self._auth_ok():
            return
        fid = urllib.parse.unquote(m.group(1))
        with LOCK:
            f = FILES.get(fid)
        if f is None:
            self._json({"error": {"code": 404}}, 404)
            return
        if "alt=media" in parsed.query:
            body = f["data"] or b""
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)
            return
        self._json({"description": f["description"]})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        m = re.match(r"^/drive/v3/files/([^/]+)$", parsed.path)
        if not m or not self._auth_ok():
            return
        fid = urllib.parse.unquote(m.group(1))
        with LOCK:
            if FILES.pop(fid, None) is None:
                self._json({"error": {"code": 404}}, 404)
                return
        self.send_response(204)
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


def endpoint_env():
    base = f"http://127.0.0.1:{API_PORT}"
    return {
        "RXRAY_XDRIVE_TOKEN_URL": base + "/token",
        "RXRAY_XDRIVE_FILES_URL": base + "/drive/v3/files",
        "RXRAY_XDRIVE_UPLOAD_URL": base + "/upload/drive/v3/files?uploadType=multipart&fields=id,name",
    }


def xdrive(dec_or_enc, key, folder, extra=None):
    obj = {
        "service": "google-drive",
        "remoteFolder": folder,
        "secrets": [CID, CSEC, RTOK],
    }
    obj.update(extra or {})
    return obj


def srv_cfg(dec, folder):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "vless",
            "port": 1,
            "listen": "127.0.0.1",
            "tag": "vin",
            "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": dec},
            "streamSettings": {"network": "xdrive",
                               "xdriveSettings": xdrive(None, None, folder)},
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
            "streamSettings": {"network": "xdrive",
                               "xdriveSettings": xdrive(None, None, folder)},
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
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=25)
    s.settimeout(25)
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
    out = subprocess.check_output([BIN, "vlessenc"],
                                  env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    text = out.decode()
    decs = re.findall(r'"decryption":\s*"([^"]+)"', text)
    encs = re.findall(r'"encryption":\s*"([^"]+)"', text)
    assert len(decs) == 2 and len(encs) == 2, text[:200]
    return decs[-1], encs[-1]


def _once(dec, enc, tag, payload):
    folder = FOLDER + "-" + re.sub(r"[^A-Za-z0-9]+", "-", tag)[:20]
    socks_port = free_port()
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET, **endpoint_env()}
    srv_log = open(f"/tmp/e2e-xdrive-gdrive-{tag}-srv.log", "w")
    cli_log = open(f"/tmp/e2e-xdrive-gdrive-{tag}-cli.log", "w")
    procs.append(subprocess.Popen([BIN, "run", "-c", write_cfg(srv_cfg(dec, folder))],
                                  env=env, stdout=srv_log, stderr=srv_log))
    time.sleep(0.5)
    procs.append(subprocess.Popen([BIN, "run", "-c", write_cfg(cli_cfg(enc, folder, socks_port))],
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
    with LOCK:
        nfiles = len(FILES)
    return got == b"echo:" + payload, f"len={len(got)} got={got[:40]!r} {err} files={nfiles}"


def run_case(name, dec, enc, payload):
    tag = re.sub(r"[^A-Za-z0-9]+", "-", name)[:40]
    cond, detail = _once(dec, enc, tag, payload)
    for i in range(2):
        if cond:
            break
        time.sleep(0.6)
        cond, detail = _once(dec, enc, f"{tag}-r{i}", payload)
        detail = "[retry] " + detail
    check(name, cond, detail)


def main():
    threading.Thread(target=tcp_echo, args=(ECHO_PORT,), daemon=True).start()
    api = ThreadingHTTPServer(("127.0.0.1", API_PORT), Api)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    dec, enc = vlessenc_pair()
    print(f"decryption={dec[:40]}... encryption={enc[:40]}... drive=:{API_PORT}")
    small = b"hello-xdrive-gdrive"
    mid = b"m" * (INLINE_LIMIT + 1)          # 刚过内联阈值，走 multipart
    bulk = bytes(range(256)) * (BULK // 256)
    try:
        run_case("[xdrive-gdrive-rxray-rxray] 小载荷回声（内联 description）", dec, enc, small)
        run_case("[xdrive-gdrive-rxray-rxray] 12001B 多段上传回声", dec, enc, mid)
        run_case("[xdrive-gdrive-rxray-rxray] 32KB 完整回声", dec, enc, bulk)
    finally:
        killall()
    print(f"{'OK' if fail == 0 else 'NG'} ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
