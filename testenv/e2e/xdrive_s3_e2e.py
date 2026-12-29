#!/usr/bin/env python3
"""`network: "xdrive"` + `service: "s3"` 端到端（对象存储走 S3 兼容接口）。

用一个本地 python 服务冒充 S3（path-style，bucket 固定），并且**真的校验 SigV4**：
服务端按收到的 method / 原始 path / 原始 query / SignedHeaders 重算签名，签名不对
直接 403 `SignatureDoesNotMatch`。这样这个用例才有意义——只冒充存储、不验签的话，
签名拼错也能“跑通”。

四组交叉（与 xdrive local/template 用例同构）：
A. rxray 服务端 + rxray 客户端（小载荷 + 32 KiB 多分片）
B. 官方服务端 + rxray 客户端
C. rxray 服务端 + 官方客户端
D. 官方 + 官方（基准）

客户端出站的 address/port 要指向 S3 端点：官方 xdrive 客户端会把存储 HTTP 请求
打到出站目标（streamSettings.Destination）上，只有目标就是端点时两者才一致。
"""

import hashlib
import hmac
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
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
BULK = 32 * 1024
AK = "AKIAEXAMPLEKEY"
SK = "secretsecretsecretsecretsecret"
REGION = "us-east-1"
BUCKET = "b30bucket"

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


def _hmac(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def _uri_escape(s, keep_slash=True):
    return urllib.parse.quote(s, safe="/-_.~" if keep_slash else "-_.~")


class Api(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    # ---- SigV4 校验 ------------------------------------------------------
    def _deny(self, why, code="SignatureDoesNotMatch"):
        body = (f"<Error><Code>{code}</Code><Message>{escape(why)}</Message></Error>").encode()
        self.send_response(403)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(f"  [s3] 403 {self.command} {self.path} ({why})")

    def _verify(self):
        auth = self.headers.get("Authorization") or ""
        m = re.match(
            r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, "
            r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$", auth)
        if not m:
            self._deny("bad authorization header")
            return False
        key_id, date, region, signed, signature = m.groups()
        if key_id != AK or region != REGION:
            self._deny(f"unexpected scope {key_id}/{region}")
            return False
        raw_path, _, raw_query = self.path.partition("?")
        # 客户端签名用的是它自己发出的 path/query；python 里 `self.path` 就是原样。
        names = signed.split(";")
        canon_headers = ""
        for n in names:
            if n == "host":
                v = self.headers.get("Host") or ""
            elif n == "content-type":
                v = self.headers.get("Content-Type") or ""
            else:
                v = self.headers.get(n) or ""
            canon_headers += f"{n}:{' '.join(v.split())}\n"
        payload_hash = self.headers.get("x-amz-content-sha256") or ""
        canon = f"{self.command}\n{raw_path}\n{raw_query}\n{canon_headers}\n{signed}\n{payload_hash}"
        amz_date = self.headers.get("x-amz-date") or ""
        to_sign = (f"AWS4-HMAC-SHA256\n{amz_date}\n{date}/{region}/s3/aws4_request\n"
                   + hashlib.sha256(canon.encode()).hexdigest())
        k = _hmac(_hmac(_hmac(_hmac(("AWS4" + SK).encode(), date), region), "s3"), "aws4_request")
        want = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        if want != signature:
            self._deny("signature mismatch")
            return False
        return True

    def _key(self):
        path = urllib.parse.urlparse(self.path).path
        prefix = f"/{BUCKET}/"
        if not path.startswith(prefix):
            return None
        return urllib.parse.unquote(path[len(prefix):])

    def _reply(self, code, body=b"", ctype="application/xml"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _not_found(self):
        self._reply(404, b"<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>")

    def do_PUT(self):
        if not self._verify():
            return
        key = self._key()
        if key is None:
            self._deny("bad path", "InvalidRequest")
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with STORE_LOCK:
            STORE[key] = body
        self._reply(200)

    def do_GET(self):
        if not self._verify():
            return
        key = self._key()
        if key is None:
            self._deny("bad path", "InvalidRequest")
            return
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if (q.get("list-type") or [""])[0] == "2":
            self._list(q)
            return
        with STORE_LOCK:
            body = STORE.get(key)
        if body is None:
            self._not_found()
            return
        self._reply(200, body, "application/octet-stream")

    def _list(self, q):
        prefix = (q.get("prefix") or [""])[0]
        delim = (q.get("delimiter") or [""])[0]
        with STORE_LOCK:
            keys = sorted(k for k in STORE if k.startswith(prefix))
        contents, commons = [], []
        for k in keys:
            rest = k[len(prefix):]
            if delim and delim in rest:
                cp = prefix + rest.split(delim)[0] + delim
                if cp not in commons:
                    commons.append(cp)
            else:
                contents.append(k)
        items = "".join(
            f"<Contents><Key>{escape(k)}</Key><Size>{len(STORE[k])}</Size>"
            f"<LastModified>2026-01-01T00:00:00Z</LastModified>"
            f"<ETag>\"x\"</ETag></Contents>" for k in contents)
        cps = "".join(f"<CommonPrefixes><Prefix>{escape(p)}</Prefix></CommonPrefixes>"
                      for p in commons)
        body = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                f"<ListBucketResult><Name>{BUCKET}</Name><Prefix>{escape(prefix)}</Prefix>"
                f"<KeyCount>{len(contents) + len(commons)}</KeyCount><MaxKeys>1000</MaxKeys>"
                f"<IsTruncated>false</IsTruncated>{items}{cps}</ListBucketResult>").encode()
        self._reply(200, body)

    def do_DELETE(self):
        if not self._verify():
            return
        key = self._key()
        if key is None:
            self._deny("bad path", "InvalidRequest")
            return
        with STORE_LOCK:
            existed = STORE.pop(key, None) is not None
        if not existed:
            self._not_found()
            return
        self._reply(204)

    def do_HEAD(self):
        if not self._verify():
            return
        key = self._key()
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


def s3_obj():
    return {
        "endpoint": f"http://127.0.0.1:{API_PORT}",
        "region": REGION,
        "bucket": BUCKET,
        "pathStyle": True,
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
                    "service": "s3",
                    "remoteFolder": folder,
                    "secrets": [AK, SK],
                    "s3": s3_obj(),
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
            "settings": {
    "address": "127.0.0.1",
    "port": API_PORT,
    "id": UUID,
    "encryption": enc,
    "multiplex": {"maxInnerConns": 8}
},
            "streamSettings": {
                "network": "xdrive",
                "xdriveSettings": {
                    "service": "s3",
                    "remoteFolder": folder,
                    "secrets": [AK, SK],
                    "s3": s3_obj(),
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
    folder = "s3-" + re.sub(r"[^A-Za-z0-9]+", "-", tag)[:24]
    socks_port = free_port()
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    srv_log = open(f"/tmp/e2e-xdrive-s3-{tag}-srv.log", "w")
    cli_log = open(f"/tmp/e2e-xdrive-s3-{tag}-cli.log", "w")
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
    print(f"decryption={dec[:40]}... encryption={enc[:40]}... s3=:{API_PORT}/{BUCKET}")
    small = b"hello-xdrive-s3"
    bulk = bytes(range(256)) * (BULK // 256)
    try:
        print("== A. rxray 服务端 + rxray 客户端 ==")
        run_case("[xdrive-s3-rxray-rxray] 小载荷回声", dec, enc, BIN, BIN, small)
        run_case("[xdrive-s3-rxray-rxray] 32KB 完整回声", dec, enc, BIN, BIN, bulk)
        print("== B. 官方服务端 + rxray 客户端 ==")
        run_case("[xdrive-s3-official-rxray] 小载荷回声", dec, enc, OFFICIAL, BIN, small)
        print("== C. rxray 服务端 + 官方客户端 ==")
        run_case("[xdrive-s3-rxray-official] 小载荷回声", dec, enc, BIN, OFFICIAL, small)
        print("== D. 官方 + 官方（基准）==")
        run_case("[xdrive-s3-official-official] 小载荷回声", dec, enc, OFFICIAL, OFFICIAL, small)
    finally:
        killall()
    print(f"{'OK' if fail == 0 else 'NG'} ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
