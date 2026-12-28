#!/usr/bin/env python3
"""9-98 realm 与其它 udp 层嵌套的运行期复测（KNOWN-DIFF #41③ 的数据面证据）。

拓扑（全在 127.0.0.1 回环，没有真实 NAT，用 mock 冒充 STUN + 信令）：

  rxray socks --hysteria(QUIC)--> rxray hysteria 入站 --> echo

两端 `finalmask.udp` 链都是 `[realm, salamander]`（**realm 在最外层**，即批次 78 放开的
新形态）：realm 的 STUN 探洞包会先过 salamander 再出门，所以这里的 STUN mock 必须能按
salamander 的 psk 解包/回包；信令用 `realm+http://` 明文表单，省掉 TLS。

断言：
  1. 链序一致（realm 外层 + salamander 内层）时，realm 打洞成功、隧道回显正确；
  2. 负控：两端链路序相反（[salamander, realm] vs [realm, salamander]）时链路不通，
     证明第 1 条不是“根本没走 crypto 就直接通”。
"""

import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"
AUTH = "hysecret"
PSK = b"psk-salamander-33"
REALM_ID = "rid1"
REALM_TOKEN = "rtok"

STUN_PORT = 12456
SIGNAL_PORT = 12457
HY_PORT = 12458
ECHO_PORT = 12459
SOCKS_PORT = 12460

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


# ---------------------------------------------------------------- salamander
def sal_key(salt):
    return hashlib.blake2b(PSK + salt, digest_size=32).digest()


def sal_encode(data):
    salt = os.urandom(8)
    key = sal_key(salt)
    body = bytes(b ^ key[i % 32] for i, b in enumerate(data))
    return salt + body


def sal_decode(data):
    if len(data) <= 8:
        return b""
    salt = data[:8]
    key = sal_key(salt)
    return bytes(b ^ key[i % 32] for i, b in enumerate(data[8:]))


# ---------------------------------------------------------------- mock STUN
class StunMock:
    """只做 Binding Request → Binding Success（MAPPED-ADDRESS = 观察到的源地址）。

    `masked=True` 时按 salamander 解包/回包（链里 realm 在外层时必须开）。
    """

    def __init__(self, port, masked):
        self.masked = masked
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.hits = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                pkt, peer = self.sock.recvfrom(65535)
            except OSError:
                return
            if self.masked:
                pkt = sal_decode(pkt)
            if len(pkt) < 20 or pkt[:2] != b"\x00\x01":
                continue
            self.hits += 1
            txid = pkt[8:20]
            attr = b"\x00\x01" + (8).to_bytes(2, "big") + b"\x00\x01" + \
                peer[1].to_bytes(2, "big") + socket.inet_aton(peer[0])
            resp = b"\x01\x01" + len(attr).to_bytes(2, "big") + b"\x21\x12\xa4\x42" + txid + attr
            if self.masked:
                resp = sal_encode(resp)
            try:
                self.sock.sendto(resp, peer)
            except OSError:
                return


# ------------------------------------------------------------ mock signaling
class SigState:
    def __init__(self):
        self.lock = threading.Condition()
        self.registers = 0
        self.server_addrs = []
        self.events = []  # 给服务端 SSE 的事件
        self.clients = 0


def make_sig_handler(state):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        DBG = os.environ.get("REALM_DBG")

        def _log(self, msg):
            if self.DBG:
                print(f"  [sig] {msg}", flush=True)

        def _body(self):
            n = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                return json.loads(raw) if raw else {}
            except Exception:
                return {}

        def _json(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            path = self.path.split("?")[0]
            body = self._body()
            self._log(f"POST {path} body={str(body)[:160]}")
            if path == f"/v1/{REALM_ID}/connect":
                with state.lock:
                    state.clients += 1
                    ev = {
                        "addresses": body.get("addresses", []),
                        "nonce": body.get("nonce", ""),
                        "obfs": body.get("obfs", ""),
                    }
                    state.events.append(ev)
                    state.lock.notify_all()
                    addrs = list(state.server_addrs)
                self._json(200, {"addresses": addrs})
                return
            if path.startswith(f"/v1/{REALM_ID}/connects/"):
                self.send_response(204)
                self.send_header("content-length", "0")
                self.end_headers()
                return
            if path == f"/v1/{REALM_ID}/heartbeat":
                self._json(200, {"ttl": 30})
                return
            if path == f"/v1/{REALM_ID}":
                with state.lock:
                    state.registers += 1
                    state.server_addrs = list(body.get("addresses", []))
                    sid = f"s{state.registers}"
                self._json(200, {"session_id": sid, "ttl": 30})
                return
            self._json(404, {"error": "not found"})

        def do_DELETE(self):
            self.send_response(204)
            self.send_header("content-length", "0")
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?")[0]
            self._log(f"GET {path}")
            if not path.endswith("/events"):
                self._json(404, {"error": "not found"})
                return
            self.send_response(200)
            # 不能带 `transfer-encoding: chunked`：rxray 的 SSE 侧直接按行读 body，
            # 不做 chunked 解帧。这里用「无 length + 不关连接」的流式写法，正好对上。
            self.send_header("content-type", "text/event-stream")
            self.send_header("cache-control", "no-cache")
            self.end_headers()
            sent = 0
            while True:
                with state.lock:
                    self._log("SSE waiting")
                    while len(state.events) <= sent:
                        if not state.lock.wait(timeout=30):
                            return
                    ev = state.events[sent]
                    sent += 1
                self._log(f"SSE send {str(ev)[:120]}")
                # 官方 SSE 只认 `event: punch` 的事件，缺这一行会被静默丢弃。
                chunk = f"event: punch\ndata: {json.dumps(ev)}\n\n".encode()
                try:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except OSError:
                    return

    return H


# ---------------------------------------------------------------- utilities
def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def realm_mask():
    return {
        "type": "realm",
        "settings": {
            "url": f"realm+http://{REALM_TOKEN}@127.0.0.1:{SIGNAL_PORT}/{REALM_ID}",
            "stunServers": [f"127.0.0.1:{STUN_PORT}"],
        },
    }


def sand_mask():
    return {"type": "salamander", "settings": {"password": PSK.decode()}}


def server_cfg(chain, port):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "hy-in", "protocol": "hysteria", "listen": "127.0.0.1", "port": port,
            "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "hysteriaSettings": {"version": 2, "auth": AUTH},
                "finalmask": {"udp": chain},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(chain, port, socks_port):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": socks_port, "settings": {"udp": True}}],
        "outbounds": [{
            "tag": "hy-out", "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": port},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": AUTH},
                "finalmask": {"udp": chain},
            },
        }],
    }


def echo_server(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(10)

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def socks_connect(socks_port, host, port, timeout=8):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def wait_tcp(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def kill(proc):
    if not proc or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_case(label, cli_chain, srv_chain, masked, expect_ok, echo=ECHO_PORT):
    hy = HY_PORT
    socks = SOCKS_PORT
    state = SigState()
    httpd = ThreadingHTTPServer(("127.0.0.1", SIGNAL_PORT), make_sig_handler(state))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    stun = StunMock(STUN_PORT, masked)
    logs = {}
    srv = subprocess.Popen([BIN, "-c", write_cfg(server_cfg(srv_chain, hy))],
                           stdout=open(f"testenv/logs/realm-{label}-srv.log", "w"),
                           stderr=subprocess.STDOUT)
    try:
        deadline = time.time() + 25
        while time.time() < deadline and state.registers == 0:
            time.sleep(0.2)
        check(f"[{label}] 服务端已 register（STUN hits={stun.hits}）", state.registers >= 1)
        cli = subprocess.Popen([BIN, "-c", write_cfg(client_cfg(cli_chain, hy, socks))],
                               stdout=open(f"testenv/logs/realm-{label}-cli.log", "w"),
                               stderr=subprocess.STDOUT)
        try:
            wait_tcp(socks, timeout=20)
            # 客户端新形态是「打洞后才建 RealmSocket」，hysteria 握手要等打洞完成。
            got = None
            err = ""
            deadline = time.time() + 25
            while time.time() < deadline and got is None:
                try:
                    s = socks_connect(socks, "127.0.0.1", echo, timeout=10)
                    s.sendall(b"realm-nest-ok")
                    got = s.recv(4096)
                    s.close()
                except Exception as e:  # noqa: BLE001 - 探测期任何失败都只重试
                    err = repr(e)
                    time.sleep(1)
            if expect_ok:
                check(f"[{label}] 隧道回显正确", got == b"realm-nest-ok", f"got={got!r} err={err}")
            else:
                check(f"[{label}] 链序相反时不通（负控）", got is None, f"got={got!r}")
        finally:
            kill(cli)
    finally:
        kill(srv)
        httpd.shutdown()
        httpd.server_close()
        stun.sock.close()
    # 把两端日志里的关键行抓出来，失败时方便定位（REALM_DBG 只影响信令 mock 的打印）
    for name in ("srv", "cli"):
        path = f"testenv/logs/realm-{label}-{name}.log"
        for line in open(path, errors="ignore"):
            if "[realm]" in line or "finalmask realm" in line:
                logs.setdefault(name, []).append(line.strip())
    return logs


def main():
    if not os.path.exists(os.path.join(ROOT, "logs")):
        os.makedirs(os.path.join(ROOT, "logs"))
    # echo 只起一次：listener 关闭时若还有线程卡在 accept，fd 不会真正释放。
    echo_server(ECHO_PORT)
    # 1) 两端同链序：realm 在最外层（批次 78 新放开的形态）。
    logs = run_case("nested", [realm_mask(), sand_mask()], [realm_mask(), sand_mask()],
                    masked=True, expect_ok=True)
    for name, lines in logs.items():
        print(f"  --- {name} realm 日志 ---")
        for line in lines[:6]:
            print(f"    {line}")
    # 2) 对照组：realm 在最内层（[salamander, realm]），STUN 走裸 UDP，mock 不需要解包。
    run_case("innermost", [sand_mask(), realm_mask()], [sand_mask(), realm_mask()],
             masked=False, expect_ok=True)
    # 3) 负控：两端链序相反，编解码对不上。
    run_case("mismatch", [sand_mask(), realm_mask()], [realm_mask(), sand_mask()],
             masked=True, expect_ok=False)

    print(f"\n结果: {ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
