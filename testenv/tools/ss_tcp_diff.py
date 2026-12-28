#!/usr/bin/env python3
"""shadowsocks 传统 AEAD TCP 数据面对拍（官方 vs rxray）。

python 侧实现一个最小 ss 客户端，直接对 ss 入站的 TCP 侧发流，比较回包明文：

- 上行：`salt(klen) || chunk*`，chunk = `AEAD(subkey, nonce=计数器, len(2, 大端) || 载荷)`
- 下行：服务端另起一套 `salt(klen) || chunk*`（同样的计数器从 0 开始）
- `subkey = HKDF-SHA1(EVP_BytesToKey(MD5)(password), salt, "ss-subkey", klen)`
- 首个 chunk 的明文以地址头（类型|地址|端口大端）开头

用法：
  python3 testenv/tools/ss_tcp_diff.py [--rxray target/debug/rxray] [-k 过滤]
"""
import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

PASSWORD = "ss-pass-123"
KEY_LEN = {"aes-256-gcm": 32, "aes-128-gcm": 16, "chacha20-ietf-poly1305": 32}
MAX_CHUNK = 0x3FFF


class TcpEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            while True:
                data = c.recv(8192)
                if not data:
                    break
                c.sendall(b"echo:" + data)
        except OSError:
            pass
        finally:
            c.close()


def evp_bytes_to_key(password: bytes, n: int) -> bytes:
    out = b""
    prev = b""
    while len(out) < n:
        prev = hashlib.md5(prev + password).digest()
        out += prev
    return out[:n]


def hkdf_sha1(ikm: bytes, salt: bytes, info: bytes, n: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha1).digest()
    out = b""
    t = b""
    i = 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha1).digest()
        out += t
        i += 1
    return out[:n]


def aead(method: str, key: bytes):
    return AESGCM(key) if method.startswith("aes") else ChaCha20Poly1305(key)


def nonce_of(counter: int) -> bytes:
    """计数器是小端 96 位，实际只会用到低 2 字节。"""
    return counter.to_bytes(12, "little")


def addr_header(host: str, port: int) -> bytes:
    if host.replace(".", "").isdigit():
        return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    return b"\x03" + bytes([len(host)]) + host.encode() + struct.pack("!H", port)


def split_addr(d: bytes):
    atyp = d[0]
    i = 1
    if atyp == 1:
        host = socket.inet_ntoa(d[i:i + 4])
        i += 4
    elif atyp == 3:
        n = d[i]
        host = d[i + 1:i + 1 + n].decode(errors="replace")
        i += 1 + n
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, d[i:i + 16])
        i += 16
    else:
        return None
    port = struct.unpack("!H", d[i:i + 2])[0]
    i += 2
    return atyp, host, port, d[i:]


class Client:
    """最小 ss（传统 AEAD）TCP 客户端：写侧分块加密，读侧按 chunk 解。"""

    def __init__(self, port, method, password=PASSWORD, split=False):
        self.method = method
        self.split = split
        self.klen = KEY_LEN[method]
        self.key = evp_bytes_to_key(password.encode(), self.klen)
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.salt = os.urandom(self.klen)
        self.wsub = hkdf_sha1(self.key, self.salt, b"ss-subkey", self.klen)
        self.wctr = 0
        self.buf = b""
        self.rsub = None
        self.rctr = 0

    def send_plain(self, data: bytes):
        """每块拆成「长度帧」和「载荷帧」两次 AEAD，各占一个 nonce。"""
        for off in range(0, len(data), MAX_CHUNK):
            chunk = data[off:off + MAX_CHUNK]
            len_ct = aead(self.method, self.wsub).encrypt(
                nonce_of(self.wctr), struct.pack("!H", len(chunk)), None)
            self.wctr += 1
            pay_ct = aead(self.method, self.wsub).encrypt(
                nonce_of(self.wctr), chunk, None)
            self.wctr += 1
            if self.split:
                # 长度帧与载荷帧分两次 TCP 写（官方客户端常这样分片）。
                self.sock.sendall(len_ct)
                time.sleep(0.02)
                self.sock.sendall(pay_ct)
            else:
                self.sock.sendall(len_ct + pay_ct)

    def start(self, host, port):
        self.sock.sendall(self.salt)
        self.send_plain(addr_header(host, port))

    def _fill(self, n, deadline):
        while len(self.buf) < n:
            self.sock.settimeout(max(0.05, deadline - time.time()))
            try:
                b = self.sock.recv(65536)
            except (socket.timeout, OSError):
                return False
            if not b:
                return False
            self.buf += b
        return True

    def recv_plain(self, timeout=2.0):
        """解出下一条明文；超时返回 None。"""
        deadline = time.time() + timeout
        if self.rsub is None:
            if not self._fill(self.klen, deadline):
                return None
            salt, self.buf = self.buf[:self.klen], self.buf[self.klen:]
            self.rsub = hkdf_sha1(self.key, salt, b"ss-subkey", self.klen)
        if not self._fill(2 + 16, deadline):
            return None
        len_ct, self.buf = self.buf[:2 + 16], self.buf[2 + 16:]
        try:
            ln = struct.unpack("!H", aead(self.method, self.rsub).decrypt(
                nonce_of(self.rctr), len_ct, None))[0]
        except Exception:  # noqa: BLE001
            return None
        self.rctr += 1
        if not self._fill(ln + 16, deadline):
            return None
        pay_ct, self.buf = self.buf[:ln + 16], self.buf[ln + 16:]
        try:
            out = aead(self.method, self.rsub).decrypt(
                nonce_of(self.rctr), pay_ct, None)
        except Exception:  # noqa: BLE001
            return None
        self.rctr += 1
        return out

    def read_all(self, timeout=1.5):
        got = b""
        deadline = time.time() + timeout
        while True:
            piece = self.recv_plain(max(0.05, deadline - time.time()))
            if piece is None:
                return got
            got += piece


def free_tcp_port(start=28000, span=400):
    for p in range(start, start + span):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def settings_of(case, method):
    """单口令形态 `settings.password`；多用户形态 `settings.clients`（各自带 email）。"""
    if case.get("clients"):
        return {
            "method": method,
            "clients": [
                {"password": pw, "email": em} for pw, em in case["clients"]
            ],
            "network": "tcp",
        }
    return {
        "method": method,
        "password": case.get("server_password", PASSWORD),
        "network": "tcp",
    }


def freedom_settings(case):
    if case.get("default_block"):
        return {}
    return {
        "finalRules": [
            {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8", "::1/128"]}
        ]
    }


def run(binary, case, backend):
    tmp = tempfile.mkdtemp(prefix="sstcp.")
    port = free_tcp_port()
    method = case["method"]
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": settings_of(case, method),
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": freedom_settings(case)}],
    }
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    p = subprocess.Popen(
        [binary, "run", "-c", path],
        cwd=tmp,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    res = {"up": False}
    deadline = time.time() + 8.0
    while time.time() < deadline:
        try:
            c = Client(port, method, case.get("client_password", PASSWORD))
        except OSError:
            time.sleep(0.2)
            continue
        c.start("127.0.0.1", backend.port)
        c.send_plain(b"probe")
        if c.read_all(0.5):
            res["up"] = True
            break
        c.sock.close()
        time.sleep(0.2)
    if res["up"]:
        try:
            res.update(case["probe"](port, backend, case))
        except OSError as e:
            res["io_error"] = str(e)[:60]
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def probe_roundtrip(port, backend, case):
    c = Client(port, case["method"], case.get("client_password", PASSWORD), case.get("split", False))
    c.start("127.0.0.1", backend.port)
    c.send_plain(b"ping")
    out = c.read_all(1.5)
    c.sock.close()
    return {"data": out}


def probe_domain(port, backend, case):
    c = Client(port, case["method"], case.get("client_password", PASSWORD), case.get("split", False))
    c.start("localhost", backend.port)
    c.send_plain(b"ping")
    out = c.read_all(1.5)
    c.sock.close()
    return {"data": out}


def probe_big(port, backend, case):
    c = Client(port, case["method"], case.get("client_password", PASSWORD), case.get("split", False))
    c.start("127.0.0.1", backend.port)
    payload = b"x" * 200000
    c.send_plain(payload)
    got = b""
    deadline = time.time() + 8.0
    while len(got) < len(payload) + 5 and time.time() < deadline:
        piece = c.recv_plain(1.0)
        if piece is None:
            break
        got += piece
    c.sock.close()
    return {"full": len(got) >= len(payload) + 5, "head": got[:5], "tail_ok": got[-4:] == b"xxxx"}


def probe_half_close(port, backend, case):
    c = Client(port, case["method"], case.get("client_password", PASSWORD), case.get("split", False))
    c.start("127.0.0.1", backend.port)
    c.send_plain(b"bye")
    try:
        c.sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    time.sleep(0.2)
    c.sock.close()
    return {"closed": True}


def probe_refused(port, backend, case):
    dead = free_tcp_port(33000, 200)
    c = Client(port, case["method"], case.get("client_password", PASSWORD), case.get("split", False))
    c.start("127.0.0.1", dead)
    c.send_plain(b"ping")
    out = c.read_all(1.5)
    c.sock.close()
    return {"data": out}


def probe_bad_password(port, backend, case):
    c = Client(port, case["method"], "wrong-password")
    c.start("127.0.0.1", backend.port)
    c.send_plain(b"ping")
    out = c.read_all(1.2)
    c.sock.close()
    return {"data": out}


def probe_default_block(port, backend, case):
    c = Client(port, case["method"], case.get("client_password", PASSWORD), case.get("split", False))
    c.start("127.0.0.1", backend.port)
    c.send_plain(b"ping")
    out = c.read_all(1.0)
    c.sock.close()
    return {"data": out}


CASES = [
    {"name": "回环 aes-128-gcm", "method": "aes-128-gcm", "probe": probe_roundtrip},
    {"name": "回环 aes-256-gcm", "method": "aes-256-gcm", "probe": probe_roundtrip},
    {"name": "回环 chacha20-ietf-poly1305", "method": "chacha20-ietf-poly1305", "probe": probe_roundtrip},
    {"name": "域名目标（ATYP=3）", "method": "aes-128-gcm", "probe": probe_domain},
    {"name": "200KB 多分块双向", "method": "aes-256-gcm", "probe": probe_big},
    {"name": "客户端半关", "method": "aes-128-gcm", "probe": probe_half_close},
    {"name": "目标端口无人监听", "method": "aes-128-gcm", "probe": probe_refused},
    {"name": "密码错误", "method": "aes-128-gcm", "probe": probe_bad_password, "client_password": "wrong-password"},
    {"name": "默认私网阻断（无 finalRules）", "method": "aes-128-gcm", "default_block": True,
     "probe": probe_default_block},
    {
        "name": "多用户表（传统 AEAD 不支持，两侧都静默）",
        "method": "aes-256-gcm",
        "clients": [("user-a-pass", "a@x"), ("user-b-pass", "b@x")],
        "client_password": "user-b-pass",
        "probe": probe_roundtrip,
    },
    {
        "name": "多用户表 + 表外密码",
        "method": "aes-256-gcm",
        "clients": [("user-a-pass", "a@x"), ("user-b-pass", "b@x")],
        "client_password": "nobody-pass",
        "probe": probe_bad_password,
    },
    {
        "name": "长度帧与载荷帧分两次写",
        "method": "chacha20-ietf-poly1305",
        "split": True,
        "probe": probe_roundtrip,
    },
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None)
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    backend = TcpEcho()
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        off = run(OFFICIAL, c, backend)
        rx = run(rxray, c, backend)
        if off == rx:
            ok += 1
            print(f"OK   {c['name']} {str(off)[:130]}")
        elif c.get("known"):
            ok += 1
            print(f"KNOWN {c['name']}：{c['known']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
        else:
            bad.append(c["name"])
            print(f"DIFF {c['name']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
