#!/usr/bin/env python3
"""shadowsocks 传统 AEAD UDP 数据面对拍（官方 vs rxray）。

用 python 侧实现一个最小 ss 客户端，直接对 ss 入站的 UDP 侧发包，比较回包明文：

- SIP004（AEAD）UDP 报文：`salt(32) || AEAD(key=HKDF-SHA1(EVP_BytesToKey(pw), salt, "ss-subkey"), nonce=0, plaintext = addrType+addr+port+payload)`
- 回包同样是 `salt(32) || AEAD(...)`，明文 = 地址头 + 载荷
- 服务端对 salt 长度不足 / AEAD 认证失败的包静默丢弃

用法：
  python3 testenv/tools/ss_udp_diff.py [--rxray target/debug/rxray] [-k 过滤]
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

KEY_LEN = {"aes-256-gcm": 32, "aes-128-gcm": 16, "chacha20-poly1305": 32}


class UdpEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(8192)
            except OSError:
                return
            try:
                self.sock.sendto(b"echo:" + data, addr)
            except OSError:
                pass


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


def ss_send(sock, method, key, host, port, payload, salt=None):
    # SIP002/SIP004：salt 长度等于该方法密钥长度（aes-128-gcm 是 16 字节，
    # 不是 32），这里此前固定 32 会让 aes-128-gcm 用例两侧都解不动。
    salt = salt or os.urandom(KEY_LEN[method])
    sub = hkdf_sha1(key, salt, b"ss-subkey", KEY_LEN[method])
    ct = aead(method, sub).encrypt(b"\x00" * 12, addr_header(host, port) + payload, None)
    sock.send(salt + ct)


def ss_recv(sock, method, key, timeout=1.5):
    sock.settimeout(timeout)
    try:
        data = sock.recv(8192)
    except socket.timeout:
        return {"stage": "timeout"}
    except ConnectionRefusedError:
        # 端口还没起来时 ICMP 不可达会以 ECONNREFUSED 冒出来，按「未起来」处理
        return {"stage": "timeout"}
    klen = KEY_LEN[method]
    if len(data) < klen + 17:
        return {"stage": "short", "len": len(data)}
    salt, ct = data[:klen], data[klen:]
    sub = hkdf_sha1(key, salt, b"ss-subkey", KEY_LEN[method])
    try:
        pt = aead(method, sub).decrypt(b"\x00" * 12, ct, None)
    except Exception as e:  # noqa: BLE001
        return {"stage": "decrypt", "detail": str(e)}
    parts = split_addr(pt)
    if parts is None:
        return {"stage": "addr", "detail": pt[:16].hex()}
    atyp, host, rport, payload = parts
    return {"stage": "ok", "atyp": atyp, "host": host, "port": rport, "payload": payload}


def freedom_settings(case):
    """默认给一条 allow 本机回环的 finalRules：官方对代理类入站默认封私网，
    要想测 ss UDP 的数据面本身，必须先放行 127.0.0.0/8。
    `default_block=True` 的用例故意不给，用来验证「默认私网阻断」。"""
    if case.get("default_block"):
        return {}
    return {
        "finalRules": [
            {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8", "::1/128"]}
        ]
    }


def free_port(start=25200, span=400):
    for p in range(start, start + span):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def run(binary, case, backend):
    tmp = tempfile.mkdtemp(prefix="ssudp.")
    port = free_port()
    method = case.get("method", "aes-256-gcm")
    password = case.get("password", "pass1234")
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
            "method": method,
            "password": password,
            "network": case.get("network", "udp"),
        },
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
    key = evp_bytes_to_key(password.encode(), KEY_LEN[method])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    # 连到服务端：connected UDP 套接字只会收到该 peer 的包，不会把自己发的包读回来
    sock.connect(("127.0.0.1", port))
    # UDP 入站没有握手：直接发一包做就绪探测，5s 内不通视为未起来
    res = {"up": False}
    deadline = time.time() + 5.0
    while time.time() < deadline:
        ss_send(sock, method, key, "127.0.0.1", backend.port, b"probe")
        r = ss_recv(sock, method, key, 0.2)
        if r.get("stage") == "ok":
            res["up"] = True
            break
    if res["up"]:
        # 清掉就绪探测可能残留的回包，避免污染后面的「应超时」用例
        sock.settimeout(0.05)
        while True:
            try:
                sock.recv(8192)
            except socket.timeout:
                break
        res.update(case["probe"](sock, method, key, backend))
    sock.close()
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def probe_wrong_key(sock, method, key, backend):
    """客户端用错口令加密：服务端认证失败，静默丢弃。"""
    bad = evp_bytes_to_key(b"other-password", KEY_LEN[method])
    ss_send(sock, method, bad, "127.0.0.1", backend.port, b"ping")
    return ss_recv(sock, method, key, 1.0)


def probe_roundtrip(sock, method, key, backend):
    ss_send(sock, method, key, "127.0.0.1", backend.port, b"ping")
    return ss_recv(sock, method, key)


def probe_domain(sock, method, key, backend):
    ss_send(sock, method, key, "localhost", backend.port, b"ping")
    return ss_recv(sock, method, key)


def probe_short_salt(sock, method, key, backend):
    """salt 只有 8 字节：官方校验 `len(buf) < saltLen` 后丢弃，不回包。"""
    sock.send(b"\x00" * 8 + b"\x00" * 40)
    return ss_recv(sock, method, key, 1.0)


def probe_bad_tag(sock, method, key, backend):
    """AEAD 认证失败：官方丢弃、不回包。"""
    salt = os.urandom(32)
    sock.send(salt + os.urandom(60))
    return ss_recv(sock, method, key, 1.0)


def probe_multi(sock, method, key, backend):
    out = []
    for i in range(3):
        ss_send(sock, method, key, "127.0.0.1", backend.port, ("m%d" % i).encode())
        out.append(ss_recv(sock, method, key).get("payload"))
    return {"replies": out}


def probe_big(sock, method, key, backend):
    ss_send(sock, method, key, "127.0.0.1", backend.port, b"y" * 4000)
    r = ss_recv(sock, method, key)
    return {"len": len(r.get("payload", b"")), "head": r.get("payload", b"")[:5]}


CASES = [
    {"name": "aes-256-gcm 回环", "probe": probe_roundtrip},
    {"name": "aes-128-gcm 回环", "method": "aes-128-gcm", "probe": probe_roundtrip},
    {"name": "chacha20-poly1305 回环", "method": "chacha20-poly1305", "probe": probe_roundtrip},
    {"name": "域名目标回封", "probe": probe_domain},
    {"name": "salt 过短丢弃", "probe": probe_short_salt},
    {"name": "认证失败丢弃", "probe": probe_bad_tag},
    {"name": "同目标连发 3 包", "probe": probe_multi},
    {"name": "4000 字节载荷", "probe": probe_big},
    {"name": "口令不匹配丢弃", "probe": probe_wrong_key},
    {"name": "network=tcp 时 UDP 侧行为", "network": "tcp", "probe": probe_roundtrip},
    {"name": "network=tcp,udp 回环", "network": "tcp,udp", "probe": probe_roundtrip},
    {"name": "默认私网阻断（无 finalRules）", "default_block": True, "probe": probe_roundtrip},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None)
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    backend = UdpEcho()
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        off = run(OFFICIAL, c, backend)
        rx = run(rxray, c, backend)
        if off == rx:
            ok += 1
            print(f"OK   {c['name']} {str(off)[:120]}")
        else:
            bad.append(c["name"])
            print(f"DIFF {c['name']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
