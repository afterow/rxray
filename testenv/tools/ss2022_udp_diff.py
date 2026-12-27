#!/usr/bin/env python3
"""shadowsocks 2022（SIP022 §3.2 / §4.1）UDP 数据面对拍（官方 vs rxray）。

用 python 侧实现一个最小 2022 客户端，直接对 ss 入站的 UDP 侧发包，比较回包明文：

- AES 系方法：`AES-ECB(psk, sid(8)|pid(8)) || AEAD(subkey, nonce=明文头低 12 字节, body)`
  其中 `subkey = BLAKE3-派生子密钥("", "shadowsocks 2022 session subkey", psk|sid)`
- chacha 系方法：`nonce(24) || XChaCha20-Poly1305(psk, sid(8)|pid(8)|body)`
- 客户端 body：`0x00 | ts(8) | pad_len(2) | pad | 地址头 | 载荷`
- 服务端 body：`0x01 | ts(8) | client_sid(8) | pad_len(2) | pad | 地址头 | 载荷`

BLAKE3 派生模式在 pip 的 blake3 包里没有导出（只有哈希模式），这里自带一份最小
实现：本工具的输入都 < 1024 字节，只需单块路径；哈希模式对官方 "abc" 向量、
派生模式对 Rust blake3 crate 的 `derive_key` 都已核对一致。

用法：
  python3 testenv/tools/ss2022_udp_diff.py [--rxray target/debug/rxray] [-k 过滤]
"""
import argparse
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from Crypto.Cipher import ChaCha20_Poly1305

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

# ---------------------------------------------------------------- BLAKE3（最小实现）
_IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
       0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_M32 = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _M32


def _g(st, a, b, c, d, mx, my):
    st[a] = (st[a] + st[b] + mx) & _M32
    st[d] = _rotr(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & _M32
    st[b] = _rotr(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b] + my) & _M32
    st[d] = _rotr(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & _M32
    st[b] = _rotr(st[b] ^ st[c], 7)


def _compress(cv, m, counter, block_len, flags):
    st = cv[:] + _IV[:4] + [counter & _M32, counter >> 32, block_len, flags]
    w = m[:]
    for r in range(7):
        _g(st, 0, 4, 8, 12, w[0], w[1])
        _g(st, 1, 5, 9, 13, w[2], w[3])
        _g(st, 2, 6, 10, 14, w[4], w[5])
        _g(st, 3, 7, 11, 15, w[6], w[7])
        _g(st, 0, 5, 10, 15, w[8], w[9])
        _g(st, 1, 6, 11, 12, w[10], w[11])
        _g(st, 2, 7, 8, 13, w[12], w[13])
        _g(st, 3, 4, 9, 14, w[14], w[15])
        if r < 6:
            w = [w[i] for i in _PERM]
    out = [0] * 16
    for i in range(8):
        out[i] = st[i] ^ st[i + 8]
        out[i + 8] = st[i + 8] ^ cv[i]
    return out


def _words(b):
    return [int.from_bytes(b[i:i + 4], "little") for i in range(0, 64, 4)]


def blake3_32(data, key=None, base_flags=0):
    """BLAKE3 的 32 字节输出（单块路径足够：本工具输入都 < 64 字节）。"""
    if key:
        cv = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    else:
        cv = _IV[:]
    n = len(data)
    nblocks = max(1, (n + 63) // 64)
    out = None
    for i in range(nblocks):
        raw = data[i * 64:(i + 1) * 64]
        blk = raw + b"\x00" * (64 - len(raw))
        flags = base_flags
        if i == 0:
            flags |= 1               # CHUNK_START
        if i == nblocks - 1:
            flags |= 2 | 8           # CHUNK_END | ROOT
        out = _compress(cv, _words(blk), 0, len(raw), flags)
        cv = out[:8]
    return b"".join(w.to_bytes(4, "little") for w in out[:8])


def derive_subkey(psk, sid, key_len):
    ctx = blake3_32(b"shadowsocks 2022 session subkey", base_flags=32)  # DERIVE_KEY_CONTEXT
    return blake3_32(psk + sid, key=ctx, base_flags=64)[:key_len]      # DERIVE_KEY_MATERIAL


def xchacha_seal(psk, nonce24, plain):
    """pycryptodome 的 ChaCha20_Poly1305 接受 24 字节 nonce，即 XChaCha20-Poly1305。"""
    c = ChaCha20_Poly1305.new(key=psk, nonce=nonce24)
    ct, tag = c.encrypt_and_digest(plain)
    return ct + tag


def xchacha_open(psk, nonce24, sealed):
    c = ChaCha20_Poly1305.new(key=psk, nonce=nonce24)
    return c.decrypt_and_verify(sealed[:-16], sealed[-16:])


def _aes_ecb(psk, block, encrypt):
    c = Cipher(algorithms.AES(psk), modes.ECB())
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(block) + op.finalize()


# ---------------------------------------------------------------- 协议细节
METHODS = {
    "2022-blake3-aes-256-gcm": (32, "aes"),
    "2022-blake3-aes-128-gcm": (16, "aes"),
    "2022-blake3-chacha20-poly1305": (32, "chacha"),
}
KEY_CONTEXT = "shadowsocks 2022 session subkey"


def addr_header(host, port):
    out = b""
    if host.replace(".", "").isdigit():
        out += b"\x01" + socket.inet_aton(host)
    elif ":" in host:
        out += b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    else:
        out += b"\x03" + bytes([len(host)]) + host.encode()
    return out + struct.pack("!H", port)


def split_addr(d):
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
    return atyp, host, port, d[i + 2:]


def client_body(host, port, payload, pad=0):
    return (
        b"\x00"
        + struct.pack("!Q", int(time.time()))
        + struct.pack("!H", pad)
        + b"\x00" * pad
        + addr_header(host, port)
        + payload
    )


def seal(method, psk, sid, pid, body):
    kind = METHODS[method][1]
    if kind == "chacha":
        nonce = os.urandom(24)
        ct = xchacha_seal(psk, nonce, sid + struct.pack("!Q", pid) + body)
        return nonce + ct
    header = sid + struct.pack("!Q", pid)
    sub = derive_subkey(psk, sid, METHODS[method][0])
    ct = AESGCM(sub).encrypt(header[4:16], body, None)
    return _aes_ecb(psk, header, True) + ct


def open_reply(method, psk, packet, my_sid=None):
    """解服务端回包 → (client_sid, addr_type, host, port, payload)。"""
    kind = METHODS[method][1]
    if kind == "chacha":
        if len(packet) < 24 + 16 + 16:
            return {"stage": "short", "len": len(packet)}
        plain = xchacha_open(psk, packet[:24], packet[24:])
        sid, pid, body = plain[:8], plain[8:16], plain[16:]
    else:
        if len(packet) < 16 + 16 + 16:
            return {"stage": "short", "len": len(packet)}
        header = _aes_ecb(psk, packet[:16], False)
        sid, pid = header[:8], header[8:16]
        sub = derive_subkey(psk, sid, METHODS[method][0])
        body = AESGCM(sub).decrypt(header[4:16], packet[16:], None)
    if not body or body[0] != 1:
        return {"stage": "type", "head": body[:1].hex()}
    pad = struct.unpack("!H", body[17:19])[0]
    rest = body[19 + pad:]
    parts = split_addr(rest)
    if parts is None:
        return {"stage": "addr", "detail": rest[:16].hex()}
    atyp, host, rport, payload = parts
    client_sid = body[9:17]
    return {
        "stage": "ok",
        # 回包头里的 sid 是服务端自己的会话 id，body 里带的是客户端 sid，
        # 这里校验后者回显的是不是本客户端发的那个。
        "sid_ok": my_sid is None or client_sid == my_sid,
        "atyp": atyp,
        "host": host,
        "port": rport,
        "payload": payload,
    }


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


def freedom_settings(case):
    if case.get("default_block"):
        return {}
    return {
        "finalRules": [
            {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8", "::1/128"]}
        ]
    }


def free_port(start=25600, span=400):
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


class Client:
    def __init__(self, method, psk):
        self.method = method
        self.psk = psk
        self.sid = os.urandom(8)
        self.pid = 0
        self.sock = None

    def send(self, host, port, payload, pad=0, sid=None, pid=None, body=None):
        self.pid += 1
        pkt = seal(
            self.method,
            self.psk,
            sid or self.sid,
            self.pid if pid is None else pid,
            body if body is not None else client_body(host, port, payload, pad),
        )
        self.sock.send(pkt)

    def recv(self, timeout=1.5):
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(8192)
        except socket.timeout:
            return {"stage": "timeout"}
        except ConnectionRefusedError:
            return {"stage": "timeout"}
        try:
            return open_reply(self.method, self.psk, data, self.sid)
        except Exception as e:  # noqa: BLE001
            return {"stage": "decrypt", "detail": str(e)[:60]}


def run(binary, case, backend):
    tmp = tempfile.mkdtemp(prefix="ss2022udp.")
    port = free_port()
    method = case.get("method", "2022-blake3-aes-256-gcm")
    psk = bytes([case.get("psk_byte", 0x11)]) * METHODS[method][0]
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": method,
                    "password": base64.b64encode(psk).decode(),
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
    c = Client(method, psk)
    c.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.sock.bind(("127.0.0.1", 0))
    c.sock.connect(("127.0.0.1", port))
    res = {"up": False}
    deadline = time.time() + 5.0
    while time.time() < deadline:
        c.send("127.0.0.1", backend.port, b"probe")
        r = c.recv(0.2)
        if r.get("stage") == "ok":
            res["up"] = True
            break
    if res["up"]:
        c.sock.settimeout(0.05)
        while True:
            try:
                c.sock.recv(8192)
            except socket.timeout:
                break
        res.update(case["probe"](c, backend))
    c.sock.close()
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def probe_roundtrip(c, backend):
    c.send("127.0.0.1", backend.port, b"ping")
    return c.recv()


def probe_domain(c, backend):
    c.send("localhost", backend.port, b"ping")
    return c.recv()


def probe_wrong_psk(c, backend):
    """客户端用错 PSK：服务端头/认证都解不开，静默丢弃。"""
    bad = bytes([c.psk[0] ^ 0xFF]) * len(c.psk)
    pkt = seal(c.method, bad, c.sid, 1, client_body("127.0.0.1", backend.port, b"ping"))
    c.sock.send(pkt)
    return c.recv(1.0)


def probe_stale_ts(c, backend):
    """时间戳早于 30 秒窗口：官方按重放丢弃。"""
    body = (
        b"\x00"
        + struct.pack("!Q", int(time.time()) - 120)
        + b"\x00\x00"
        + addr_header("127.0.0.1", backend.port)
        + b"ping"
    )
    c.send("127.0.0.1", backend.port, b"ping", body=body)
    return c.recv(1.0)


def probe_replay(c, backend):
    """同一 sid + 同一 packet id 发两次：第二包应被重放窗口丢掉。"""
    body = client_body("127.0.0.1", backend.port, b"replay")
    pkt = seal(c.method, c.psk, c.sid, 777, body)
    c.sock.send(pkt)
    first = c.recv(1.0)
    c.sock.send(pkt)
    second = c.recv(1.0)
    return {"first": first.get("payload"), "second": second.get("payload")}


def probe_pad(c, backend):
    """带 8 字节填充的包：官方按 pad_len 跳过填充。"""
    c.send("127.0.0.1", backend.port, b"ping", pad=8)
    return c.recv()


def probe_multi(c, backend):
    out = []
    for i in range(3):
        c.send("127.0.0.1", backend.port, ("m%d" % i).encode())
        out.append(c.recv().get("payload"))
    return {"replies": out}


def probe_big(c, backend):
    c.send("127.0.0.1", backend.port, b"y" * 4000)
    r = c.recv()
    return {"len": len(r.get("payload", b"")), "head": r.get("payload", b"")[:5]}


def probe_dup_sid(c, backend):
    """换一个 sid（新会话）连发：官方按 sid 建会话，两包都要回。"""
    other = os.urandom(8)
    c.send("127.0.0.1", backend.port, b"a")
    c.send("127.0.0.1", backend.port, b"b", sid=other)
    return {"r1": c.recv().get("payload"), "r2": c.recv().get("payload")}


CASES = [
    {"name": "2022-blake3-aes-256-gcm 回环", "probe": probe_roundtrip},
    {"name": "2022-blake3-aes-128-gcm 回环",
     "method": "2022-blake3-aes-128-gcm", "probe": probe_roundtrip},
    {"name": "2022-blake3-chacha20-poly1305 回环",
     "method": "2022-blake3-chacha20-poly1305", "probe": probe_roundtrip},
    {"name": "域名目标回封", "probe": probe_domain},
    {"name": "PSK 不匹配丢弃", "probe": probe_wrong_psk},
    {"name": "时间戳过旧丢弃", "probe": probe_stale_ts},
    {"name": "重复包 id 丢弃", "probe": probe_replay},
    {"name": "带填充的包", "probe": probe_pad},
    {"name": "同目标连发 3 包", "probe": probe_multi},
    {"name": "换 sid 两会话", "probe": probe_dup_sid},
    {"name": "4000 字节载荷", "probe": probe_big},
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
            print(f"OK   {c['name']} {str(off)[:130]}")
        else:
            bad.append(c["name"])
            print(f"DIFF {c['name']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
