#!/usr/bin/env python3
"""9-305 UDP 侧 routing 元信息（批次 288）：`protocol` 取 QUIC 嗅探结果、`source` 取对端地址。

官方 `common/protocol/quic/sniff.go`：UDP 首包如果是 QUIC Initial，就用 DCID 派生
Initial 密钥，解头保护 + AEAD 开包，从 `CRYPTO` 帧里的 ClientHello 取 SNI，再按
`destOverride: ["quic"]` / `routeOnly` 决定改写路由还是连目标一起改。

A. 规则 protocol:["quic"] → 命中 block，无回声；
B. 规则 protocol:["http"] → 不命中，正常回声；
C. 规则 source:["127.0.0.1"] → 命中 block，无回声；
D. 规则 source:["10.0.0.0/8"] → 不命中，正常回声。

端口：SOCKS 12693、UDP echo 12694。
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives import hashes, hmac as c_hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

SOCKS = 12693
ECHO = 12694
SALT = bytes([0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
              0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a])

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


# ---------------------------------------------------------------- QUIC 构造
def hkdf_extract(salt, ikm):
    h = c_hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def hkdf_expand_label(secret, label, length):
    """TLS 1.3 HKDF-Expand-Label（真正的 HKDF-Expand，带计数器）。"""
    info = struct.pack("!H", length) + bytes([6 + len(label)]) + b"tls13 " + label.encode() + b"\x00"
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)


def varint(v):
    """QUIC varint（RFC 9000 §16，按值域选最短形式）。"""
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack("!H", v | 0x4000)
    if v < 1 << 30:
        return struct.pack("!I", v | 0x80000000)
    return struct.pack("!Q", v | 0xC000000000000000)


def client_hello(sni):
    name = sni.encode()
    sni_ext = struct.pack("!H", 3 + len(name)) + b"\x00" + struct.pack("!H", len(name)) + name
    exts = struct.pack("!HH", 0, len(sni_ext)) + sni_ext
    body = b"\x03\x01" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def quic_initial(sni, dcid=b"\x11" * 8, scid=b"\x22" * 4):
    hello = client_hello(sni)
    frames = varint(0x06) + varint(0) + varint(len(hello)) + hello
    plain = frames

    initial_secret = hkdf_extract(SALT, dcid)
    secret = hkdf_expand_label(initial_secret, "client in", 32)
    key = hkdf_expand_label(secret, "quic key", 16)
    iv = hkdf_expand_label(secret, "quic iv", 12)
    hp_key = hkdf_expand_label(secret, "quic hp", 16)

    first = 0xC0  # long header + fixed bit + initial(v1) + pn_len 低两位 = 0
    pn = b"\x00"
    header = first.to_bytes(1, "big") + b"\x00\x00\x00\x01"
    header += bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    header += varint(0)  # token length
    header += varint(len(pn) + len(plain) + 16)  # QUIC length 含 AEAD tag 的 16 字节
    aad = header + pn
    ct = AESGCM(key).encrypt(iv, plain, aad)
    pkt = header + pn + ct

    # 头保护：先取 pn 后面 4 字节起的 16 字节样本
    pn_start = len(header)
    sample = pkt[pn_start + 4: pn_start + 20]
    enc = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    pkt = bytearray(pkt)
    pkt[0] ^= mask[0] & 0x0F
    pkt[pn_start] ^= mask[1]
    return bytes(pkt)


# ---------------------------------------------------------------- 环境
def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))

    def loop():
        while True:
            try:
                data, peer = s.recvfrom(65535)
            except OSError:
                return
            s.sendto(b"echo:" + data, peer)

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(sniffing, rules):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}, "sniffing": sniffing}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"rules": rules},
    }


def spawn(obj, log_path):
    p = subprocess.Popen([BIN, "run", "-c", write_cfg(obj)],
                         stdout=open(log_path, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def udp_associate(timeout=10):
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"udp associate reply {rep}")
    return s, (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])


def trial(sni, timeout=6):
    try:
        ctrl, relay = udp_associate()
    except OSError as e:
        return b"", f"assoc err {e}"
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    body = b""
    try:
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", ECHO)
        u.sendto(hdr + quic_initial(sni), relay)
        data, _ = u.recvfrom(65535)
        atyp = data[3]
        off = 4 + 4 if atyp == 1 else (4 + 16 if atyp == 4 else 4 + data[4])
        body = data[off + 2:]
    except OSError as e:
        return b"", f"io err {e}"
    finally:
        u.close()
        ctrl.close()
    return body, ""


def run_case(sniffing, rules, sni):
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    spawn(cfg(sniffing, rules), log)
    up = wait_port(SOCKS)
    time.sleep(0.3)
    data, err = trial(sni) if up else (b"", "port not up")
    time.sleep(0.2)
    killall()
    return data, err


BLOCK_Q = [{"type": "field", "protocol": ["quic"], "outboundTag": "block"}]
BLOCK_HTTP = [{"type": "field", "protocol": ["http"], "outboundTag": "block"}]
BLOCK_SRC = [{"type": "field", "source": ["127.0.0.1"], "outboundTag": "block"}]
BLOCK_SRC_OTHER = [{"type": "field", "source": ["10.0.0.0/8"], "outboundTag": "block"}]


def main():
    echo = udp_echo(ECHO)
    sn = {"enabled": True, "destOverride": ["quic"], "routeOnly": True}
    try:
        print('== A. protocol:["quic"] 命中 → block ==')
        data, err = run_case(sn, BLOCK_Q, "sniff.example.com")
        check("[quic-proto-hit] 无回声", b"echo:" not in data, f"data={data[:40]!r} {err}")

        print('== B. protocol:["http"] 不命中 → direct ==')
        data, err = run_case(sn, BLOCK_HTTP, "sniff.example.com")
        check("[quic-proto-miss] 有回声", b"echo:" in data, f"data={data[:40]!r} {err}")

        print('== C. source:["127.0.0.1"] 命中 → block ==')
        data, err = run_case(sn, BLOCK_SRC, "sniff.example.com")
        check("[quic-src-hit] 无回声", b"echo:" not in data, f"data={data[:40]!r} {err}")

        print('== D. source:["10.0.0.0/8"] 不命中 → direct ==')
        data, err = run_case(sn, BLOCK_SRC_OTHER, "sniff.example.com")
        check("[quic-src-miss] 有回声", b"echo:" in data, f"data={data[:40]!r} {err}")
    finally:
        killall()
        echo.close()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
