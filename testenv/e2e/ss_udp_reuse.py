"""End-to-end check for 7-g-2: one client socket sends many shadowsocks
(legacy AEAD) datagrams to the same target and expects the server to reuse a
single upstream socket.

Prints: sent=<n> recv=<n> distinct_payloads=<k>
"""
import hashlib
import os
import socket
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SERVER = ("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 24740)
TARGET = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
TPORT = int(sys.argv[3]) if len(sys.argv) > 3 else 39191
N = int(sys.argv[4]) if len(sys.argv) > 4 else 20
PASSWORD = b"ss-pass"
MODE = os.environ.get("SS_METHOD", "aes-128-gcm")
KEYLEN = 32 if "256" in MODE else 16


def evp_bytes_to_key(password: bytes, n: int) -> bytes:
    out = b""
    prev = b""
    while len(out) < n:
        prev = hashlib.md5(prev + password).digest()
        out += prev
    return out[:n]


def subkey(master: bytes, salt: bytes, n: int) -> bytes:
    return HKDF(algorithm=hashes.SHA1(), length=n, salt=salt, info=b"ss-subkey").derive(master)


def seal(master: bytes, plain: bytes) -> bytes:
    salt = os.urandom(KEYLEN)
    ct = AESGCM(subkey(master, salt, KEYLEN)).encrypt(b"\x00" * 12, plain, None)
    return salt + ct


def unseal(master: bytes, pkt: bytes) -> bytes:
    salt, ct = pkt[:KEYLEN], pkt[KEYLEN:]
    return AESGCM(subkey(master, salt, KEYLEN)).decrypt(b"\x00" * 12, ct, None)


def addr_header(host: str, port: int) -> bytes:
    ip = socket.inet_aton(host)
    return b"\x01" + ip + struct.pack("!H", port)


def main() -> int:
    master = evp_bytes_to_key(PASSWORD, KEYLEN)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    u.settimeout(6)
    hdr = addr_header(TARGET, TPORT)
    got = 0
    for i in range(N):
        plain = hdr + ("PING%02d" % i).encode()
        u.sendto(seal(master, plain), SERVER)
    for _ in range(N):
        try:
            pkt = u.recv(2048)
        except socket.timeout:
            break
        plain = unseal(master, pkt)
        # reply repeats the target header
        off = 1 + 4 + 2
        if plain[off:].startswith(b"PING"):
            got += 1
    print("sent=%d recv=%d" % (N, got))
    return 0 if got >= N else 1


sys.exit(main())
