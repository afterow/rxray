#!/usr/bin/env python3
"""Minimal TLS 1.3 + VLESS stub server used to force one cipher suite.

Usage: tls_vless_stub.py <port> <suite> [cert] [key]
Prints the negotiated cipher suite and serves a fixed 27-byte HTTP body so the
rxray client can be checked end-to-end (status + md5) per suite.
"""
import socket, ssl, sys, hashlib

port = int(sys.argv[1])
suite = sys.argv[2]
cert = sys.argv[3] if len(sys.argv) > 3 else "c.pem"
key = sys.argv[4] if len(sys.argv) > 4 else "k.pem"

BODY = b"rxray reality interop test\n"  # 27 bytes, same as testenv/www/index.html

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.set_ciphers(suite)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
print(f"listening {port} suite={suite}", flush=True)

while True:
    raw, _ = srv.accept()
    try:
        conn = ctx.wrap_socket(raw, server_side=True)
    except Exception as e:
        print(f"handshake failed: {e}", flush=True)
        continue
    print(f"negotiated {conn.cipher()[0]} {conn.version()}", flush=True)
    try:
        # VLESS request: ver(1) uuid(16) addonlen(1) cmd(1) port(2) atyp(1) ...
        head = conn.recv(4096)
        print(f"vless head bytes={head[:18].hex()}", flush=True)
        conn.sendall(b"\x01\x00")
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 27\r\nConnection: close\r\n\r\n" + BODY)
        conn.close()
    except Exception as e:
        print(f"io error: {e}", flush=True)
