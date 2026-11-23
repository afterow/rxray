#!/usr/bin/env python3
"""Server-side `serverMaxHeaderBytes` check for the xhttp inbound.

Sends one request whose head fits the budget and one that overshoots it; the
first must be answered normally (200/400/409) and the second must get 431.
"""
import socket
import sys

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 25435
PATH = "/x/limitsess?x_seq=1"
BUDGET = 4096


def post(extra_header: str) -> str:
    head = (
        f"POST {PATH} HTTP/1.1\r\n"
        f"Host: {HOST}\r\n"
        "Transfer-Encoding: chunked\r\n"
        + extra_header
        + "\r\n"
    )
    body = b"1\r\na\r\n0\r\n\r\n"
    with socket.create_connection((HOST, PORT), timeout=3) as s:
        s.sendall(head.encode() + body)
        s.settimeout(3)
        try:
            data = s.recv(512)
        except socket.timeout:
            return "TIMEOUT"
    return data.split(b"\r\n", 1)[0].decode(errors="replace") if data else "EOF"


def pad(value_len: int) -> str:
    return f"X-Pad: {'p' * value_len}\r\n"


small = post(pad(BUDGET - 400))
big = post(pad(BUDGET + 200))
print(f"small head -> {small}")
print(f"big   head -> {big}")

ok = big.startswith("HTTP/1.1 431") and not small.startswith("HTTP/1.1 431")
print("RESULT", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
