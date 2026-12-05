#!/usr/bin/env python3
"""Replay a captured VMess request payload against the server and assert that
the server refuses it (anti-replay). Usage: vmess_replay.py <host:port> <file>"""
import socket
import sys
import time

host, port = sys.argv[1].rsplit(":", 1)
port = int(port)
payload = open(sys.argv[2], "rb").read()
s = socket.create_connection((host, port), 8)
s.sendall(payload)
s.settimeout(2.5)
received = b""
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        received += chunk
except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
    pass
s.close()
print("replay: sent=%d received=%d" % (len(payload), len(received)))
# Server must neither answer nor echo; anything received means the replay was
# treated as a live session.
sys.exit(1 if received else 0)
