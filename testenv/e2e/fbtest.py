#!/usr/bin/env python3
"""Stage 7-c probe: drive plain-TLS clients into the fallback inbounds and
assert where each connection landed and which PROXY header it carried.

Usage: python3 fbtest.py [rx|go]
  rx  -> probe the rxray inbounds (24750/24752/24754)
  go  -> probe the official Xray inbounds (24751/24753/24755)
"""
import socket
import ssl
import sys
import threading
import time

MODE = sys.argv[1] if len(sys.argv) > 1 else "rx"
CAP_PORTS = [39183, 39184, 39185, 39186, 39187, 39188]
SIG2 = b"\r\n\r\n\x00\r\nQUIT\n"

captured = {}
stop = False


def capture(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    srv.settimeout(1.0)
    while not stop:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            conn.settimeout(2)
            data = conn.recv(128)
        except OSError:
            data = b""
        captured.setdefault(port, data)
        try:
            conn.close()
        except OSError:
            pass
    srv.close()


def tls_request(port, path, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn:
        ctx.set_alpn_protocols(alpn)
    with socket.create_connection(("127.0.0.1", port), 8) as s:
        with ctx.wrap_socket(s, server_hostname="localhost") as ss:
            ss.settimeout(5)
            ss.sendall(("GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" % path).encode())
            try:
                ss.recv(64)
            except OSError:
                pass


def check(name, want_port, predicate):
    got = captured.get(want_port)
    if got is None:
        print("FAIL %s: nothing landed on %d (captured=%s)" % (name, want_port, sorted(captured)))
        return False
    if not predicate(got):
        print("FAIL %s: landed on %d but payload %r" % (name, want_port, got[:40]))
        return False
    print("PASS %s -> %d header=%r" % (name, want_port, got[:22]))
    return True


def main():
    threads = []
    for p in CAP_PORTS:
        t = threading.Thread(target=capture, args=(p,), daemon=True)
        t.start()
        threads.append(t)
    time.sleep(0.8)

    inbound = {"rx": {"xver2": 24750, "path": 24752, "alpn": 24754},
               "go": {"xver2": 24751, "path": 24753, "alpn": 24755}}[MODE]
    ok = True

    # xver:2 -> PROXY v2, IPv4 LOCAL, 12-byte address block ending with the inbound port
    tls_request(inbound["xver2"], "/")
    time.sleep(0.5)
    ok &= check("(xver2/v2)", 39184, lambda d: d.startswith(SIG2 + b"\x21\x11\x00\x0c")
                and d[20:24] == bytes([127, 0, 0, 1])
                and int.from_bytes(d[26:28], "big") == inbound["xver2"])

    # path rules pick different fallbacks for /a and /b
    tls_request(inbound["path"], "/a")
    time.sleep(0.5)
    ok &= check("(path /a)", 39185, lambda d: d.startswith(b"GET /a "))

    tls_request(inbound["path"], "/b")
    time.sleep(0.5)
    ok &= check("(path /b)", 39186, lambda d: d.startswith(b"GET /b "))

    # unmatched path falls through to the generic rule, which carries xver:1
    def is_v1_default(d):
        return (d.startswith(b"PROXY TCP4 127.0.0.1 127.0.0.1 ")
                and ("%d\r\n" % inbound["path"]).encode() in d)

    tls_request(inbound["path"], "/zzz")
    time.sleep(0.5)
    ok &= check("(path default/xver1)", 39183, is_v1_default)

    # alpn rules match the negotiated protocol
    tls_request(inbound["alpn"], "/", alpn=["h2"])
    time.sleep(0.5)
    ok &= check("(alpn h2)", 39187, lambda d: d.startswith(b"GET / "))

    tls_request(inbound["alpn"], "/", alpn=["http/1.1"])
    time.sleep(0.5)
    ok &= check("(alpn http/1.1)", 39188, lambda d: d.startswith(b"GET / "))

    stop = True
    for t in threads:
        t.join(timeout=2)
    print("%s fallback probe %s" % (MODE, "OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
