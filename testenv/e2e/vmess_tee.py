#!/usr/bin/env python3
"""Stage 7-e replay rig: transparent TCP tee that records the first client
payload so it can be replayed against the same server later.

Usage: vmess_tee.py <listen_port> <upstream_host:port> <capture_file>
"""
import socket
import sys
import threading

listen_port = int(sys.argv[1])
upstream_host, upstream_port = sys.argv[2].rsplit(":", 1)
capture_file = sys.argv[3]
upstream_port = int(upstream_port)
first_only = True
lock = threading.Lock()


def forward(src, dst, capture):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if capture:
                with lock:
                    capture.write(data)
                    capture.flush()
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client):
    global first_only
    with lock:
        capture = first_only
        if capture:
            first_only = False
    try:
        up = socket.create_connection((upstream_host, upstream_port), 8)
    except OSError as e:
        print("tee: upstream failed %s" % e, flush=True)
        client.close()
        return
    f = open(capture_file, "wb") if capture else None
    t1 = threading.Thread(target=forward, args=(client, up, f), daemon=True)
    t2 = threading.Thread(target=forward, args=(up, client, None), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    if f:
        f.close()
        print("tee: captured %s" % capture_file, flush=True)
    client.close()
    up.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port))
    srv.listen(16)
    print("tee: listening on %d -> %s:%d" % (listen_port, upstream_host, upstream_port), flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
