import socket, struct, sys

def socks_http(port, host, tport, path="/"):
    s = socket.create_connection(("127.0.0.1", port), timeout=6)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise SystemExit("socks handshake failed")
    hb = host.encode()
    req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", tport)
    s.sendall(req)
    rep = s.recv(10)
    if not rep or rep[1] != 0:
        raise SystemExit(f"connect failed rc={rep[1] if len(rep)>1 else 'none'}")
    s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.split(b"\r\n")[0].decode(errors="replace")

if __name__ == "__main__":
    port = int(sys.argv[1]); host = sys.argv[2]; tport = int(sys.argv[3])
    try:
        print(socks_http(port, host, tport))
    except SystemExit as e:
        print(f"FAIL {e}")
        raise SystemExit(1)
