"""UDP probes for the matrix.

mode=raw  <port>            : send a PING datagram straight to the inbound port
                               (official client's dokodemo-door UDP inbound).
mode=socks <port> <host> <port2> : SOCKS5 UDP ASSOCIATE through rxray's socks inbound.
"""
import socket
import struct
import sys

mode = sys.argv[1]
proxy = int(sys.argv[2])


def socks_associate():
    c = socket.create_connection(("127.0.0.1", proxy), 5)
    c.sendall(b"\x05\x01\x00")
    assert c.recv(2) == b"\x05\x00"
    c.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    r = c.recv(10)
    assert r[0] == 5 and r[1] == 0, r
    assert r[3] == 1, r
    return c, (socket.inet_ntoa(r[4:8]), struct.unpack("!H", r[8:10])[0])


def main():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(6)
    if mode == "raw":
        u.sendto(b"PING", ("127.0.0.1", proxy))
        d = u.recvfrom(8192)[0]
    else:
        expect_block = mode == "socks-block"
        if expect_block:
            u.settimeout(3.0)
        host, port = sys.argv[3], int(sys.argv[4])
        c, bind = socks_associate()
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)
        u.sendto(hdr + b"PING", bind)
        if expect_block:
            try:
                u.recvfrom(8192)
                print("NOT-BLOCKED")
            except socket.timeout:
                print("BLOCKED")
            c.close()
            return
        d = u.recvfrom(8192)[0]
        d = d[4 + 4 + 2:]
        c.close()
    print("OK" if d == b"PING" else "MISMATCH %r" % d)


main()
