"""通过 SOCKS5 UDP ASSOCIATE 连发 N 个包，统计回包数与总耗时。

用法：udp_burst.py <socks_port> <host> <target_port> <n> <max_ms>
回包数不足或耗时超过 max_ms 时退出码 1（旧版串行转发会超时）。
"""
import socket, struct, sys, time

port = int(sys.argv[1]); host = sys.argv[2]; tport = int(sys.argv[3])
n = int(sys.argv[4]); max_ms = int(sys.argv[5])

c = socket.create_connection(("127.0.0.1", port), 5)
c.sendall(b"\x05\x01\x00")
assert c.recv(2) == b"\x05\x00"
c.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
r = c.recv(10)
assert r[1] == 0 and r[3] == 1, r
bind = (socket.inet_ntoa(r[4:8]), struct.unpack("!H", r[8:10])[0])

u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(2.0)
hdr = b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", tport)
t0 = time.monotonic()
for i in range(n):
    u.sendto(hdr + b"PING%d" % i, bind)
got = 0
while got < n:
    try:
        d = u.recvfrom(8192)[0]
    except socket.timeout:
        break
    got += 1
elapsed_ms = int((time.monotonic() - t0) * 1000)
print(f"BURST got={got}/{n} elapsed={elapsed_ms}ms")
c.close()
raise SystemExit(0 if (got == n and elapsed_ms <= max_ms) else 1)
