import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 39191))
while True:
    d, a = s.recvfrom(8192)
    s.sendto(d, a)
