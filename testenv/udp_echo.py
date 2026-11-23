import socket, sys
host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, 39191))
while True:
    d, a = s.recvfrom(8192)
    s.sendto(d, a)
