"""UDP echo：每个回包延迟 `delay` 秒后发出（线程并发），用来测转发是否按会话并行。

用法：udp_echo_delay.py <host> <port> <delay_seconds>
串行实现（旧版转发：一包一往返）下，N 个包的总耗时 ≈ N*delay；
按会话并行（官方 dispatcher 语义）下 ≈ delay。
"""
import socket, sys, threading, time

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 39193
delay = float(sys.argv[3]) if len(sys.argv) > 3 else 0.12

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, port))
lock = threading.Lock()

def reply(d, a):
    time.sleep(delay)
    with lock:
        try:
            s.sendto(d, a)
        except OSError:
            pass

while True:
    d, a = s.recvfrom(8192)
    threading.Thread(target=reply, args=(d, a), daemon=True).start()
