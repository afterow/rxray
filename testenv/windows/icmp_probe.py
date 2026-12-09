#!/usr/bin/env python3
"""Windows 上 ICMP 单机自环的取证探针（不依赖 rxray）。

Windows 的 raw ICMP 与 Linux 差别很大：能不能建、收到的包带不带 IP 头、loopback 的
echo 会不会被内核直接吃掉而不经过 raw 分发，都要先测出来再谈实现。

输出（每行都带 `PROBE` 前缀，便于从日志里捞）：
  - 是否管理员、raw4 / raw6 能不能建；
  - 往 127.0.0.1 发一条 echo request 是否成功；
  - 3 秒内 raw 收到几条 ICMP、每条的前 40 字节 hex（首字节 0x45 说明带 IPv4 头）。

用法：python testenv/windows/icmp_probe.py
"""

import ctypes
import socket
import struct
import sys
import time

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")


def cksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def main():
    print(f"PROBE admin={is_admin()}")
    s4 = None
    try:
        s4 = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        print("PROBE raw4=ok")
    except OSError as e:
        print(f"PROBE raw4=fail {e}")

    try:
        s6 = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        print("PROBE raw6=ok")
        s6.close()
    except OSError as e:
        print(f"PROBE raw6=fail {e}")

    if s4 is None:
        return 1

    pkt = bytearray(struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"probe")
    pkt[2:4] = struct.pack("!H", cksum(bytes(pkt)))
    try:
        n = s4.sendto(bytes(pkt), ("127.0.0.1", 0))
        print(f"PROBE send={n}")
    except OSError as e:
        print(f"PROBE send=fail {e}")

    s4.settimeout(3.0)
    got = 0
    end = time.time() + 3.0
    while time.time() < end:
        try:
            data, addr = s4.recvfrom(4096)
        except socket.timeout:
            break
        except OSError as e:
            print(f"PROBE recv=fail {e}")
            break
        got += 1
        head = data[:40].hex()
        print(f"PROBE recv#{got} len={len(data)} first=0x{data[0]:02x} addr={addr} head={head}")
    print(f"PROBE total={got}")
    s4.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
