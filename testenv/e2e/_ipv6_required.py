"""IPv6 loopback 可用性检测。被 IPv6-only e2e 脚本 import 后立即 check，
不可用时打印 SKIP 并 sys.exit(0)，让 run_e2e.py 视为 PASS。

用法：在 IPv6-only 脚本 import 区末尾加一行：

    from _ipv6_required import check as _ipv6_required; _ipv6_required()

（前提：run_e2e.py 的 cwd 是 testenv/，即 PYTHONPATH 里有 testenv/）
"""

import socket
import sys


def check():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
    except OSError:
        print("SKIP: no IPv6 loopback support")
        sys.exit(0)
