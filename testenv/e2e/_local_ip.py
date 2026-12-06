"""取本机非环回的 IPv4 地址。

原先 13 份用例各自复制了 `ip -4 -o addr show eth0`：本机（VM）接口叫 eth0 没问
题，但 GitHub runner 的接口名不是 eth0，`ip` 直接返回 1，于是用例在 import 阶段
就 `CalledProcessError` 秒退（CI 上表现为 `rc=1 0.0s`，与实现无关）。

这里按「能问就问，问不到再猜」的顺序取：
1. `ip -4 -o addr show scope global`，取第一条全局地址；
2. 退到 UDP `connect`（不发包）看内核选的源地址；
3. 都不行才回 127.0.0.1，让用例自己在 127.0.0.1 上跑（本机回环对本仓库的用例
   够用，只是 `localAddr` / `sourceIP` 这类断言会变成环回地址）。
"""
import re
import socket
import subprocess


def local_ip():
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            stderr=subprocess.DEVNULL,
        ).decode()
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
        if m and not m.group(1).startswith("127."):
            return m.group(1)
    except (OSError, subprocess.CalledProcessError):
        pass
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        s.close()
    return "127.0.0.1"