"""等进程真正起来，替代 `time.sleep(固定秒数)`。

并行跑（`run_e2e.py -j 4`）时 CPU 是抢的，官方二进制启动可能远慢于单跑，
固定 sleep 会变成「偶发连不上」——并行 FAIL、串行复跑又 PASS，跟端口撞车一个症状。

这里用读 `/proc/net/{tcp,tcp6,udp,udp6}` 看端口有没有进 LISTEN/已绑定：**不建立连接**，
所以不会往被测进程的访问日志里多写行，断言不受影响。
"""

import time

_LISTEN_STATES = {"0A"}  # TCP_LISTEN
_UDP_UNCONN = {"07"}  # UDP 未连接（bind 后就是 07）


def _probe(paths, port: int, states) -> bool:
    needle = f":{port:04X}"
    for path in paths:
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) > 3 and parts[1].endswith(needle) and parts[3] in states:
                        return True
        except OSError:
            continue
    return False


def wait_tcp_listen(port: int, timeout: float = 20.0) -> bool:
    """等 TCP 端口进入 LISTEN。"""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if _probe(("/proc/net/tcp", "/proc/net/tcp6"), port, _LISTEN_STATES):
            return True
        time.sleep(0.05)
    return False


def wait_udp_bound(port: int, timeout: float = 20.0) -> bool:
    """等 UDP 端口被绑定（dokodemo / dns 这类入口）。"""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if _probe(("/proc/net/udp", "/proc/net/udp6"), port, _UDP_UNCONN):
            return True
        time.sleep(0.05)
    return False