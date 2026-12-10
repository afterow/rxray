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

def wait_until(probe, timeout: float = 12.0, interval: float = 0.05):
    """轮询 `probe()` 直到返回真值，返回那个真值；超时返回最后一次的假值。

    给「等某行日志出现」用：这类等待的正确形状是「出现即走、超时才有代价」，
    而不是固定 `sleep`。固定 sleep 在并行下会把「还没写」读成「没有」——
    `vmess_drain` / `observatory_proxy_dead` / `socks_udp_direct` 三条都栽在这上面。
    """
    deadline = time.time() + timeout
    got = None
    while time.time() < deadline:
        got = probe()
        if got:
            return got
        time.sleep(interval)
    return got


def wait_log_contains(paths, needles, timeout: float = 12.0) -> str:
    """等日志文件里出现全部 `needles`，返回最后读到的文本（超时也返回，便于打 detail）。

    `paths` 可以是单个路径或多份日志（access / error 分开时一起看）；
    `needles` 同理。文件不存在/读不到按「还没写」处理，不抛。
    """
    if isinstance(paths, str):
        paths = [paths]
    if isinstance(needles, str):
        needles = [needles]

    def probe():
        text = ""
        for p in paths:
            try:
                with open(p, errors="replace") as f:
                    text += f.read()
            except OSError:
                continue
        return text if all(n in text for n in needles) else None

    return wait_until(probe, timeout) or ""
