"""并行跑 e2e 时的端口隔离（由 `run_e2e.py -j N` 通过 `PYTHONPATH` 注入）。

问题：几乎所有用例都用「`bind((host, 0))` 拿到端口 → `close()` → 稍后再 bind 同一端口」
这套 `free_port()`。内核会把刚释放的端口优先再分配给别的进程，于是 `-j 4` 时两条用例经常
拿到同一个端口：并行阶段 FAIL，串行复跑又 PASS（runner 里那批 `RETRY-PASS`）。

办法：给每个分片一条**互不重叠**的端口窗口（`E2E_PORT_BASE`/`E2E_PORT_SPAN`），并在子进程
里把 `bind(..., 0)` 改写成「在自己窗口内取一个可用端口」。

窗口内用**文件游标**分配，不用「随机起点 + 递增」：同一条用例可能同时跑几个 python 子进程
（自己 + 它起的 `dns_server.py` / http server），各自随机起点会在窗口里撞到同一个端口。
游标放在 `$TMPDIR` 下、`flock` 保护，取号即递增，回绕后再试，天然跨进程唯一。

窗口起点由 `run_e2e.py` 定（27000）：`testenv/e2e` 里硬编码端口与 `# E2E_PORTS` 声明都落在
19300–26800。上界不是 65535 而是 `ip_local_port_range` 的下界（默认 32768）——出站连接会从
那个池子里取源端口，窗口探进去就会随机撞 `Address already in use`，所以每片宽度按并行度现算、
保证整段止于池子之前。
"""

import fcntl
import os
import socket
import tempfile

_BASE = int(os.environ.get("E2E_PORT_BASE") or 0)
_SPAN = int(os.environ.get("E2E_PORT_SPAN") or 0)

if _BASE > 0 and _SPAN > 0:
    _orig_bind = socket.socket.bind
    _cursor_path = os.path.join(tempfile.gettempdir(), f"rxray-e2e-port-cursor-{_BASE}")

    def _next_port() -> int:
        """从窗口里取下一个候选端口（跨进程唯一，靠文件锁 + 游标）。"""
        with open(_cursor_path, "a+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                raw = f.read().strip()
                cur = int(raw) if raw.isdigit() else 0
                nxt = (cur + 1) % _SPAN
                f.seek(0)
                f.truncate()
                f.write(str(nxt))
                f.flush()
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return _BASE + cur

    def _bind(self, addr):
        # 只接管「端口写 0」的调用（那就是 free_port 的探测）；具体端口的监听保持原样。
        if isinstance(addr, tuple) and len(addr) >= 2 and addr[1] == 0:
            for _ in range(_SPAN):
                port = _next_port()
                try:
                    return _orig_bind(self, (addr[0], port))
                except OSError:
                    continue
            raise OSError(f"e2e: no free port in window [{_BASE}, {_BASE + _SPAN})")
        return _orig_bind(self, addr)

    socket.socket.bind = _bind