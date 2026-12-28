#!/usr/bin/env python3
"""access 行的 detour 分隔符三态（官方 `app/dispatcher/default.go`）。

官方 `AccessMessage.Detour` 的拼法：
  - `==>`：平台注入的强制出站（`session.GetForcedOutboundTagFromContext`，rxray 无此层）
  - `->`：`router.PickRoute` 命中规则（isPickRoute == 2）
  - `>>`：没命中规则、落到默认出站
rxray 在批次 549 之前一律写 `>>`，这里用两个只有 routing 差别的配置把三种情形钉住，
并和官方二进制逐字对拍。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
fail = 0


def check(name, ok, detail=""):
    global fail
    if ok:
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            c, _ = self.s.accept()
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()


def run_one(binary, acc, echo_port, with_rule):
    socks_port = free_port()
    cfg = {
        "log": {"loglevel": "info", "access": acc},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [{"protocol": "freedom", "tag": "f"}, {"protocol": "blackhole", "tag": "bh"}],
    }
    if with_rule:
        cfg["routing"] = {
            "rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": "f"}]
        }
    fd, path = tempfile.mkstemp(suffix=".json", prefix="arrow-")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    try:
        if os.path.exists(acc):
            os.remove(acc)
    except OSError:
        pass
    log = open("/tmp/access_detour_arrow.log", "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), 0.3).close()
                break
            except OSError:
                time.sleep(0.05)
        s = socket.create_connection(("127.0.0.1", socks_port), 5)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big")
        )
        rep = s.recv(10)
        assert len(rep) >= 2 and rep[1] == 0, rep
        s.sendall(b"arrow")
        assert s.recv(16) == b"arrow"
        s.close()
        time.sleep(0.6)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        os.unlink(path)
    with open(acc, "r", errors="replace") as f:
        return f.read()


def main():
    echo = Echo()
    hit = run_one(RXRAY, "/tmp/arrow-hit.log", echo.port, True)
    miss = run_one(RXRAY, "/tmp/arrow-miss.log", echo.port, False)
    check("命中规则用 `->`", f"[socks-in -> f]" in hit, hit)
    check("未命中用 `>>`", f"[socks-in >> f]" in miss, miss)
    check("两种情形都不出现 `==>`", "==>" not in hit and "==>" not in miss)

    if os.path.exists(OFFICIAL):
        off = run_one(OFFICIAL, "/tmp/arrow-off.log", echo.port, True)
        rx = [
            l.split(" accepted ", 1)[1]
            for l in hit.strip().splitlines()
            if " accepted " in l
        ]
        of = [
            l.split(" accepted ", 1)[1]
            for l in off.strip().splitlines()
            if " accepted " in l
        ]
        check("与官方 detour 逐字一致", rx and rx[-1] == (of[-1] if of else ""), f"{rx} vs {of}")
    echo.s.close()
    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
