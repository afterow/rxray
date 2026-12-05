#!/usr/bin/env python3
"""`log.maskAddress` 运行期打码（批次 382），官方 `app/log/log.go`：
`half` → IPv4 保留前两段、IPv6 掩到 /32；`"/8+/32"` → IPv4 只留首段；
非法值（如 `"3"`）在 logger 初始化时报错并让进程启动失败。

断言：
  1. `half`：dokodemo 入站的 access 行里源/目标都变成 `127.0.*.*`；
  2. `"/8+/32"`：变成 `127.*.*.*`；
  3. `maskAddress="3"`：启动失败，stderr 含
     `app/log: Log Mask: ipv4 mask must be divisible by 8 and between 0-32`。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def run_case(mask, port_listen, port_back):
    tmp = tempfile.mkdtemp()
    acc = os.path.join(tmp, "acc.log")
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port_back))
    srv.listen(4)

    def echo():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.sendall(c.recv(100))
            except Exception:
                pass
            finally:
                c.close()

    threading.Thread(target=echo, daemon=True).start()
    cfg = {
        "log": {"loglevel": "warning", "access": acc, "maskAddress": mask},
        "inbounds": [{
            "tag": "dokodemo-in",
            "listen": "127.0.0.1",
            "port": port_listen,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "port": port_back, "network": "tcp"},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([BIN, "run", "-c", path], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1.6)
    try:
        s = socket.create_connection(("127.0.0.1", port_listen), 3)
        s.sendall(b"hi")
        s.settimeout(3)
        s.recv(10)
        s.close()
    except Exception:
        pass
    time.sleep(0.8)
    proc.terminate()
    try:
        out = proc.communicate(timeout=5)[0]
    except Exception:
        proc.kill()
        out = ""
    srv.close()
    text = open(acc).read() if os.path.exists(acc) else ""
    return text, out


def run_bad(mask):
    tmp = tempfile.mkdtemp()
    cfg = {
        "log": {"loglevel": "warning", "maskAddress": mask},
        "inbounds": [{"port": 39151, "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.run([BIN, "run", "-c", path], capture_output=True, text=True, timeout=30)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main():
    # 1) half
    text, out = run_case("half", 39152, 39153)
    line = [l for l in text.splitlines() if "accepted" in l]
    check("half-access-line", bool(line) and "127.0.*.*" in line[0]
          and "127.0.0.1" not in line[0], f"{line} | {out}")
    # 2) /8+/32
    text, out = run_case("/8+/32", 39154, 39155)
    line = [l for l in text.splitlines() if "accepted" in l]
    check("slash8-access-line", bool(line) and "127.*.*.*" in line[0], f"{line} | {out}")
    # 3) 非法值启动失败
    rc, out = run_bad("3")
    check("bad-mask-fails",
          rc == 23 and out.strip().endswith(
              "Failed to start: main: failed to create server > app/log: Log Mask: "
              "ipv4 mask must be divisible by 8 and between 0-32"),
          f"rc={rc} out={out}")
    global ok, fail
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
