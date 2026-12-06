#!/usr/bin/env python3
"""access 行的 Detour 段用配置里真实 tag（批次 383）+ logger 初始化的错误链。

官方 `common/log/access.go::AccessMessage.String()` 只在 `Detour` 非空时打 `[...]`；
`app/dispatcher/default.go` 里 `inTag`/出站 tag 都取自配置，缺省是空串：
  - 入站无 tag、出站无 tag → 整段不打印；
  - 只有出站 tag → `[<out>]`；
  - 两边都有 → `[<in> >> <out>]`。

logger 初始化失败（`log.New` 在 `core.New` 之前）：
  - access/error 打不开 → `main: failed to create server > app/log: failed to initialize
    access|error logger > open <path>: <go errno>`；
  - `maskAddress` 非法 → `... > app/log: Log Mask: ipv4 mask must be divisible by 8 and between 0-32`。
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


def access_line(mode, port_in, port_back):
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
    inb = {
        "listen": "127.0.0.1",
        "port": port_in,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1", "port": port_back, "network": "tcp"},
    }
    out = {"protocol": "freedom"}
    if mode in ("intag", "both"):
        inb["tag"] = "doko-in"
    if mode in ("outtag", "both"):
        out["tag"] = "freedom-out"
    cfg = {"log": {"loglevel": "warning", "access": acc}, "inbounds": [inb], "outbounds": [out]}
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([BIN, "run", "-c", path], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1.6)
    try:
        s = socket.create_connection(("127.0.0.1", port_in), 3)
        s.sendall(b"hi")
        s.settimeout(3)
        s.recv(10)
        s.close()
    except Exception:
        pass
    time.sleep(0.7)
    proc.terminate()
    try:
        proc.communicate(timeout=5)
    except Exception:
        proc.kill()
    srv.close()
    text = open(acc).read() if os.path.exists(acc) else ""
    for line in text.splitlines():
        if " accepted " in line:
            return line.split(" ", 2)[2]
    return ""


def start_err(cfg_obj):
    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg_obj, f)
    p = subprocess.run([BIN, "run", "-c", path], capture_output=True, text=True, timeout=30)
    lines = [l for l in ((p.stdout or "") + (p.stderr or "")).splitlines() if l.startswith("Failed to start:")]
    return p.returncode, (lines[0] if lines else "")


def main():
    # 1) 四种 tag 组合
    line = access_line("notag", 18771, 18772)
    check("notag", line.endswith("accepted tcp:127.0.0.1:18772"), line)
    line = access_line("intag", 18773, 18774)
    check("intag-only", line.endswith("accepted tcp:127.0.0.1:18774"), line)
    line = access_line("outtag", 18775, 18776)
    check("outtag-only", line.endswith("accepted tcp:127.0.0.1:18776 [freedom-out]"), line)
    line = access_line("both", 18777, 18778)
    check("both", line.endswith("accepted tcp:127.0.0.1:18778 [doko-in >> freedom-out]"), line)

    # 2) logger 初始化错误链
    rc, line = start_err({
        "log": {"loglevel": "warning", "access": "/proc/nonexistent/acc.log"},
        "inbounds": [{"port": 12446, "protocol": "socks"}],
        "outbounds": [{"protocol": "freedom"}],
    })
    check("access-open-fails", rc == 23 and line ==
          "Failed to start: main: failed to create server > app/log: failed to initialize access "
          "logger > open /proc/nonexistent/acc.log: no such file or directory", f"rc={rc} {line}")

    rc, line = start_err({
        "log": {"loglevel": "warning", "error": "/proc/nonexistent/err.log"},
        "inbounds": [{"port": 12447, "protocol": "socks"}],
        "outbounds": [{"protocol": "freedom"}],
    })
    check("error-open-fails", rc == 23 and line ==
          "Failed to start: main: failed to create server > app/log: failed to initialize error "
          "logger > open /proc/nonexistent/err.log: no such file or directory", f"rc={rc} {line}")

    rc, line = start_err({
        "log": {"loglevel": "warning", "access": "/tmp"},
        "inbounds": [{"port": 12448, "protocol": "socks"}],
        "outbounds": [{"protocol": "freedom"}],
    })
    check("access-is-dir", rc == 23 and line ==
          "Failed to start: main: failed to create server > app/log: failed to initialize access "
          "logger > open /tmp: is a directory", f"rc={rc} {line}")

    rc, line = start_err({
        "log": {"loglevel": "warning", "maskAddress": "3"},
        "inbounds": [{"port": 12449, "protocol": "socks"}],
        "outbounds": [{"protocol": "freedom"}],
    })
    check("mask-invalid", rc == 23 and line ==
          "Failed to start: main: failed to create server > app/log: Log Mask: ipv4 mask must be "
          "divisible by 8 and between 0-32", f"rc={rc} {line}")

    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
