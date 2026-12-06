#!/usr/bin/env python3
"""批次 423：dokodemo-door 入站的 `processing connection from` / `received request` 两行，以及 `loglevel` 生效。

官方 26.11.9（`proxy/dokodemo/dokodemo.go:145-152`）：
- `[Debug] [<id>] proxy/dokodemo: processing connection from: <peer>`（accept 后立即）
- `[Info] [<id>] proxy/dokodemo: received request for <peer>`（access 消息之后、分发之前）
- 两行与 `proxy/freedom: connection opened …` 同 ctx id；`loglevel: warning` 时 Debug 行消失。

rxray 原来：两行都缺；且 `log.loglevel` 被 `jsonspan::normalize_struct_keys` 改写成 `logLevel`
后 `LogSettings` 反序列化失配，配置成 `debug` 也按 `info` 过滤（Debug 行永远不出现）。

# E2E_PORTS: 22956-22969
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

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


def free_port(start):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def tcp_echo(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        try:
            d = c.recv(1024)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        finally:
            c.close()
    s.close()


def run(which, level, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    sport = free_port(22956)
    cfg = {
        "log": {"loglevel": level, "access": "", "error": ""},
        "inbounds": [{"tag": "doko", "listen": "127.0.0.1", "port": sport,
                      "protocol": "dokodemo-door",
                      "settings": {"address": "127.0.0.1", "port": echo, "network": "tcp"}}],
        "outbounds": [{"tag": "f", "protocol": "freedom", "settings": {}}],
    }
    d = tempfile.mkdtemp()
    json.dump(cfg, open(os.path.join(d, "s.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.6)
    try:
        s = socket.create_connection(("127.0.0.1", sport), timeout=4)
        s.settimeout(4)
        s.sendall(b"PING")
        got = s.recv(64)
        peer = s.getsockname()
        s.close()
    except OSError:
        got, peer = b"", None
    time.sleep(1.0)
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    return got, peer, lines


ID = re.compile(r"\[(\d+)\]")


def find(lines, needle):
    return [l for l in lines if needle in l]


def idof(line):
    m = ID.search(line)
    return m.group(1) if m else None


def main():
    stop = threading.Event()
    echo = free_port(22966)
    threading.Thread(target=tcp_echo, args=(echo, stop), daemon=True).start()

    for which in ("official", "rxray"):
        print(f"== {which}")
        got, peer, lines = run(which, "debug", echo)
        proc = find(lines, "proxy/dokodemo: processing connection from:")
        req = find(lines, "proxy/dokodemo: received request for")
        opened = find(lines, "proxy/freedom: connection opened")
        check(f"{which} debug 回包", got == b"ECHO:PING", repr(got))
        check(f"{which} processing 行存在且带 Debug",
              len(proc) == 1 and "[Debug]" in proc[0], str(proc))
        check(f"{which} processing 指向本次来源",
              proc and peer is not None and f"from: 127.0.0.1:{peer[1]}" in proc[0], str(proc))
        check(f"{which} received request 行存在且带 Info",
              len(req) == 1 and "[Info]" in req[0], str(req))
        check(f"{which} received request 指向本次来源",
              req and peer is not None and req[0].endswith(f"for 127.0.0.1:{peer[1]}"), str(req))
        check(f"{which} processing 在 received 之前",
              proc and req and lines.index(proc[0]) < lines.index(req[0]), "")
        check(f"{which} 两行与 freedom opened 同 id",
              proc and req and opened and idof(proc[0]) == idof(req[0]) == idof(opened[0]),
              f"{idof(proc[0]) if proc else None}/{idof(req[0]) if req else None}/{idof(opened[0]) if opened else None}")

        # `loglevel: warning` 下 Debug 行必须消失（rxray 原来无论配置什么都按 info 过滤）
        got, peer, lines = run(which, "warning", echo)
        proc = find(lines, "proxy/dokodemo: processing connection from:")
        check(f"{which} warning 下无 Debug processing 行", got == b"ECHO:PING" and proc == [], str(proc))

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
