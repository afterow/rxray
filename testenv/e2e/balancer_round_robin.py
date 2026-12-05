#!/usr/bin/env python3
"""balancer 的 `roundRobin` 策略：按 selector 顺序循环选成员。

官方 `app/router/strategy_roundrobin.go` 用一个原子计数按 `(index+1) % len` 轮转；
rxray 之前把 `roundRobin` 归到随机分支，配置能过但选路是随机的。这里用一条
socks 入站 + 三个 freedom 出站（o1/o2/o3）+ roundRobin balancer，连发 6 条 TCP，
从 access 日志的 `[in -> oN]` 序列看是否严格按 o1→o2→o3 循环。
"""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
TS = re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+")
TAG = re.compile(r"\[in -> (o\d)\]")
N = 6


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def tcp_echo(port, stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    srv.settimeout(0.3)

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return

            def serve(c=c):
                try:
                    c.settimeout(3)
                    c.sendall(b"rr-ok")
                    c.recv(64)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=serve, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def socks_connect(port, target_port):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.settimeout(3)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 10 or rep[1] != 0:
        s.close()
        return b""
    data = s.recv(16)
    s.close()
    return data


def run(binpath):
    d = tempfile.mkdtemp(prefix="rr-")
    port = free_port()
    echo_port = free_port()
    stop = threading.Event()
    echo = tcp_echo(echo_port, stop)
    cfg = {
        "log": {"loglevel": "warning", "access": "acc.log", "error": ""},
        "inbounds": [
            {
                "tag": "in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": t,
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]},
            }
            for t in ("o1", "o2", "o3")
        ],
        "routing": {
            "balancers": [
                {"tag": "b", "selector": ["o1", "o2", "o3"], "strategy": {"type": "roundRobin"}}
            ],
            "rules": [{"inboundTag": ["in"], "balancerTag": "b"}],
        },
    }
    f = os.path.join(d, "c.json")
    json.dump(cfg, open(f, "w"))
    out = open(os.path.join(d, "l.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", f], stdout=out, stderr=subprocess.STDOUT, cwd=d)
    time.sleep(1.3)
    got = []
    for _ in range(N):
        got.append(socks_connect(port, echo_port))
        time.sleep(0.15)
    time.sleep(0.6)
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(4)
    except Exception:
        p.kill()
    out.close()
    echo.close()
    stop.set()
    accp = os.path.join(d, "acc.log")
    acc = open(accp).read() if os.path.exists(accp) else ""
    seq = [m.group(1) for m in TAG.finditer(TS.sub("", acc))]
    return got, seq


ok = fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


off_data, off_seq = run(OFFICIAL)
rx_data, rx_seq = run(RXRAY)

check("官方 6 条都拿到回声", off_data == [b"rr-ok"] * N, off_data)
check("rxray 6 条都拿到回声", rx_data == [b"rr-ok"] * N, rx_data)
check("官方选路是 o1→o2→o3 循环", off_seq == ["o1", "o2", "o3"] * 2, off_seq)
check("rxray 选路与官方一致", rx_seq == off_seq, f"official={off_seq} rxray={rx_seq}")

print(f"RESULT ok={ok} fail={fail}")
sys.exit(0 if fail == 0 else 1)
