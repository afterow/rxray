#!/usr/bin/env python3
"""批次 435：非 tcp 传输入站的 listen 行（ws / httpupgrade / xhttp / grpc / kcp / xhttp-h3）。

官方 26.11.9 各传输层绑定后打自己那行（Info）：
- `transport/internet/raw: listening tcp on <addr>`（tcp/raw 缺省）
- `transport/internet/websocket: listening tcp(for WS) on <addr>`
- `transport/internet/httpupgrade: listening tcp(for HttpUpgrade) on <addr>`
- `transport/internet/splithttp: listening tcp for XHTTP on <addr>`
- `transport/internet/splithttp: listening QUIC for XHTTP/3 on <addr>`（QUIC 不打 `listening UDP`）
- kcp：只有 `transport/internet/kcp: listening on <addr>`（kcp 是 transport 层 UDP listener，
  官方不打 proxyman 的 `listening UDP on`）
- grpc：**不打任何 listen 行**（复用共享 listener）

rxray 原来一律打 `transport/internet/raw: listening tcp on`（grpc 也打，kcp 缺 kcp 行，
h3 打成 `listening UDP`）。

# E2E_PORTS: 23561-23599
"""
import json
import os
import signal
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
UU = "11111111-1111-1111-1111-111111111111"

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


def free_port(start, span=8):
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
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def vless(tag, port, stream):
    return {"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UU}], "decryption": "none"}, "streamSettings": stream}


def cfg(b):
    tls = {"certificates": [{"certificateFile": CERT, "keyFile": KEY}], "alpn": ["h3"]}
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [
            vless("ws", b, {"network": "ws", "wsSettings": {"path": "/w"}}),
            vless("hu", b + 1, {"network": "httpupgrade", "httpupgradeSettings": {"path": "/h"}}),
            vless("xh", b + 2, {"network": "xhttp", "xhttpSettings": {"path": "/x"}}),
            vless("gp", b + 3, {"network": "grpc", "grpcSettings": {"serviceName": "s"}}),
            vless("kc", b + 4, {"network": "kcp", "kcpSettings": {}}),
            vless("h3", b + 5, {"network": "xhttp", "security": "tls", "tlsSettings": tls,
                                "xhttpSettings": {"path": "/x3"}}),
        ],
        "outbounds": [{"tag": "f", "protocol": "freedom", "settings": {}}],
    }


def run(which, b):
    bp = OFFICIAL if which == "official" else RXRAY
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    d = tempfile.mkdtemp()
    json.dump(cfg(b), open(os.path.join(d, "c.json"), "w"))
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(2.8)
    p.send_signal(signal.SIGTERM)
    return p.communicate(timeout=8)[0].splitlines(), b


def one(lines, needle):
    return [l for l in lines if needle in l]


def main():
    base = free_port(23561)
    for which in ("official", "rxray"):
        lines, b = run(which, base if which == "official" else base + 10)
        a = [f"127.0.0.1:{b+i}" for i in range(6)]
        check(f"{which} ws 行", len(one(lines, f"transport/internet/websocket: listening tcp(for WS) on {a[0]}")) == 1,
              str(one(lines, "listening")))
        check(f"{which} httpupgrade 行",
              len(one(lines, f"transport/internet/httpupgrade: listening tcp(for HttpUpgrade) on {a[1]}")) == 1, "")
        check(f"{which} xhttp 行",
              len(one(lines, f"transport/internet/splithttp: listening tcp for XHTTP on {a[2]}")) == 1, "")
        check(f"{which} xhttp-h3 行",
              len(one(lines, f"transport/internet/splithttp: listening QUIC for XHTTP/3 on {a[5]}")) == 1,
              str(one(lines, "QUIC")))
        check(f"{which} grpc 不打 listen 行",
              len(one(lines, f"listening tcp on {a[3]}")) + len(one(lines, f"listening UDP on {a[3]}")) == 0,
              str(one(lines, a[3])))
        check(f"{which} kcp 无 UDP 监听行", len(one(lines, f"listening UDP on {a[4]}")) == 0, "")
        check(f"{which} kcp 的 kcp 行", len(one(lines, f"transport/internet/kcp: listening on {a[4]}")) == 1, "")
        check(f"{which} h3 不打 listening UDP", len(one(lines, f"transport/internet/udp: listening UDP on {a[5]}")) == 0,
              str(one(lines, f"listening UDP on {a[5]}")))
        check(f"{which} 不再有裸 tcp 行冒充非 tcp 传输",
              sum(len(one(lines, f"transport/internet/raw: listening tcp on {x}")) for x in (a[0], a[1], a[2], a[5])) == 0,
              str(one(lines, "listening tcp on")))
        # 26.12.22 起官方不再打 stream worker 行。
        workers = one(lines, "creating stream worker on")
        check(f"{which} 无 stream worker 行", len(workers) == 0, str(workers))
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()
