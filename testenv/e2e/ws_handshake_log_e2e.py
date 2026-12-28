#!/usr/bin/env python3
"""批次 395：ws 入站握手失败的日志行。

官方 `transport/internet/websocket` 的三类文本（26.11.9 实测）：

| 场景 | 官方文本 |
| --- | --- |
| path 不匹配 | `transport/internet/websocket: failed to validate path, request:/bad, config:/ws` |
| 缺 `Connection: Upgrade` | `transport/internet/websocket: failed to convert to WebSocket connection > websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Connection' header` |
| 缺 `Sec-WebSocket-Key` | `transport/internet/websocket: failed to convert to WebSocket connection > websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be Base64 encoded value of 16-byte in length` |
| 连头都没发完就断 | 不打印 |

rxray 原来一律往 stderr 打 `rxray: ws handshake error from <peer>: …`，而且**没有做 path 校验**（
`/bad` 会被当成正常 ws 连接交给 vless）。本批补上 path 校验并把这三类改走 logsink。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 19501-19504
PORTS = {"badpath": 19501, "noupgrade": 19502, "nokey": 19503, "empty": 19504}

REQUEST = {
    "badpath": "GET /bad HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    "noupgrade": "GET /ws HTTP/1.1\r\nHost: h\r\n\r\n",
    "nokey": "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Version: 13\r\n\r\n",
    "empty": "",
}

CFG = {
    "log": {"loglevel": "debug", "access": "none", "error": ""},
    "inbounds": [{"tag": "in-" + n, "listen": "127.0.0.1", "port": p, "protocol": "vless",
                  "settings": {"clients": [{"id": UU}], "decryption": "none"},
                  "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}}}
                 for n, p in PORTS.items()],
    "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
}

TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d{6,}\]")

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


def norm(line):
    s = SID.sub("[<id>]", TS.sub("<ts>", line))
    s = s.replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def run(bin_path):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(CFG, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    lines = []
    try:
        time.sleep(1.6)
        for n, port in PORTS.items():
            s = socket.create_connection(("127.0.0.1", port), timeout=4)
            if REQUEST[n]:
                s.sendall(REQUEST[n].encode())
                s.settimeout(2)
                try:
                    s.recv(200)
                except OSError:
                    pass
            else:
                time.sleep(0.3)
            s.close()
        time.sleep(1.0)
    finally:
        p.terminate()
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        os.unlink(f.name)
    for l in out.decode(errors="replace").splitlines():
        if "transport/internet/websocket:" in l and "listening" not in l:
            # 26.12.22 起官方在 SIGTERM 关监听时会多打几行 `failed to serve http for
            # WebSocket > http: Server closed`；条数随 worker 数与时序浮动，本仓退出路径
            # 不经过 http.Serve 返回，不逐字复刻这类退出噪声。
            if "Server closed" in l:
                continue
            lines.append(norm(l))
    return sorted(lines), err.decode(errors="replace")


WANT = {
    "badpath": "transport/internet/websocket: failed to validate path, request:/bad, config:/ws",
    "noupgrade": "transport/internet/websocket: failed to convert to WebSocket connection > "
                 "websocket: the client is not using the websocket protocol: "
                 "'upgrade' token not found in 'Connection' header",
    "nokey": "transport/internet/websocket: failed to convert to WebSocket connection > "
             "websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be "
             "Base64 encoded value of 16-byte in length",
}


def main():
    a_lines, a_err = run(OFFICIAL)
    b_lines, b_err = run(RXRAY)
    check("官方: 3 行 ws 日志", len(a_lines) == 3, f"got={a_lines}")
    check("rxray: 3 行 ws 日志", len(b_lines) == 3, f"got={b_lines}")
    for n, want in WANT.items():
        check(f"官方: {n} 行文本", want in a_lines, f"\nwant={want}\ngot={a_lines}")
        check(f"rxray: {n} 行文本", want in b_lines, f"\nwant={want}\ngot={b_lines}")
    check("两侧行集合相同", a_lines == b_lines, f"\noff={a_lines}\nrx={b_lines}")
    check("半开连接（empty）两侧都不打印",
          not any("websocket:" in l and "connection ends" in l for l in a_lines + b_lines),
          f"off={a_lines}\nrx={b_lines}")
    check("官方 stderr 空", a_err.strip() == "", f"stderr={a_err[-200:]}")
    check("rxray stderr 无 ws handshake error", "ws handshake error" not in b_err,
          f"stderr={b_err[-200:]}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
