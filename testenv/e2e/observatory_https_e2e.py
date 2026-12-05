#!/usr/bin/env python3
"""批次 450 e2e：observatory 的 https 探活（TLS 握手失败文案）。

官方 `app/observatory/observer.go` 用 Go `http.Client` 发 GET，https 走 TLS；
服务端用明文 HTTP 回包时错误为
`http: server gave HTTP response to HTTPS clientwith outbound handler report underlying connection failed > app/observatory: failed to produce report`。
http 探活仍应打 alive。本脚本对官方与 rxray 各跑一遍，按去时间戳后的 dead 行逐字比对。
"""
import os, json

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET") or os.path.join(ROOT, "bin")

ok = 0
fail = 0
FAILS = []


def check(label, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        FAILS.append(f"{label}: {detail}")
        print(f"FAIL {label}: {detail}")


def plain_http(port):
    """只说明文 HTTP 的端口：https 探活必在 TLS 握手阶段失败。"""
    s = socket.socket()
    s.setsockopt(socket.socket and socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    c.recv(4096)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(binary, probe, wait=5.0):
    d = tempfile.mkdtemp()
    log = os.path.join(d, "e.log")
    cfg = {
        "log": {"loglevel": "info", "access": "none", "error": log},
        "observatory": {"subjectSelector": ["direct"], "probeURL": probe, "probeInterval": "2s"},
        "inbounds": [{"protocol": "socks", "port": free_port(), "listen": "127.0.0.1"}],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }
    f = os.path.join(d, "c.json")
    open(f, "w").write(json.dumps(cfg))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([binary, "run", "-c", f], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(wait)
    p.terminate()
    try:
        p.wait(6)
    except subprocess.TimeoutExpired:
        p.kill()
    txt = open(log).read() if os.path.exists(log) else ""
    out = []
    for l in txt.splitlines():
        if "app/observatory:" in l:
            out.append(l[l.index("app/observatory:"):])
    return out


def main():
    srv = plain_http(free_port())
    port = srv.getsockname()[1]
    cases = [
        ("https-plain", f"https://127.0.0.1:{port}/x", "dead"),
        ("http-ok", f"http://127.0.0.1:{port}/x", "alive"),
    ]
    for name, probe, kind in cases:
        off = run(OFFICIAL, probe)
        rx = run(RXRAY, probe)
        o = [l for l in off if " is dead" in l] if kind == "dead" else [l for l in off if " is alive" in l]
        r = [l for l in rx if " is dead" in l] if kind == "dead" else [l for l in rx if " is alive" in l]
        check(f"{name} 双端都有行", bool(o) and bool(r), f"off={len(o)} rx={len(r)}")
        if kind == "dead":
            want = ('app/observatory: the outbound direct is dead: GET request failed:'
                    'app/observatory: outbound failed to relay connection > Get "%s": '
                    "http: server gave HTTP response to HTTPS client"
                    "with outbound handler report underlying connection failed > "
                    "app/observatory: failed to produce report" % probe)
            check(f"{name} rxray 文案", any(l.endswith(want) for l in r), (r[:1] or [""])[0][:300])
            check(f"{name} 官方同文案", any(l.endswith(want) for l in o), (o[:1] or [""])[0][:300])
        else:
            check(f"{name} rxray alive 格式", any(l.startswith("app/observatory: the outbound direct is alive:") for l in r))
            check(f"{name} 官方 alive 格式", any(l.startswith("app/observatory: the outbound direct is alive:") for l in o))
    srv.close()
    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
