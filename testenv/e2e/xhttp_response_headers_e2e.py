#!/usr/bin/env python3
"""批次 430：xhttp 入站响应侧（CORS / X-Padding / OPTIONS 预检 / 下载方向）。

官方 splithttp/hub.go 的顺序与文案：
- `WriteResponseHeader`：`Access-Control-Allow-Origin`（有 Origin 回显，否则 `*`）；
  任一 placement 用 cookie 时 `Access-Control-Allow-Credentials: true`；
- `ApplyXPaddingToResponse`：默认 `X-Padding: <100..1000 个 X>`
- CORS 预检（`OPTIONS` + `Access-Control-Request-Method`）→ 200 空体，带
  `Access-Control-Allow-Methods` / `Access-Control-Allow-Headers`（缺省是 `*`）；
- 之后 `sessionId == ""` 的 stream-one 下，`POST` 意外的方法全部进下载方向：200 +
  `Content-Type: text/event-stream`（`noSSEHeader` 时整条不发）+
  `Cache-Control: no-store` + `X-Accel-Buffering: no`，长挂不关。

rxray 原来对非 POST 一律 `xhttp: unexpected method <M>`，也没有任何 CORS / X-Padding 响应头。

# E2E_PORTS: 23171-23199
"""
import json
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UU = "11111111-1111-1111-1111-111111111111"
PAD = "a" * 200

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
    for p in range(start, start + 30):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def cfg(port, extra=None):
    xs = {"path": "/xh", "mode": "stream-one"}
    xs.update(extra or {})
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
                      "settings": {"clients": [{"id": UU}], "decryption": "none"},
                      "streamSettings": {"network": "xhttp", "xhttpSettings": xs}}],
        "outbounds": [{"tag": "f", "protocol": "freedom"}],
    }


def req(port, method, extra=""):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(f"{method} /xh/?x_padding={PAD} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{extra}\r\n".encode())
    s.settimeout(1.5)
    head = b""
    try:
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                break
            head += d
    except socket.timeout:
        pass
    s.close()
    lines = head.decode(errors="replace").split("\r\n")
    status = lines[0] if lines else ""
    hdrs = {}
    for l in lines[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return status, hdrs


def run(which, extra=None, base=23171):
    bp = OFFICIAL if which == "official" else RXRAY
    port = free_port(base)
    d = tempfile.mkdtemp()
    json.dump(cfg(port, extra), open(os.path.join(d, "c.json"), "w"))
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    time.sleep(1.6)
    try:
        out = {
            "get": req(port, "GET"),
            "origin": req(port, "GET", "Origin: https://a.example\r\n"),
            "put": req(port, "PUT"),
            "pre": req(port, "OPTIONS", "Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: X-Pad\r\n"),
            "plain": req(port, "OPTIONS"),
        }
    finally:
        time.sleep(0.5)
        p.terminate()
        try:
            _, err = p.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
            err = ""
    return out, (err or "")


def main():
    for which in ("official", "rxray"):
        out, logs = run(which)
        for k, (status, h) in out.items():
            check(f"{which} {k} 200", status.startswith("HTTP/1.1 200"), status)
        g = out["get"][1]
        check(f"{which} ACAO 默认 *", g.get("access-control-allow-origin") == "*", g.get("access-control-allow-origin"))
        check(f"{which} 下载方向 SSE", g.get("content-type") == "text/event-stream", g.get("content-type"))
        check(f"{which} no-store", g.get("cache-control") == "no-store", g.get("cache-control"))
        check(f"{which} X-Accel-Buffering", g.get("x-accel-buffering") == "no", g.get("x-accel-buffering"))
        pad = g.get("x-padding", "")
        check(f"{which} X-Padding 100..1000 个 X", 100 <= len(pad) <= 1000 and set(pad) <= {"X"},
              f"len={len(pad)}")
        check(f"{which} Origin 回显", out["origin"][1].get("access-control-allow-origin") == "https://a.example",
              out["origin"][1].get("access-control-allow-origin"))
        check(f"{which} 预检 Allow-Methods", out["pre"][1].get("access-control-allow-methods") == "POST",
              out["pre"][1].get("access-control-allow-methods"))
        check(f"{which} 预检 Allow-Headers", out["pre"][1].get("access-control-allow-headers") == "X-Pad",
              out["pre"][1].get("access-control-allow-headers"))
        check(f"{which} 预检无 body 头", "content-type" not in out["pre"][1], str(out["pre"][1]))
        check(f"{which} 裸 OPTIONS 也开流", out["plain"][1].get("content-type") == "text/event-stream",
              out["plain"][1].get("content-type"))
        check(f"{which} PUT 也开流", out["put"][1].get("content-type") == "text/event-stream",
              out["put"][1].get("content-type"))
        check(f"{which} 无 unsupported method 日志", "unsupported method" not in logs,
              [l for l in logs.splitlines() if "unsupported" in l])

    for which in ("official", "rxray"):
        out, _ = run(which, {"sessionPlacement": "cookie", "seqPlacement": "cookie"}, 23181)
        check(f"{which} cookie 放置 ACAC", out["get"][1].get("access-control-allow-credentials") == "true",
              str(out["get"][1]))

    for which in ("official", "rxray"):
        out, _ = run(which, {"noSSEHeader": True}, 23191)
        check(f"{which} noSSEHeader 不发 Content-Type", "content-type" not in out["get"][1],
              str(out["get"][1]))

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
