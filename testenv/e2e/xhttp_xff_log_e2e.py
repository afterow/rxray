#!/usr/bin/env python3
"""批次 427：xhttp 入站 `X-Forwarded-For` 的两条日志（Warning / Error）与错误回退静默。

官方 `common/protocol/http/headers.go::ApplyTrustedXForwardedFor`（`hub.go:182` 调用）：
- `X-Forwarded-For` 为空 → 直接用真实 peer，不打日志；
- `trustedXForwardedFor` 为空 → `[Warning] common/protocol/http: received "X-Forwarded-For" from <peer>
  but "sockopt.trustedXForwardedFor" is not configured; ignoring it and using the real remote address`；
- 配了信任头但该头没出现 → `[Error] common/protocol/http: ignored potentially forged "X-Forwarded-For"
  from <peer>: <value>`；
- 信任头确实出现 → 采信首段 IP（端口 0），不打日志。
两条都挂在 `context.Background()` 上（没有 `[<id>]` 前缀）。

rxray 原来：xhttp 入站根本没有这两行（XFF 求值排在 method 校验之后，且文案没有包名），
另外不支持的请求会往 stderr 打 `rxray: xhttp error from <peer>: …`。

# E2E_PORTS: 23085-23099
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
UU = "11111111-1111-1111-1111-111111111111"
XFF = "203.0.113.7"
PORTS = {"none": 23085, "forged": 23087, "trusted": 23089, "absent": 23091}

ok = 0
fail = 0
TS = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} ")


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(start, span=15):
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


def run(which, mode, port):
    bp = OFFICIAL if which == "official" else RXRAY
    sockopt = {"none": {}, "forged": {"trustedXForwardedFor": ["X-Real-IP"]},
               "trusted": {"trustedXForwardedFor": ["X-Forwarded-For"]}, "absent": {}}[mode]
    cfg = {"log": {"loglevel": "debug", "access": "none", "error": ""},
           "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "vless",
                         "settings": {"clients": [{"id": UU}], "decryption": "none"},
                         "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/xh"},
                                            "sockopt": sockopt}}],
           "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}]}
    d = tempfile.mkdtemp()
    json.dump(cfg, open(os.path.join(d, "s.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    lines = []
    threading.Thread(target=lambda: [lines.append(x.rstrip()) for x in p.stdout], daemon=True).start()
    time.sleep(1.6)
    xff_header = "" if mode == "absent" else f"X-Forwarded-For: {XFF}\r\n"
    # padding 走 query（默认 `x_padding`，100-1000 字节），否则官方在 XFF 之前就 400 掉。
    req = (f"GET /xh/?x_padding={'p' * 400} HTTP/1.1\r\nHost: h\r\n{xff_header}\r\n")
    s = socket.create_connection(("127.0.0.1", port), timeout=4)
    s.sendall(req.encode())
    s.settimeout(1.5)
    try:
        s.recv(300)
    except OSError:
        pass
    peer_port = s.getsockname()[1]
    s.close()
    time.sleep(1.2)
    p.terminate()
    try:
        p.wait(timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
    return peer_port, lines


def xff_lines(lines):
    return [l for l in lines if 'X-Forwarded-For' in l]


def main():
    for mode in ("none", "forged", "trusted", "absent"):
        print(f"== {mode}")
        for which in ("official", "rxray"):
            port = free_port(PORTS[mode] if which == "official" else PORTS[mode] + 1)
            peer_port, lines = run(which, mode, port)
            peer = f"127.0.0.1:{peer_port}"
            got = xff_lines(lines)
            check(f"{which} {mode} 无 stderr 回退行", not any("rxray: xhttp error from" in l for l in lines),
                  str([l for l in lines if "rxray: xhttp" in l]))
            if mode == "none":
                check(f"{which} {mode} 一条 Warning", len(got) == 1 and "[Warning]" in got[0], str(got))
                body = TS.sub("", got[0]) if got else ""
                want = (f'common/protocol/http: received "X-Forwarded-For" from {peer} but '
                        f'"sockopt.trustedXForwardedFor" is not configured; ignoring it and using the real remote address')
                check(f"{which} {mode} Warning 文案", body == f"[Warning] {want}", body)
                check(f"{which} {mode} 无 [id] 前缀", not re.match(r"[\[]\d+\] ", body), body)
            elif mode == "forged":
                check(f"{which} {mode} 一条 Error", len(got) == 1 and "[Error]" in got[0], str(got))
                body = TS.sub("", got[0]) if got else ""
                want = f'common/protocol/http: ignored potentially forged "X-Forwarded-For" from {peer}: {XFF}'
                check(f"{which} {mode} Error 文案", body == f"[Error] {want}", body)
                check(f"{which} {mode} 无 [id] 前缀", not re.match(r"[\[]\d+\] ", body), body)
            elif mode == "trusted":
                check(f"{which} {mode} 采信信任头时不打日志", got == [], str(got))
            else:
                check(f"{which} {mode} 没带 XFF 时不打日志", got == [], str(got))

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
