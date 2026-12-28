#!/usr/bin/env python3
"""9-221 freedom 出站 `sockopt.dialerProxy`（把拨号交给另一个 outbound）。

官方 `transport/internet/dialer.go`：`len(sockopt.DialerProxy) > 0` 时 `obm.GetHandler(tag)`
再 `redirect()`；同时 `proxy/freedom/freedom.go` 的 `Init` 在 `usesDialerProxy` 为真时
**不建 finalRules**，有配置才打一条
`The "finalRules" setting is ignored when "sockopt.dialerProxy" is set, ...`。
rxray 之前 freedom 侧完全不看这个字段（masque 侧批次 201 已接）。

A. `dialerProxy:"hop"`（hop 是 socks 出站）→ 200，日志有 `redirecting request` 与 warning；
B. 同配置把 hop 停掉 → 必须拨不通（反向证明链真的走 hop）；
C. `dialerProxy:"ghost"` → 失败且日志有 `there is no outbound handler for dialerProxy`；
D. 不配 dialerProxy → 直拨 200（对照）。

`RXRAY_BIN=testenv/bin/xray` 跑官方二进制做同口径对照。
"""

import functools
import http.server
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

WEB = 12689
HOP = 12690
SOCKS = 12691
SOCKS_DIRECT = 12692

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def spawn(cfg, log):
    p = subprocess.Popen([BIN, "run", "-c", write_cfg(cfg)],
                         stdout=open(log, "a"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def hop_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def client_cfg(socks_port, dialer_proxy):
    ss = {"sockopt": {"dialerProxy": dialer_proxy}} if dialer_proxy else None
    out = {"tag": "f", "protocol": "freedom",
           # 配了 dialerProxy 时官方忽略这份 finalRules 并打 warning；这里特意带上以验证文案。
           "settings": {"finalRules": [{"action": "allow"}]}}
    if ss:
        out["streamSettings"] = ss
    outs = [out]
    if dialer_proxy == "hop":
        outs.append({"tag": "hop", "protocol": "socks",
                     "settings": {"address": "127.0.0.1", "port": HOP}})
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        # 默认出站 = 第一条：必须是带 dialerProxy 的 freedom。
        "outbounds": outs,
    }


def socks_connect(socks_port, host, port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, tries=2, timeout=12):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(socks_port, "127.0.0.1", WEB, timeout)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(timeout)
            while True:
                try:
                    chunk = s.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            s.close()
            last = data
            if b"200 OK" in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.4)
    return last


def run_case(dialer_proxy, socks_port, start_hop=True):
    global procs
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    hop_log = tempfile.NamedTemporaryFile("w", delete=False).name
    if dialer_proxy == "hop" and start_hop:
        spawn(hop_cfg(HOP), hop_log)
        wait_port(HOP)
    spawn(client_cfg(socks_port, dialer_proxy), log)
    up = wait_port(socks_port)
    time.sleep(0.5)
    data = fetch(socks_port) if up else b""
    time.sleep(0.3)
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()
    return data, log


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print('== A. dialerProxy:"hop"（socks 出站代拨） ==')
        data, log = run_case("hop", SOCKS)
        check("[dp-hop] 经 hop 拿到 200", b"200 OK" in data, f"data={data[:120]!r}")
        text = open(log).read()
        check("[dp-hop] 日志有 redirecting request", "redirecting request" in text, text[-300:])
        # 26.12.22 起该 setting 改名为 firewall，官方文案随之变化（freedom.go Init）。
        check("[dp-hop] 日志有 firewall 被忽略的 warning",
              'The "firewall" setting is ignored when "sockopt.dialerProxy" is set, '
              'since freedom is not the final outbound.' in text, text[-300:])

        # 反向证明：hop 不在时同一条配置必须拨不通。
        data2, log2 = run_case("hop", SOCKS, start_hop=False)
        check("[dp-hop] hop 不在时同配置拨不通（证明链真的走 hop）", b"200 OK" not in data2,
              f"data={data2[:120]!r}")

        print('== B. dialerProxy:"ghost"（不存在的 outbound） ==')
        data, log = run_case("ghost", SOCKS)
        check("[dp-ghost] 请求失败（不该静默直拨）", b"200 OK" not in data, f"data={data[:120]!r}")
        text = open(log).read()
        check("[dp-ghost] 日志有 no outbound handler 文案",
              "there is no outbound handler for dialerProxy" in text, text[-300:])

        print("== C. 不配 dialerProxy（直拨对照） ==")
        data, _ = run_case(None, SOCKS_DIRECT)
        check("[dp-none] 直拨 200", b"200 OK" in data, f"data={data[:120]!r}")
    finally:
        for p in procs:
            p.terminate()
        web.shutdown()
        web.server_close()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
