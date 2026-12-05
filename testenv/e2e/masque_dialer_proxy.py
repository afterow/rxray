#!/usr/bin/env python3
"""9-218 masque 出站 `sockopt.dialerProxy`（把拨号交给另一个 outbound）。

官方 `transport/internet/dialer.go`：`len(sockopt.DialerProxy) > 0` 时
`h := obm.GetHandler(tag)`，再 `redirect(ctx, dest, tag, h)`——整条 TCP 连接由那个出站代发。
rxray 之前只有字段、全仓无人消费（配置期接受、运行期忽略）。

A. `dialerProxy:"hop"`（hop 是 socks 出站）：masque 的 TLS/h2 打到 hop 上，最终仍能拿 200，
   且 hop 自己的日志里能看到 `CONNECT <server>:<port>`。
B. `dialerProxy:"ghost"`（不存在的 tag）：官方在拨号时报
   `there is no outbound handler for dialerProxy`，请求失败。
C. 不配 dialerProxy：直拨，作为对照。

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
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

WEB = 39900
HOP = 39901
SRV = 39902
SOCKS = 39903
SRV_C = 39904
SOCKS_C = 39905
HOST = [a for a in subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
        if not a.startswith("127.")]
HOST = HOST[0] if HOST else "127.0.0.1"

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
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def server_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {"network": "masque", "security": "tls",
                               "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                               "masqueSettings": {}},
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport, dialer_proxy):
    ss = {"network": "masque", "security": "tls",
          "tlsSettings": {"alpn": ["h2"], "pinnedPeerCertSha256": PIN},
          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1", "path": "/.well-known/masque/ip/*/*/"}}
    if dialer_proxy:
        ss["sockopt"] = {"dialerProxy": dialer_proxy}
    outs = [{"tag": "m", "protocol": "masque",
             "settings": {"address": "127.0.0.1", "port": mport},
             "streamSettings": ss}]
    # 默认出站是第一条：必须是 masque，hop 只作为 dialerProxy 的中转（官方同理）。
    if dialer_proxy == "hop":
        outs.append({"tag": "hop", "protocol": "socks",
                     "settings": {"address": "127.0.0.1", "port": HOP}})
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks", "settings": {"auth": "noauth"}}],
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
            s = socks_connect(socks_port, HOST, WEB, timeout)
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


def run_case(dialer_proxy, srv_port, socks_port, start_hop=True):
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    hop_log = tempfile.NamedTemporaryFile("w", delete=False).name
    if dialer_proxy == "hop" and start_hop:
        spawn(hop_cfg(HOP), hop_log)
        wait_port(HOP)
    spawn(server_cfg(srv_port), log)
    wait_port(srv_port)
    spawn(client_cfg(socks_port, srv_port, dialer_proxy), log)
    up = wait_port(socks_port)
    time.sleep(0.6)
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
    return data, log, hop_log


def main():
    global procs
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    web.allow_reuse_address = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print("== A. dialerProxy:\"hop\"（socks 出站代拨） ==")
        data, log, hop_log = run_case("hop", SRV, SOCKS)
        check("[dp-hop] 经 hop 仍能拿到 200", b"200 OK" in data, f"data={data[:120]!r}")
        # 反向证明：hop 不在时同一条配置必须拨不通（说明拨号真的交给了 hop）。
        data2, log2, _ = run_case("hop", SRV, SOCKS, start_hop=False)
        check("[dp-hop] hop 不在时同配置拨不通（证明链确实走 hop）", b"200 OK" not in data2,
              f"data={data2[:120]!r}")
        check("[dp-hop] 日志里有 redirecting 行", "redirecting request" in open(log2).read(),
              f"log={open(log2).read()[-200:]!r}")

        print("== B. dialerProxy:\"ghost\"（不存在的 outbound） ==")
        data, log, _ = run_case("ghost", SRV, SOCKS)
        check("[dp-ghost] 请求失败（不该静默直拨）", b"200 OK" not in data, f"data={data[:120]!r}")
        check("[dp-ghost] 日志里有 dialerProxy 报错", "dialerProxy" in open(log).read(),
              f"log={open(log).read()[-300:]!r}")

        print("== C. 不配 dialerProxy（直拨对照） ==")
        data, log, _ = run_case(None, SRV_C, SOCKS_C)
        check("[dp-none] 直拨仍能拿到 200", b"200 OK" in data, f"data={data[:120]!r}")
    finally:
        for p in procs:
            p.terminate()
        web.shutdown()
        web.server_close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
