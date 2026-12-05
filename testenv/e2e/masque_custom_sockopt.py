#!/usr/bin/env python3
"""9-215 masque 的 `sockopt.customSockopt`。

官方按 `system` / `network`（前缀）筛过后原样 `setsockopt(level, opt, value)`：
出站路径失败是**致命**（`applyOptions` 直接返回 error，拨号整体失败）；
入站路径（`getControlFunc`）失败只 `LogInfoInner`，监听照常起来。

A. 入站 listener 上一条合法的 customSockopt（`SOL_SOCKET`/`SO_RCVBUF`=65536）→ 监听 + 数据面通；
B. 入站 listener 上 opt=999（必然失败）→ 监听 + 数据面仍通，日志里能看到失败（仅 rxray 断言）；
C. 出站 sockopt 上 opt=999 → 官方 `system_dialer.go` 只有 `*BindError`（interface）才让拨号失败，
   其余选项失败只 `LogInfoInner`，所以照样能拨通（请求拿到 200），日志里能看到失败。
`RXRAY_BIN=testenv/bin/xray` 可跑官方做对照。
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

WEB = 39770
SRV_A = 39771
SRV_B = 39772
SRV_C = 39773
HOST = [a for a in subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
        if not a.startswith("127.")]
HOST = HOST[0] if HOST else "127.0.0.1"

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


def server_cfg(port, sockopt):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
                "sockopt": sockopt,
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [HOST + "/32"]}]}}],
    }


def client_cfg(uport, mport, sockopt=None):
    ss = {"network": "masque", "security": "tls",
          "tlsSettings": {"alpn": ["h2"], "pinnedPeerCertSha256": PIN},
          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}
    if sockopt is not None:
        ss["sockopt"] = sockopt
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{
            "tag": "m", "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                         "path": "/.well-known/masque/ip/*/*/"},
            "streamSettings": ss,
        }],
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


def fetch(socks_port, needle, tries=2, timeout=12):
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
            if needle in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.3)
    return last


def start(srv_port, sockopt, uport, cli_sockopt=None):
    srv_log = tempfile.NamedTemporaryFile("w", delete=False).name
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(srv_port, sockopt))],
                           stdout=open(srv_log, "w"), stderr=subprocess.STDOUT)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, srv_port, cli_sockopt))],
                           stdout=open(srv_log, "a"), stderr=subprocess.STDOUT)
    started = wait_port(uport)
    time.sleep(0.6)
    data = fetch(uport, b"200 OK") if started else b""
    for p in (cli, srv):
        p.terminate()
    for p in (cli, srv):
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
    return data, srv_log, started


def main():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    web = http.server.HTTPServer(("0.0.0.0", WEB), handler)
    web.allow_reuse_address = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        print("== A. 入站合法 customSockopt（SOL_SOCKET/SO_RCVBUF=65536） ==")
        data, _, started = start(SRV_A, {
            "customSockopt": [{"system": "linux", "network": "tcp", "level": "1", "opt": "8",
                               "value": "65536", "type": "int"}],
        }, 39774)
        check("[custom-in-ok] 监听起来且数据面通", started and b"200 OK" in data, f"data={data[:120]!r}")

        print("== B. 入站失败项（opt=999）应只记日志 ==")
        data, log, started = start(SRV_B, {
            "customSockopt": [{"system": "linux", "network": "tcp", "level": "6", "opt": "999",
                               "value": "1", "type": "int"}],
        }, 39775)
        check("[custom-in-bad] 失败不影响监听与数据面", started and b"200 OK" in data, f"data={data[:120]!r}")
        if "target/debug/rxray" in os.path.abspath(BIN):
            text = open(log).read()
            check("[custom-in-bad] 日志里有 customSockopt 失败行", "customSockopt" in text, f"log={text[-200:]!r}")

        print("== C. 出站失败项（opt=999）应只记日志、仍然拨通 ==")
        data, log, started = start(SRV_C, {}, 39776, {
            "customSockopt": [{"system": "linux", "network": "tcp", "level": "6", "opt": "999",
                               "value": "1", "type": "int"}],
        })
        check("[custom-out-bad] 失败不影响拨号（拿到 200）", b"200 OK" in data, f"data={data[:120]!r}")
        if "target/debug/rxray" in os.path.abspath(BIN):
            text = open(log).read()
            check("[custom-out-bad] 日志里有 customSockopt 失败行", "customSockopt" in text, f"log={text[-200:]!r}")
    finally:
        web.shutdown()
        web.server_close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
