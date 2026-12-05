#!/usr/bin/env python3
"""9-222 `sockopt.trustedXForwardedFor`（ws / httpupgrade / splithttp 入站的来源改写）。

官方 `common/protocol/http.ApplyTrustedXForwardedFor`：
- `X-Forwarded-For` 为空 → 用真实 peer；
- 配置的信任头（如 `X-Forwarded-For` 自己）**确实出现** → 采信首段 IP、端口填 0；
- `trustedXForwardedFor` 没配 → 打
  `received "X-Forwarded-For" from <peer> but "sockopt.trustedXForwardedFor" is not configured; ...`
- 配了但信任头没出现 → 打 `ignored potentially forged "X-Forwarded-For" from <peer>: <value>`

A. 配了信任头 + 客户端带 XFF（用户故意给错 UUID）→ 服务端错误日志里的来源是 XFF IP；
B. 没配信任头 + 客户端带 XFF → 打 not-configured warning，且日志里不出现 XFF IP；
C. 配了信任头 + 客户端不带 XFF + 正常 UUID → 200（不影响正常流量）；
D. 信任头配成 `X-Real-IP` + 只发 XFF → 打 forged 文案。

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
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
BAD_UUID = "11111111-2222-3333-4444-555555555555"
XFF_IP = "203.0.113.7"

class ReuseServer(http.server.HTTPServer):
    """全量轮里上一轮残留的监听会让 bind 直接 EADDRINUSE，这里允许复用地址。"""

    allow_reuse_address = True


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


def spawn(cfg, log):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f, indent=2)
    f.close()
    p = subprocess.Popen([BIN, "run", "-c", f.name],
                         stdout=open(log, "a"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def server_cfg(port, trusted):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "ws",
                "wsSettings": {"path": "/ws"},
                "sockopt": {"trustedXForwardedFor": trusted},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def client_cfg(socks_port, srv_port, uuid, xff=None):
    headers = {"X-Forwarded-For": xff} if xff else {}
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": srv_port,
                                    "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws", "headers": headers}},
        }],
    }


def curl_via_socks(socks_port, url, timeout=8):
    """真实数据面：curl 走 socks5 打源站，返回 (http_code, stderr)。"""
    r = subprocess.run(
        ["curl", "-sS", "-m", str(timeout), "--socks5-hostname", f"127.0.0.1:{socks_port}",
         "-o", "/dev/null", "-w", "%{http_code}", url],
        capture_output=True, text=True,
    )
    return r.stdout.strip(), r.stderr.strip()


def raw_ws_handshake(port, xff=None, timeout=8):
    """直接发一次 WebSocket 升级请求（不跑数据面），用服务端日志验证来源改写。"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        req = (
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        )
        if xff:
            req += f"X-Forwarded-For: {xff}\r\n"
        req += "\r\n"
        s.sendall(req.encode())
        s.settimeout(timeout)
        head = s.recv(200)
        # 握手后发一段非法负载，让 vless 侧报一条带来源的错误日志。
        # 注意必须封成合法的 ws 帧（客户端帧必须带 mask），否则 ws 层先报帧错误。
        ws_send(s, b"\x00\x00\x00\x00garbage")
        time.sleep(0.4)
        s.close()
        return head
    except Exception as e:  # noqa: BLE001
        return repr(e).encode()


def ws_send(sock, data):
    """发一个带 mask 的二进制 ws 帧（客户端帧必须 mask）。"""
    mask = b"\x01\x02\x03\x04"
    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(b"\x82" + bytes([0x80 | len(data)]) + mask + payload)


def socks_connect(socks_port, host, port, timeout=15):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2:
        raise RuntimeError(f"socks reply {rep}")
    return s, rep[1]


def fetch(socks_port, host, port, timeout=12, tries=3):
    last = b""
    for _ in range(tries):
        data, rep = _fetch_once(socks_port, host, port, timeout)
        if b"200 OK" in data:
            return data, rep
        last = data
        time.sleep(0.5)
    return last, 1


def _fetch_once(socks_port, host, port, timeout=12):
    try:
        s, rep = socks_connect(socks_port, host, port, timeout)
        if rep != 0:
            return b"", rep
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
        return data, rep
    except Exception as e:  # noqa: BLE001
        return repr(e).encode(), 1


def run_case(srv_port, socks_port, trusted, xff):
    """socks_port 仅占位保留，裸握手不走数据面。"""
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    spawn(server_cfg(srv_port, trusted), log)
    wait_port(srv_port)
    head = raw_ws_handshake(srv_port, xff)
    time.sleep(0.5)
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()
    return head, open(log).read()


def run_case_with_data(srv_port, socks_port, trusted, xff, uuid):
    web = ReuseServer(
        ("127.0.0.1", 39996), functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.getcwd())
    )
    threading.Thread(target=web.serve_forever, daemon=True).start()
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    spawn(server_cfg(srv_port, trusted), log)
    wait_port(srv_port)
    spawn(client_cfg(socks_port, srv_port, uuid, xff), log)
    wait_port(socks_port)
    time.sleep(0.5)
    code, err = curl_via_socks(socks_port, "http://127.0.0.1:39996/")
    time.sleep(0.3)
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()
    web.shutdown()
    web.server_close()
    return code, open(log).read()


def run_ws_case(srv_port, trusted, xff):
    """只做一次原始 ws 升级 + 非法负载，用服务端日志验证来源改写（不依赖 curl/源站）。"""
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    spawn(server_cfg(srv_port, trusted), log)
    # 不能用 wait_port 探测：那条半开连接会占住 accept，后面的 ws 请求排队到超时。
    time.sleep(1.5)
    raw_ws_handshake(srv_port, xff)
    time.sleep(0.8)  # 等 logsink 落盘再收进程
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(timeout=6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()
    return open(log).read()


def is_rxray():
    return "target/debug/rxray" in os.path.abspath(BIN)


def main():
    try:
        print("== A. 配了信任头 + 客户端带 XFF（看服务端日志里的来源） ==")
        # 直接做一次 ws 升级 + 非法 vless 负载：vless 的 `invalid request from <peer>`
        # 会带上改写后的来源（`<xff>:0`），不依赖 curl 与源站是否存活。
        log = run_ws_case(39990, ["X-Forwarded-For"], XFF_IP)
        check("[xff-trusted] 服务端日志里的来源被改写成 XFF IP（端口 0）",
              XFF_IP + ":0" in log, log[-400:])

        print("== B. 没配信任头 + 客户端带 XFF ==")
        _, log = run_case(39992, 39993, [], XFF_IP)
        check('[xff-none] 有 "trustedXForwardedFor" is not configured 的 warning',
              '"sockopt.trustedXForwardedFor" is not configured' in log, log[-400:])
        check("[xff-none] 日志里没有采信 XFF IP", XFF_IP not in log, "")

        print("== C. 配了信任头 + 客户端不带 XFF ==")
        _, log = run_case(39994, 39995, ["X-Forwarded-For"], None)
        check("[xff-absent] 无 XFF 时不报 not-configured / forged",
              "not configured" not in log and "forged" not in log, log[-400:])

        print("== E. 真实数据面：配信任头 + 客户端 ws 头带 XFF → 仍拿到 200 ==")
        head, log = run_case_with_data(39988, 39989, ["X-Forwarded-For"], XFF_IP, UUID)
        check("[xff-data] 带 XFF 时真实流量仍是 200", head == "200", f"code={head}")

        print("== D. 信任头配成 X-Real-IP + 只发 XFF（伪造判定） ==")
        _, log = run_case(39997, 39998, ["X-Real-IP"], XFF_IP)
        check("[xff-forged] 有 potentially forged 的 error 文案", "potentially forged" in log, log[-400:])
    finally:
        for p in procs:
            p.terminate()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
