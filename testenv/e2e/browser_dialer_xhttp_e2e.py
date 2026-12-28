#!/usr/bin/env python3
"""浏览器拨号器 × xhttp（`packet-up`）。

官方 `splithttp` 的 `getHTTPClient` 在 `HasBrowserDialer() && reality == nil`
时返回 `BrowserDialerClient`：下行是一条 GET（`FillStreamRequest`，body nil），
上行每片是一次非流式请求（`FillPacketRequest` → `DialPacket`）。
`OpenStream` 对带 body 的请求直接报
`bidirectional streaming for browser dialer not implemented yet`，所以
`stream-one` / `stream-up` 在浏览器模式下没有可用路径 —— rxray 按同一口径处理。

这里用假浏览器把这两类任务都接住，跑 socks → vless(xhttp packet-up) → freedom 的往返。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from browser_dialer_e2e import (  # noqa: E402
    ASSET,
    BIN,
    Echo,
    free_port,
    launch,
    roundtrip,
    wait_port,
    ws_connect,
    ws_recv,
    ws_send,
)

UUID = "2f9a1f1c-6e2a-4d1b-9c3e-8f0e1d2c3b4a"
fail = 0
tasks_seen = []


def check(name, ok, detail=""):
    global fail
    if ok:
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def parse_url(url):
    scheme, rest = url.split("://", 1)
    if "/" in rest:
        authority, path = rest.split("/", 1)
        path = "/" + path
    else:
        authority, path = rest, "/"
    if ":" in authority:
        host, port = authority.rsplit(":", 1)
        port = int(port)
    else:
        host, port = authority, 80
    return scheme, host, port, path


def http_head(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("http: eof in head")
        data += chunk
    head, _, leftover = data.partition(b"\r\n\r\n")
    return head.decode(errors="replace"), leftover


def http_open(url, headers, method="GET", body=None):
    scheme, host, port, path = parse_url(url)
    s = socket.create_connection((host, port), 10)
    s.settimeout(20)
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}:{port}"]
    for k, v in (headers or {}).items():
        lk = k.lower()
        if lk in ("host", "content-length", "connection", "transfer-encoding"):
            continue
        lines.append(f"{k}: {v}")
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    lines.append("")
    lines.append("")
    s.sendall("\r\n".join(lines).encode() + (body or b""))
    return s


def http_stream_to_ws(url, headers, cookies, ws):
    """GET：把响应体按块转发成 WS 二进制帧（chunked / 直读两种都处理）。"""
    s = http_open(url, headers)
    head, leftover = http_head(s)
    status = head.split("\r\n")[0]
    chunked = "transfer-encoding: chunked" in head.lower()
    if os.environ.get("BD_DEBUG"):
        print(f"  [bd] GET {status} chunked={chunked} head={head[:120]!r}", flush=True)
    sent = 0
    try:
        if chunked:
            buf = leftover
            while True:
                while b"\r\n" not in buf:
                    buf += s.recv(4096) or b""
                size_line, _, buf = buf.partition(b"\r\n")
                n = int(size_line.split(b";")[0], 16)
                if n == 0:
                    break
                while len(buf) < n + 2:
                    buf += s.recv(65536)
                ws_send(ws, 0x2, buf[:n])
                sent += n
                buf = buf[n + 2:]
        else:
            if leftover:
                ws_send(ws, 0x2, leftover)
                sent += len(leftover)
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                ws_send(ws, 0x2, chunk)
                sent += len(chunk)
    finally:
        s.close()
    if os.environ.get("BD_DEBUG"):
        print(f"  [bd] GET done, forwarded {sent} bytes", flush=True)
    ws_send(ws, 0x8, b"")
    return status, sent


def http_post(url, headers, cookies, body):
    s = http_open(url, headers, "POST", body)
    head, _ = http_head(s)
    s.close()
    if os.environ.get("BD_DEBUG"):
        print(f"  [bd] POST body={len(body or b'')} -> {head.split(chr(13)+chr(10))[0]}", flush=True)
    return head.split("\r\n")[0]


class XhttpBrowser(threading.Thread):
    """官方页面脚本的等价实现：一条 WS 只服务一个 task，收到 task 后马上再开一条备用。"""

    def __init__(self, dialer_port, token, want_tasks):
        super().__init__(daemon=True)
        self.dialer_port = dialer_port
        self.token = token
        self.want_tasks = want_tasks
        self.error = None

    def run(self):
        try:
            ws = ws_connect(self.dialer_port, f"/websocket?token={self.token}")
            self.port = ws.getsockname()[1]
            if os.environ.get("BD_DEBUG"):
                print(f"  [bd] spare conn up port={self.port}", flush=True)
            # 真实浏览器不会给等待 task 的连接设读超时；这里放宽到 90s，
            # 否则空闲连接会在任务下发前超时退出，服务端拿到的是一条死连接。
            ws.settimeout(90)
            op, payload = ws_recv(ws)
            if os.environ.get("BD_DEBUG"):
                print(f"  [bd] spare frame port={self.port} op={op} len={len(payload)}", flush=True)
            if op != 0x1:
                raise RuntimeError(f"task not text: {op}")
            task = json.loads(payload.decode())
            tasks_seen.append(task)
            if os.environ.get("BD_DEBUG"):
                print(f"  [bd] task {json.dumps(task)[:200]}", flush=True)
            # 有 task 在手上时立刻再挂一条空闲连接。
            threading.Thread(
                target=XhttpBrowser(self.dialer_port, self.token, self.want_tasks).start,
                daemon=True,
            ).start()
            self.handle(ws, task)
        except Exception as e:  # noqa: BLE001
            self.error = e
            if os.environ.get("BD_DEBUG"):
                import traceback
                print(f"  [bd] xhttp browser error: {e!r}", flush=True)
                traceback.print_exc()

    def handle(self, ws, task):
        url = task["url"]
        extra = task.get("extra") or {}
        headers = extra.get("headers") or {}
        cookies = extra.get("cookies") or {}
        # 官方脚本把 Referer 摘到 `extra.referrer`，浏览器只允许「同源 + 路径」，
        # 所以这里按 origin + path?query 还原（服务端只校验其中的 x_padding）。
        if extra.get("referrer"):
            try:
                ref_scheme, ref_host, ref_port, ref_path = parse_url(extra["referrer"])
                headers = dict(headers)
                headers["Referer"] = f"{ref_scheme}://{ref_host}:{ref_port}{ref_path}"
            except Exception:  # noqa: BLE001
                pass
        if cookies:
            headers = dict(headers)
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if task["method"] == "GET" and task.get("streamResponse"):
            ws_send(ws, 0x1, b"ok")
            status, sent = http_stream_to_ws(url, headers, cookies, ws)
            self.get_status, self.get_bytes = status, sent
            time.sleep(0.2)
            ws.close()
            return
        # 非流式：先 ack 任务，再收一条 body，最后回结果。
        ws_send(ws, 0x1, b"ok")
        op, body = ws_recv(ws)
        status = http_post(url, headers, cookies, body if op == 0x2 else b"")
        ws_send(ws, 0x1, b"ok" if " 200 " in status else b"fail")
        time.sleep(0.1)
        ws.close()


def fetch_token(port):
    s = socket.create_connection(("127.0.0.1", port), 10)
    s.settimeout(10)
    s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    import re

    m = re.search(rb"token=([0-9a-fA-F-]{36})", data)
    return m.group(1).decode() if m else None


def client_cfg(mode, socks_port, srv_port):
    xs = {"path": "/up", "mode": mode}
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {"listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": srv_port,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {"network": "xhttp", "security": "none", "xhttpSettings": xs},
            }
        ],
    }


RXRAY = BIN
OFFICIAL = os.path.join(ASSET, "xray")


def negative(binary, mode, tag, msg):
    """浏览器模式下 `mode` 该在拨号阶段直接报官方那句文案。"""
    socks, dialer, srv = free_port(), free_port(), free_port()
    cfg = client_cfg(mode, socks, srv)
    fd, path = tempfile.mkstemp(prefix=f"bd-neg-{tag}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logpath = f"/tmp/browser_dialer-neg-{tag}.log"
    log = open(logpath, "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET, "XRAY_BROWSER_DIALER": f"127.0.0.1:{dialer}"},
    )
    try:
        if wait_port(socks, timeout=5.0):
            try:
                roundtrip(socks, srv, b"unused")
            except (OSError, KeyError):
                pass  # 拨号失败本来就该断
            time.sleep(0.5)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except Exception:  # noqa: BLE001
            proc.kill()
        log.close()
        os.unlink(path)
        with open(logpath, "rb") as f:
            text = f.read().decode(errors="replace")
        check(f"{tag}：按官方文案报错", msg in text, text[-200:])


def main():
    global fail
    echo = Echo()
    srv_port, socks_port, dialer_port = free_port(), free_port(), free_port()
    path = "/up"

    xs = {"path": path, "mode": "packet-up"}
    server = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": srv_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {"network": "xhttp", "security": "none", "xhttpSettings": xs},
            }
        ],
        # vless 入站按官方 `getDefaultFinalRule` 兜底阻断私网；回声在回环上，
        # 这里显式放行，让用例只测浏览器拨号器与 xhttp 本身。
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {
                    "finalRules": [
                        {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8"]}
                    ]
                },
            }
        ],
    }
    client = client_cfg("packet-up", socks_port, srv_port)

    sp, spath, _ = launch(server, "xhttp-server")
    cp, cpath, _ = launch(client, "xhttp-client", {"XRAY_BROWSER_DIALER": f"127.0.0.1:{dialer_port}"})
    try:
        assert wait_port(srv_port), "服务端没起来"
        assert wait_port(socks_port), "客户端没起来"
        assert wait_port(dialer_port), "浏览器拨号器没起来"

        token = fetch_token(dialer_port)
        check("页面可取到 token", bool(token), repr(token))
        XhttpBrowser(dialer_port, token, 2).start()

        payload = b"hello-xhttp-browser" * 64
        result = {}
        rt = threading.Thread(
            target=lambda: result.update(got=roundtrip(socks_port, echo.port, payload)),
            daemon=True,
        )
        rt.start()
        rt.join(25)
        deadline = time.time() + 10
        while time.time() < deadline and len(tasks_seen) < 2:
            time.sleep(0.1)

        kinds = sorted(t["method"] for t in tasks_seen)
        check("收到 GET（下行）+ POST（上行）两类任务", kinds[:2] == ["GET", "POST"], str(kinds))
        get_task = next((t for t in tasks_seen if t["method"] == "GET"), None)
        if get_task:
            check(
                "GET 任务 streamResponse=true 且 scheme=http（security=none）",
                get_task.get("streamResponse") is True
                and get_task["url"].startswith("http://")
                and f":{srv_port}" in get_task["url"].split("/")[2],
                get_task["url"],
            )
        post_task = next((t for t in tasks_seen if t["method"] != "GET"), None)
        if post_task:
            check("POST 任务 streamResponse=false", post_task.get("streamResponse") is False, str(post_task))
        got = result.get("got")
        check("经浏览器转发的 xhttp packet-up 往返", got == payload, repr(got)[:80])
    finally:
        for p in (cp, sp):
            p.terminate()
            try:
                p.wait(5)
            except Exception:  # noqa: BLE001
                p.kill()
        for f in (spath, cpath):
            os.unlink(f)
        echo.s.close()
    # 负向：带 body 的方向在浏览器模式下按官方文案直接失败（不需要浏览器在场）。
    # 官方 `browser_client.go:26` 在 `OpenStream` 开头挡 `body != nil`；`dialer.go:428`
    # （stream-one）与 `dialer.go:446`（stream-up 的上行）都传非空 pipe，所以两个模式都会撞上。
    # stream-up 官方会先发一次下行 GET（`dialer.go:437`，body 为 nil）再撞上行，没浏览器时
    # 先报的是下行拨号错，文案不稳定；所以官方侧只钉 stream-one，stream-up 只对 rxray 断言。
    MSG = "bidirectional streaming for browser dialer not implemented yet"
    negative(RXRAY, "stream-one", "rxray-stream-one", MSG)
    negative(RXRAY, "stream-up", "rxray-stream-up", MSG)
    negative(OFFICIAL, "stream-one", "official-stream-one", MSG)

    if fail:
        print(f"  {fail} 项失败")
        return 1
    print("  全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
