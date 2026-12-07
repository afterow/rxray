#!/usr/bin/env python3
"""浏览器拨号器（`XRAY_BROWSER_DIALER`）端到端：

rxray 客户端带 `XRAY_BROWSER_DIALER=<addr> run` 时，ws 出站不自己建 TCP/TLS，
而是把拨号任务（`{method,url,extra,streamResponse}`）交给页面里的浏览器。
这里用一个「假浏览器」代替真实浏览器：先按官方页面拿 token，再连
`/websocket?token=`，收到 `WS` 任务后按 `extra.protocol` 作为子协议代拨上游，
回 `ok`，之后双向二进制直传。

链路：socks → trojan 出站（ws）→［假浏览器代拨］→ trojan 入站（ws）→ freedom → echo。
断言：页面内嵌 token、错误 token 不升级、任务 URL/extra 形状与官方一致、
代拨后往返数据一致。
"""

import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
PW = "pa55word"
fail = 0


def check(name, ok, detail=""):
    global fail
    if ok:
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()


def wait_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch(cfg, name, env=None):
    fd, path = tempfile.mkstemp(prefix=f"bd-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/browser_dialer-{name}.log", "wb")
    proc = subprocess.Popen(
        [BIN, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET, **(env or {})},
    )
    return proc, path, log


# --------------------------- 极简 WS 客户端 ---------------------------

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WsSock:
    """包一层 socket，保留握手响应头之后的残留字节。

    官方页面脚本用浏览器原生 WebSocket，握手帧不会丢；这里若把 101 响应头
    后面同一 recv 里的任务帧丢掉，就会出现「服务端已下发 task、页面却什么
    也没收到」的假死（frame 与 head 撞在同一个 TCP 段时必现）。
    """

    def __init__(self, sock, leftover=b""):
        self.sock = sock
        self.buf = leftover

    def recv(self, n):
        if self.buf:
            out, self.buf = self.buf[:n], self.buf[n:]
            return out
        return self.sock.recv(n)

    def sendall(self, data):
        return self.sock.sendall(data)

    def settimeout(self, t):
        return self.sock.settimeout(t)

    def fileno(self):
        return self.sock.fileno()

    def getsockname(self):
        return self.sock.getsockname()

    def close(self):
        return self.sock.close()

    def __getattr__(self, name):
        return getattr(self.sock, name)


def ws_connect(port, path, protocol=None, timeout=10):
    s = socket.create_connection(("127.0.0.1", port), timeout)
    s.settimeout(timeout)
    import base64
    import hashlib

    key = base64.b64encode(os.urandom(16)).decode()
    req = [
        f"GET {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if protocol:
        req.append(f"Sec-WebSocket-Protocol: {protocol}")
    req.append("")
    req.append("")
    s.sendall("\r\n".join(req).encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("ws handshake: eof")
        head += chunk
    if b"101" not in head.split(b"\r\n")[0]:
        raise RuntimeError(f"ws handshake rejected: {head[:60]!r}")
    want = base64.b64encode(hashlib.sha1((key + GUID.decode()).encode()).digest())
    if want.lower() not in head.lower():
        raise RuntimeError("ws accept key mismatch")
    return WsSock(s, head.split(b"\r\n\r\n", 1)[1])


def ws_send(s, opcode, payload, mask=True):
    head = bytes([0x80 | opcode])
    if len(payload) < 126:
        head += bytes([(0x80 if mask else 0) | len(payload)])
    elif len(payload) <= 0xFFFF:
        head += bytes([(0x80 if mask else 0) | 126]) + struct.pack(">H", len(payload))
    else:
        head += bytes([(0x80 if mask else 0) | 127]) + struct.pack(">Q", len(payload))
    if mask:
        k = os.urandom(4)
        head += k
        payload = bytes(b ^ k[i % 4] for i, b in enumerate(payload))
    s.sendall(head + payload)


def ws_recv(s):
    """返回 (opcode, payload)；控制帧在这里就处理掉。"""
    while True:
        b0, b1 = _recv_exact(s, 2)
        opcode = b0 & 0x0F
        fin = b0 & 0x80
        length = b1 & 0x7F
        masked = b1 & 0x80
        if length == 126:
            length = struct.unpack(">H", _recv_exact(s, 2))[0]
        elif length == 127:
            length = struct.unpack(">Q", _recv_exact(s, 8))[0]
        if masked:
            k = _recv_exact(s, 4)
            payload = bytes(b ^ k[i % 4] for i, b in enumerate(_recv_exact(s, length)))
        else:
            payload = _recv_exact(s, length)
        if not fin:
            raise RuntimeError("fragmented frame not expected here")
        if opcode == 0x9:
            ws_send(s, 0xA, payload)
            continue
        if opcode == 0x8:
            return (0x8, payload)
        return (opcode, payload)


def _recv_exact(s, n):
    out = b""
    while len(out) < n:
        chunk = s.recv(n - len(out))
        if not chunk:
            raise RuntimeError("ws: unexpected eof")
        out += chunk
    return out


# --------------------------- 假浏览器 ---------------------------


class FakeBrowser(threading.Thread):
    def __init__(self, dialer_port, expected_url):
        super().__init__(daemon=True)
        self.dialer_port = dialer_port
        self.expected_url = expected_url
        self.task = None
        self.ready = threading.Event()
        self.relayed = threading.Event()
        self.error = None

    def run(self):
        try:
            token = self.fetch_token()
            self.token = token
            ws = ws_connect(self.dialer_port, f"/websocket?token={token}")
            op, payload = ws_recv(ws)
            if op != 0x1:
                raise RuntimeError(f"task not text: opcode={op}")
            task = json.loads(payload.decode())
            self.task = task
            self.ready.set()
            up = ws_connect(
                self._port_of(task["url"]),
                self._path_of(task["url"]),
                task.get("extra", {}).get("protocol") or None,
            )
            ws_send(ws, 0x1, b"ok")
            self.relay(ws, up)
        except Exception as e:  # noqa: BLE001
            self.error = e
            if os.environ.get("BD_DEBUG"):
                print(f"  [bd] error: {e!r}", flush=True)
            self.ready.set()

    def fetch_token(self):
        s = socket.create_connection(("127.0.0.1", self.dialer_port), 10)
        s.settimeout(10)
        s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        s.close()
        head, _, body = data.partition(b"\r\n\r\n")
        self.page_head = head.decode(errors="replace")
        m = re.search(rb"token=([0-9a-fA-F-]{36})", body)
        if not m:
            raise RuntimeError("page has no token")
        return m.group(1).decode()

    @staticmethod
    def _port_of(url):
        return int(url.split("://", 1)[1].split("/")[0].rsplit(":", 1)[1])

    @staticmethod
    def _path_of(url):
        rest = url.split("://", 1)[1]
        return "/" + rest.split("/", 1)[1] if "/" in rest else "/"

    def relay(self, ws, up):
        ws.settimeout(20)
        up.settimeout(20)
        self.relayed.set()
        while True:
            r, _, _ = _select([ws, up], [], [], 20)
            if not r:
                return
            for src in r:
                try:
                    op, payload = ws_recv(src)
                except RuntimeError as e:
                    if "unexpected eof" in str(e):
                        return  # 对端收尾，正常结束
                    if os.environ.get("BD_DEBUG"):
                        print(f"  [bd] recv failed: {e!r}", flush=True)
                    raise
                if os.environ.get("BD_DEBUG"):
                    print(f"  [bd] {src is ws and 'to-upstream' or 'to-xray'} op={op} len={len(payload)}", flush=True)
                if op == 0x8:
                    try:
                        ws_send(ws if src is up else up, 0x8, b"")
                    except OSError:
                        pass
                    return
                ws_send(up if src is ws else ws, 0x2, payload)


def _select(rl, wl, xl, timeout):
    import select

    return select.select(rl, wl, xl, timeout)


def roundtrip(socks_port, dst_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(
        b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst_port.to_bytes(2, "big")
    )
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    s.settimeout(15)
    s.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    s.close()
    return got


def wrong_token_not_upgraded(port, token):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(5)
    s.sendall(
        b"GET /websocket?token=00000000-0000-4000-8000-000000000000 HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    data = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    s.close()
    return b"101" not in data.split(b"\r\n")[0] and bool(data)


def main():
    echo = Echo()
    srv_port, socks_port, dialer_port = free_port(), free_port(), free_port()
    path = "/bd"

    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": srv_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
                "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": path}},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "trojan",
                "tag": "tj-out",
                "settings": {"servers": [{"address": "127.0.0.1", "port": srv_port, "password": PW}]},
                "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": path}},
            }
        ],
    }

    sp, spath, _ = launch(server, "server")
    cp, cpath, _ = launch(client, "client", {"XRAY_BROWSER_DIALER": f"127.0.0.1:{dialer_port}"})
    browser = None
    try:
        assert wait_port(srv_port), "服务端没起来"
        assert wait_port(socks_port), "客户端没起来"
        assert wait_port(dialer_port), "浏览器拨号器没起来（XRAY_BROWSER_DIALER 未生效）"

        expected = f"ws://127.0.0.1:{srv_port}{path}"
        browser = FakeBrowser(dialer_port, expected)
        browser.start()
        # 任务只有等真的发起出站拨号才会下发，所以先开始跑一遍流量。
        result = {}
        rt = threading.Thread(
            target=lambda: result.update(got=roundtrip(socks_port, echo.port, b"hello-browser-dialer" * 64)),
            daemon=True,
        )
        rt.start()
        assert browser.ready.wait(15), "假浏览器没收到任务"
        if browser.error:
            check("假浏览器收到任务", False, repr(browser.error))
        else:
            task = browser.task
            check("任务 method=WS", task.get("method") == "WS", str(task))
            check("任务 url 用目标地址（非默认端口带端口）", task.get("url") == expected, str(task.get("url")))
            check("任务 streamResponse=true", task.get("streamResponse") is True, str(task))
            check(
                "无早期数据时 extra 为空对象",
                task.get("extra") == {},
                str(task.get("extra")),
            )
            check(
                "页面带 CORS 头与内嵌 token",
                "access-control-allow-origin: *" in browser.page_head.lower(),
                browser.page_head,
            )
            payload = b"hello-browser-dialer" * 64
            rt.join(20)
            got = result.get("got")
            check("经浏览器代拨的 ws 隧道往返", got == payload, repr(got)[:80])
            check("错误 token 不升级", wrong_token_not_upgraded(dialer_port, "x"), "")
    finally:
        for p in (cp, sp):
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        for f in (spath, cpath):
            os.unlink(f)
        echo.s.close()

    if fail:
        print(f"  {fail} 项失败")
        return 1
    print("  全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
