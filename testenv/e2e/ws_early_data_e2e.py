#!/usr/bin/env python3
"""WebSocket 早期数据（`Sec-WebSocket-Protocol`，官方 `websocket.Config.Ed`）。

26.12.22 的行为（`transport/internet/websocket`）：

- 客户端 `dialer.go`：配置 `Ed > 0` 时 `Dial` 返回 `delayDialConn`，**首次 Write**
  才真正拨号；若这次写的长度 ≤ `Ed`，整段被当作早期数据塞进握手头
  `Sec-WebSocket-Protocol: base64url(首包)`，并且算作已经写过（不再发帧）。
- 服务端 `hub.go`：读到该头 → `replacer.Replace`（`+`→`-`、`/`→`_`、删 `=`）
  → `base64.RawURLEncoding.DecodeString`；解出非空才算数，把它挂在连接读侧最前面
  并在 101 响应里回显同名头。解码失败 / 解出空串一律当没带。
- 配置侧 `infra/conf/transport_method.go`：`?ed=N` 从 `path` 里剥到 `Ed` 字段，
  握手用的 path 不带 query；服务端比的是 `req.URL.Path`（同样不含 query）。

本仓此前完全不认这个头：官方客户端配 `ed` 连本仓会**丢掉整个首包**（vless 首包
就是早期数据，握手后不再发帧）→ 隧道挂死。这里补服务端回放 + 路径剥离，并把手
工握手（不发任何帧）与真实客户端两种形态都跟官方对拍。

注意：本机 `no_proxy` 含 `127.0.0.1`，用 curl 测 socks 必须 `--noproxy ''`，
否则 curl 会绕过代理直连 —— 会得到「假成功」。

# E2E_PORTS: 12701-12709
"""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

UUID = "11111111-1111-1111-1111-111111111111"
SRV_PORT = 12701
SOCKS_PORT = 12702
HTTP_PORT = 12703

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(path):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "ws-in", "listen": "127.0.0.1", "port": SRV_PORT, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "ws", "wsSettings": {"path": path}},
        }],
        # 打本机/私网目标必须显式放行，否则 freedom 会按私网策略拒掉（与早期数据无关）。
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def client_cfg(path):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": SOCKS_PORT, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": SRV_PORT, "id": UUID,
                         "encryption": "none"},
            "streamSettings": {"network": "ws", "wsSettings": {"path": path}},
        }],
    }


class HttpBackend:
    """最小 HTTP 服务：回固定 body，并把收到的请求首行记下来。"""

    def __init__(self, port):
        self.port = port
        self.last = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(16)
        self.sock.settimeout(0.3)
        self.stopped = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stopped:
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            buf = b""
            c.settimeout(6)
            while b"\r\n\r\n" not in buf:
                d = c.recv(4096)
                if not d:
                    break
                buf += d
            self.last.append(buf.split(b"\r\n")[0].decode(errors="replace"))
            body = b"EARLY-OK"
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                      % len(body) + body)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self.stopped = True
        time.sleep(0.4)
        try:
            self.sock.close()
        except OSError:
            pass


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


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def vless_tcp_header(host, port, payload):
    """VLESS 明文请求头：version(0) uuid addonLen(0) cmd(1) port atyp(1) ipv4 + payload。"""
    u = bytes.fromhex(UUID.replace("-", ""))
    return (bytes([0]) + u + bytes([0, 1]) + struct.pack(">H", port)
            + bytes([1]) + socket.inet_aton(host) + payload)


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def ws_probe(port, path="/ws", early=None):
    """手工 ws 握手，不发任何帧，返回 (响应头文本, 头之后的字节)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=6)
    req = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
           "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
           "Sec-WebSocket-Version: 13\r\n")
    if early is not None:
        req += f"Sec-WebSocket-Protocol: {early}\r\n"
    req += "\r\n"
    s.sendall(req.encode())
    s.settimeout(3)
    buf = b""
    while b"\r\n\r\n" not in buf:
        try:
            d = s.recv(4096)
        except OSError:
            break
        if not d:
            break
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    s.close()
    return head.decode(errors="replace"), rest


def socks_http_get():
    """经 socks 打 HTTP 后端，返回 (状态行, body)。"""
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=8)
    s.settimeout(8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", HTTP_PORT))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks connect failed: {rep!r}")
    s.sendall(b"GET /early HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    buf = b""
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            buf += d
    except OSError:
        pass
    finally:
        s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n")[0].decode(errors="replace") if head else ""
    return status, body


def with_server(bin_path, path, fn):
    p = subprocess.Popen([bin_path, "run", "-c", write_cfg(server_cfg(path))],
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    try:
        if not wait_port(SRV_PORT):
            return None
        time.sleep(0.3)
        return fn()
    finally:
        killall()
        time.sleep(0.2)


def early_replay(bin_path):
    """只用握手头交付 vless 首包，握手后一帧都不发 → 后端必须收到请求首行。"""
    backend = HttpBackend(HTTP_PORT)
    payload = b"GET /early HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"

    def body():
        early = b64url(vless_tcp_header("127.0.0.1", HTTP_PORT, payload))
        head, _ = ws_probe(SRV_PORT, "/ws", early)
        echoed = f"Sec-WebSocket-Protocol: {early}" in head
        end = time.time() + 4
        while time.time() < end and not backend.last:
            time.sleep(0.05)
        return echoed, (backend.last[0] if backend.last else "")

    try:
        return with_server(bin_path, "/ws?ed=2048", body)
    finally:
        backend.close()


def bad_early(bin_path):
    """非法 base64：不回显，后续仍按正常帧通道工作（首帧数据照收）。"""
    def body():
        head, _ = ws_probe(SRV_PORT, "/ws", "!!!not-base64!!!")
        return ("sec-websocket-protocol" in head.lower(), head.split("\r\n")[0])

    return with_server(bin_path, "/ws", body)


def path_with_query(bin_path):
    """服务端比 `URL.Path`：请求 `/ws?x=1` 仍应 101。"""
    def body():
        head, _ = ws_probe(SRV_PORT, "/ws?x=1")
        return head.split("\r\n")[0]

    return with_server(bin_path, "/ws", body)


def interop(server_bin, client_bin):
    """真实客户端（配置 `?ed=4096`）经 socks 打 HTTP 后端。"""
    backend = HttpBackend(HTTP_PORT)

    def body():
        c = subprocess.Popen([client_bin, "run", "-c", write_cfg(client_cfg("/ws?ed=4096"))],
                             env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(c)
        if not wait_port(SOCKS_PORT):
            return None
        time.sleep(0.4)
        try:
            return socks_http_get()
        except (RuntimeError, OSError):
            return None

    try:
        return with_server(server_bin, "/ws?ed=2048", body)
    finally:
        backend.close()


CAP_PORT = 12704


def client_early_header(client_bin):
    """客户端侧 `ed`：握手必须推迟到首包，并把首包塞进 `Sec-WebSocket-Protocol`。"""
    cap = {}
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", CAP_PORT))
    srv.listen(2)

    def acc():
        c, _ = srv.accept()
        c.settimeout(6)
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                data = c.recv(4096)
                if not data:
                    break
                buf += data
        except OSError:
            pass
        cap["head"] = buf
        c.close()

    threading.Thread(target=acc, daemon=True).start()
    cfg = client_cfg("/ws?ed=4096")
    cfg["outbounds"][0]["settings"]["port"] = CAP_PORT
    c = subprocess.Popen([client_bin, "run", "-c", write_cfg(cfg)],
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(c)
    try:
        if not wait_port(SOCKS_PORT):
            return None
        time.sleep(0.4)
        s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=8)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            s.close()
            return None
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + HTTP_PORT.to_bytes(2, "big"))
        time.sleep(1.0)
        s.close()
    except OSError:
        return None
    finally:
        try:
            c.kill()
        except OSError:
            pass
        srv.close()
    head = cap.get("head", b"").decode("latin1")
    for line in head.split("\r\n"):
        if line.lower().startswith("sec-websocket-protocol:"):
            raw = line.split(":", 1)[1].strip()
            pad = "=" * (-len(raw) % 4)
            try:
                return base64.urlsafe_b64decode(raw.replace("-", "+").replace("_", "/") + pad)
            except Exception:
                return b""
    return b""


def main():
    print("[1] 服务端回放握手头里的早期数据（不发帧）")
    off = early_replay(OFFICIAL)
    our = early_replay(RXRAY)
    check("官方：回显 + 后端收到首包", off == (True, "GET /early HTTP/1.1"),
          f"官方={off}")
    check("本仓：回显 + 后端收到首包", our == off, f"本仓={our} 官方={off}")

    print("[2] 非法 base64 头：忽略且不回显")
    off = bad_early(OFFICIAL)
    our = bad_early(RXRAY)
    check("官方：不回显且仍 101", off == (False, "HTTP/1.1 101 Switching Protocols"), f"官方={off}")
    check("本仓与官方一致", our == off, f"本仓={our} 官方={off}")

    print("[3] path 比较忽略 query")
    off = path_with_query(OFFICIAL)
    our = path_with_query(RXRAY)
    check("官方：/ws?x=1 → 101", off == "HTTP/1.1 101 Switching Protocols", f"官方={off}")
    check("本仓与官方一致", our == off, f"本仓={our} 官方={off}")

    print("[4] 互操作四象限（配置带 ?ed=）")
    cases = [
        ("官方客户端 → 官方服务端", interop(OFFICIAL, OFFICIAL)),
        ("官方客户端 → 本仓服务端", interop(RXRAY, OFFICIAL)),
        ("本仓客户端 → 官方服务端", interop(OFFICIAL, RXRAY)),
        ("本仓客户端 → 本仓服务端", interop(RXRAY, RXRAY)),
    ]
    for name, res in cases:
        check(name, res is not None and res[0] == "HTTP/1.1 200 OK" and res[1] == b"EARLY-OK",
              f"结果={res!r}")

    print("[5] 客户端 `ed`：握手推迟到首包，首包进 `Sec-WebSocket-Protocol`")
    off = client_early_header(OFFICIAL)
    our = client_early_header(RXRAY)
    check("官方：头里有非空早期数据", bool(off), f"官方={off!r}")
    # 首包是 vless 请求头（版本 0 + uuid + 附加长度 …），两边前 17 字节应完全一致。
    check("本仓：头里有非空早期数据且与官方同前缀",
          bool(our) and our[:17] == off[:17], f"本仓={our[:32]!r} 官方={off[:32]!r}")

    print(f"\n{ok} 通过 / {fail} 失败")
    return 1 if fail else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        killall()
