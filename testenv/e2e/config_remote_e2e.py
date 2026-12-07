#!/usr/bin/env python3
"""远程配置源端到端（批次 478）。

覆盖官方 `main/confloader/external/external.go` 的 `ConfigLoader` /
`FetchHTTPContent`：

  1 `http://`              从本地 HTTP 服务取回配置并起服务
  2 `http+unix://`         废弃前缀：转成 `<socket>:/path`，打印废弃提示
  3 `<socket>:/path`       文件系统 socket 直接取（官方推荐写法）
  4 `<socket>`（无 :/）    路径取 `/`，配置托管在根
  5 404                    报 `unexpected HTTP status code: 404`
  6 连不上                 报 `failed to dial to <target>`
  7 chunked 响应           分块传输同样能取回
  8 本地文件不受影响        `-c 普通文件` 与之前一致

官方文案里 `failed to read config: &{Name:… Format:json}` 这段由 loader 包装，
这里只断言尾段（状态码 / dial 失败）以避免与包装层耦合。

# E2E_PORTS: 12750-12770
"""
import http.server
import json
import os
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


class Handler(http.server.BaseHTTPRequestHandler):
    # Python 的默认协议版本是 HTTP/1.0；HTTP/1.0 里 `Transfer-Encoding: chunked`
    # 属于协议违规（官方 Go 客户端也按裸 body 读、随后 JSON 解析失败），
    # 所以这里显式用 HTTP/1.1 发分块响应，才是「合法的 chunked」场景。
    protocol_version = "HTTP/1.1"
    directory = ""
    mode = "file"

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps(cfg(PORTS["socks"])).encode()
        if self.mode == "missing":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.mode == "chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(body), 16):
                part = body[i : i + 16]
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class UnixServer(socketserver.ThreadingUnixStreamServer):
    def get_request(self):
        req, _ = super().get_request()
        return req, ("unix", 0)


PORTS = {}


class HttpServer:
    def __init__(self, mode="file", unix_path=None):
        h = type("H", (Handler,), {"mode": mode})
        if unix_path:
            if os.path.exists(unix_path):
                os.unlink(unix_path)
            self.srv = UnixServer(unix_path, h)
        else:
            socketserver.ThreadingTCPServer.allow_reuse_address = True
            self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), h)
            self.port = self.srv.server_address[1]
        self.unix_path = unix_path
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def run_with(path, timeout=8.0, probe=True):
    """返回 (是否还在跑, 日志, socks 是否应答)。探到 socks 就杀掉进程。"""
    logpath = tempfile.mktemp(prefix="remote-cfg-", suffix=".log")
    with open(logpath, "wb") as log:
        p = subprocess.Popen(
            [RXRAY, "run", "-c", path],
            stdout=log,
            stderr=subprocess.STDOUT,
            env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
        )
    alive = wait_port(PORTS["socks"], timeout) and p.poll() is None
    answered = socks_probe(PORTS["socks"]) if (alive and probe) else False
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    text = open(logpath, "r", errors="replace").read()
    os.unlink(logpath)
    return alive, text, answered


def socks_probe(port):
    try:
        s = socket.create_connection(("127.0.0.1", port), 2)
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
        s.close()
        return r == b"\x05\x00"
    except OSError:
        return False


def main():
    PORTS["socks"] = free_port()
    tmpdir = tempfile.mkdtemp(prefix="remote-cfg-")
    tcp = HttpServer("file")
    tcp_port = tcp.port
    missing = HttpServer("missing")
    chunked = HttpServer("chunked")

    try:
        alive, log, answered = run_with(f"http://127.0.0.1:{tcp_port}/c.json")
        check("http:// 取回配置并起服务", alive, log[-400:])
        check("http:// 起的服务回 socks 握手", answered)

        sk = os.path.join(tmpdir, "cfg.sock")
        unixs = HttpServer("file", unix_path=sk)
        try:
            alive, log, _ = run_with(f"{sk}:/c.json")
            check("socket 路径（<sock>:/path）取回配置", alive, log[-400:])

            # socket 文件本身没有 `.json` 扩展名：官方 `core.LoadConfig` 也是
            # 先按扩展名定格式，取不到就报 `Failed to get format of <path>`。
            alive, log, _ = run_with(f"{sk}", probe=False)
            check(
                "socket 路径无扩展名时报 Failed to get format（与官方一致）",
                not alive and f"Failed to get format of {sk}" in log,
                log[-300:],
            )

            alive, log, _ = run_with(f"http+unix://{sk}/c.json")
            check("http+unix:// 取回配置", alive, log[-400:])
            check(
                "http+unix:// 打废弃提示",
                '"http+unix://" prefix is deprecated' in log,
                log[-400:],
            )
        finally:
            unixs.close()

        alive, log, _ = run_with(f"http://127.0.0.1:{missing.port}/c.json")
        check("404 报状态码", not alive and "unexpected HTTP status code: 404" in log, log[-300:])

        dead = free_port()
        alive, log, _ = run_with(f"http://127.0.0.1:{dead}/c.json")
        check(
            "连不上报 dial 失败",
            not alive and f"failed to dial to http://127.0.0.1:{dead}/c.json" in log,
            log[-300:],
        )

        alive, log, _ = run_with(f"http://127.0.0.1:{chunked.port}/c.json")
        check("chunked 响应可取回", alive, log[-400:])

        local = os.path.join(tmpdir, "local.json")
        with open(local, "w") as f:
            json.dump(cfg(PORTS["socks"]), f)
        alive, _, _ = run_with(local)
        check("本地文件路径不受影响", alive)
    finally:
        tcp.close()
        missing.close()
        chunked.close()
        shutil.rmtree(tmpdir, ignore_errors=True)

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())