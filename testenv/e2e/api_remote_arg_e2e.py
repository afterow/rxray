#!/usr/bin/env python3
"""`xray api` 的远程参数（`loadArg`）：rxray 与官方逐字对照。

官方 `main/commands/all/api/shared.go`：
  - 只认 `http(s)://`，其余按本地文件读（所以 `ftp://…` 会变成 `open ftp://…: no such file…`）；
  - 非 200 → `unexpected HTTP status code: <code>`；
  - 拨号失败 → `failed to dial to <target>`（注意**不带**内层错误链）；
  - 调用方包一层 `failed to load <arg>: `。

用例只覆盖加载阶段的失败路径（成功后会继续去 dial api 服务，需要真 gRPC 服务，
与加载无关）；另外用 200 的远程配置确认「加载成功后进入 dial 阶段」两边一致。
"""

import http.server
import json
import os
import socket
import socketserver
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY = os.path.join(ROOT, "bin", "xray")

ok = 0
fail = 0

CFG = {
    "log": {"loglevel": "warning"},
    "inbounds": [
        {"tag": "i", "listen": "127.0.0.1", "port": 10800, "protocol": "socks", "settings": {}}
    ],
    "outbounds": [{"protocol": "freedom"}],
}


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = json.dumps(CFG).encode()
        if self.path.endswith("/404.json"):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def start_server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def run(binpath, target, api_port):
    env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.join(ROOT, "bin"))
    p = subprocess.run(
        [binpath, "api", "adi", "-s", f"127.0.0.1:{api_port}", target],
        capture_output=True,
        text=True,
        env=env,
    )
    out = (p.stdout + p.stderr).strip().splitlines()
    return p.returncode, out


def compare(label, target, api_port):
    rx = run(BIN, target, api_port)
    go = run(XRAY, target, api_port)
    check(f"{label} 与官方一致", rx == go, f"\n    rx={rx}\n    go={go}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    srv = start_server()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    api_port = free_port()

    compare("远程 200（加载成功后进入 dial 阶段）", f"{base}/a.json", api_port)
    compare("远程 404", f"{base}/404.json", api_port)
    compare("远程连不上", f"http://127.0.0.1:{api_port}/x.json", api_port)
    compare("非 http(s) 按本地文件读", "ftp://example.com/x.json", api_port)
    srv.shutdown()
    print(f"{ok} passed / {fail} failed")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
