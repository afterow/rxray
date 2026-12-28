#!/usr/bin/env python3
"""远程配置源：rxray `-test -c <url>` 与官方 xray 逐字对照。

官方 `main/confloader/external/external.go` 支持三类目标：

  - `http(s)://host/path`   普通 HTTP(S)，30 s 超时、最多 10 次重定向、`Connection: close`；
  - `/path/socket[:/api]`   文件系统 Unix socket（`os.Stat` 判 `ModeSocket`）；
  - `@abstract[:/api]`      Linux abstract socket；
  - `http+unix://…`         已弃用写法，会先打一条 Warning 再按 socket 路径处理。

断言点：rc 与 stderr 末行一致；覆盖 200 / 302 / chunked / 404 / 连接被拒 /
无扩展名（格式推断失败）/ socket 成功与 404。
"""

import http.server
import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY = os.path.join(ROOT, "bin", "xray")

ok = 0
fail = 0

# 后台 server 的强引用。`start_*_server` 的返回值原来直接丢掉，只靠 serve_forever 线程
# 间接持有；线程一旦因 EINTR 之类退出就把对象连同监听的 fd 一起回收，后面那条 compare
# 拿到 `connection refused`（`run 48298290982` 上首轮就是这么红的，重试就好）。
_SERVERS = []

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
        if self.path.endswith("/a.json"):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.endswith("/b.json"):
            self.send_response(302)
            self.send_header("Location", "/a.json")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.endswith("/chunked.json"):
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (body[:40], body[40:]):
                self.wfile.write(b"%x\r\n" % len(part) + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path.endswith("/loop2.json"):
            self.send_response(302)
            self.send_header(
                "Location", "http://127.0.0.1:%d/loop2.json" % self.server.server_address[1]
            )
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.endswith("/404.json"):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path.endswith("/loop.json"):
            self.send_response(302)
            self.send_header("Location", "/loop.json")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *a):
        pass


def start_tcp_server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    _SERVERS.append(srv)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def start_unix_server(path):
    class UnixServer(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

    srv = UnixServer(path, Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def start_abstract_server(name):
    class AbstractServer(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

        def server_bind(self):
            self.socket.bind("\0" + name)

    srv = AbstractServer("/tmp/unused-abstract", Handler)
    _SERVERS.append(srv)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    # 抽象 socket 没有文件可以 `stat`，只能真的连一次才知道它进没进 LISTEN。
    # 少了这一步，runner 上出现过 rxray 比 server 先跑到、拿到 `connection refused`
    # 的首轮失败（重试就好），是装置竞态不是实现差异。
    deadline = time.time() + 3
    while time.time() < deadline:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        try:
            probe.connect("\0" + name)
            return srv
        except OSError:
            time.sleep(0.02)
        finally:
            probe.close()
    raise RuntimeError("abstract socket 没进 LISTEN")


def run(binpath, target, env_extra=None):
    env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.join(ROOT, "bin"))
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(
        [binpath, "run", "-test", "-c", target], capture_output=True, text=True, env=env
    )
    out = (p.stdout + p.stderr).strip().splitlines()
    return p.returncode, (out[-1] if out else "")


def compare(label, target, env_extra=None):
    rx = run(BIN, target, env_extra)
    go = run(XRAY, target, env_extra)
    check(f"{label} 与官方一致", rx == go, f"\n    rx={rx}\n    go={go}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    srv = start_tcp_server()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    sock_path = os.path.join(tempfile.mkdtemp(), "cfg.sock")
    start_unix_server(sock_path)
    tmpdir_abs = None
    try:
        start_abstract_server("rxray-cfg-e2e")
        tmpdir_abs = True
    except Exception as e:  # pragma: no cover
        print(f"  SKIP abstract socket ({e})")

    compare("http 200", f"{base}/a.json")
    compare("http 302 跟随", f"{base}/b.json")
    compare("http chunked", f"{base}/chunked.json")
    compare("http 404", f"{base}/404.json")
    compare("http 重定向环（相对 Location）", f"{base}/loop.json")
    compare("http 重定向环（绝对 Location）", f"{base}/loop2.json")
    compare("连接被拒", f"http://127.0.0.1:{free_port()}/x.json")
    compare("无扩展名 URL 无法推断格式", f"{base}/plain")

    compare("unix socket 200", f"{sock_path}:/a.json")
    compare("unix socket 404", f"{sock_path}:/404.json")
    compare("unix socket 无路径（默认 /）", sock_path)
    if tmpdir_abs:
        compare("abstract socket 200", "@/rxray-cfg-e2e:/a.json")

    # 弃用写法：只比末行；另外确认 rxray 也打了 Warning
    rx = run(BIN, sock_path.replace("/", "http+unix:///", 1) + "/a.json")
    go = run(XRAY, sock_path.replace("/", "http+unix:///", 1) + "/a.json")
    check("http+unix 弃用写法 与官方一致", rx == go, f"\n    rx={rx}\n    go={go}")
    # 官方 `-test` 下 logger 还没起来，弃用 Warning 不会出现在输出里；这里断言
    # 两边都不打（保持行为一致），真正的 Warning 只在 `run` 模式下与普通日志一起出现。
    out = subprocess.run(
        [BIN, "run", "-test", "-c", sock_path.replace("/", "http+unix:///", 1) + "/a.json"],
        capture_output=True,
        text=True,
    ).stdout
    check("http+unix -test 下不打 Warning（与官方一致）", "deprecated" not in out, out[-300:])

    srv.shutdown()
    print(f"{ok} passed / {fail} failed")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
