#!/usr/bin/env python3
"""VLESS fallbacks 的 unix socket dest（清单 A9）。

官方 `infra/conf/vless.go` 的 dest -> type 推断：
  - `filepath.IsAbs(dest)`（`/path`）或 `@` 开头 → `unix`；
  - `@@name` 在 linux/android 上把 `@` 之后的字节拷进
    `RawSockaddrUnix{}.Path`（107 字节）长度的缓冲、尾部补零，
    这样能和 haproxy 的定长抽象 socket 名字对上；
  - 纯数字 → `localhost:<port>`；`host:port` → `tcp`。
rxray 之前在校验层直接拒绝 unix dest（`unix domain socket dest ... not supported`）。

三个场景各起一个 unix 服务端，客户端用 TLS 连入站后发非 VLESS 首包，
应被转到 unix socket 并回显标记；用官方二进制跑同一份配置做对照。
"""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
PAD_LEN = 107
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


class UnixMark:
    """unix 流服务端：收到任意字节后回一个标记。"""

    def __init__(self, bind_addr, mark, path=None):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.bind(bind_addr)
        self.s.listen(8)
        self.mark = mark
        self.path = path
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            try:
                c.recv(4096)
                c.sendall(self.mark)
                # 只写不读就 close 会让内核发 RST，对端接收缓冲里的 mark 会被丢掉，
                # 客户端只能看到 EOF（偶发 `b''`）。半关写端后把剩余数据读干净。
                c.shutdown(socket.SHUT_WR)
                while c.recv(4096):
                    pass
            except OSError:
                pass
            finally:
                c.close()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass
        if self.path:
            try:
                os.unlink(self.path)
            except OSError:
                pass


def wait_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def tls_probe(port, mark, timeout=8.0):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    raw = socket.create_connection(("127.0.0.1", port), timeout)
    s = ctx.wrap_socket(raw, server_hostname="www.example.com")
    try:
        s.sendall(b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
        return s.recv(64)
    finally:
        s.close()


def run_binary(binary, dest, tag):
    port = free_port()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": CERT, "keyFile": KEY}],
                        "alpn": ["http/1.1"],
                    },
                },
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": UUID}],
                    "fallbacks": [{"dest": dest}],
                },
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    fd, path = tempfile.mkstemp(prefix=f"fb-unix-{tag}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/vless_fallback_unix-{tag}.log", "wb")
    p = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return p, path, port, log


def scenario(name, dest, bind_addr, mark, path=None):
    srv = UnixMark(bind_addr, mark, path)
    p, cfgpath, port, log = run_binary(BIN, dest, name)
    try:
        assert wait_port(port), f"{name}: 入站没起来"
        got = tls_probe(port, mark)
        check(f"{name} fallback 落到 unix socket", got == mark, repr(got))
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        os.unlink(cfgpath)
        log.close()
        srv.close()


def main():
    uniq = f"{os.getpid()}"
    sock_path = f"/tmp/{uniq}-rxray-fb.sock"
    # 1) 绝对路径
    scenario("abs-path", sock_path, sock_path, b"FB-UNIX-PATH", sock_path)
    # 2) 抽象命名空间 `@name`
    scenario("abstract", f"@rxray-fb-abs-{uniq}", f"\0rxray-fb-abs-{uniq}".encode(), b"FB-UNIX-ABS")
    # 3) `@@name`：抽象名按 RawSockaddrUnix.Path 长度补零
    # `@@name`：官方把 `@name` 拷进 107 字节零缓冲，Go 的 dial 再把首字符 `@` 去掉，
    # 所以内核侧的名字是 `name` 补齐到 106 字节。
    pad = f"rxray-fb-pad-{uniq}".encode()
    padded_name = pad + b"\0" * (PAD_LEN - 1 - len(pad))
    scenario("abstract-padded", f"@@{pad.decode()}", b"\0" + padded_name, b"FB-UNIX-PAD")

    # 4) 官方对照：同一份 abs 路径配置
    if os.path.exists(os.path.join(ROOT, "bin", "xray")):
        sock2 = f"/tmp/{os.getpid()}-rxray-fb-off.sock"
        srv = UnixMark(sock2, b"FB-OFFICIAL", sock2)
        p, cfgpath, port, log = run_binary(
            os.path.join(ROOT, "bin", "xray"), sock2, "official"
        )
        try:
            assert wait_port(port), "official: 入站没起来"
            got = tls_probe(port, b"FB-OFFICIAL")
            check("官方二进制同配置同样落到 unix socket", got == b"FB-OFFICIAL", repr(got))
        finally:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
            os.unlink(cfgpath)
            log.close()
            srv.close()

    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
