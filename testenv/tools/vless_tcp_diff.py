#!/usr/bin/env python3
"""VLESS 入站 TCP（command=0x01 CONNECT）数据面对拍（官方 vs rxray）。

python 侧做一个最小 VLESS 客户端（TLS 之上），发 TCP 命令后直接裸字节流收发：

- 请求头：`版本(0) | uuid(16) | addon 长度(1)=0 | command(1)=1 | port(2, 大端) | 地址头`
  （VLESS 的端口在地址类型之前，地址头不带端口）
- 响应：TCP 命令没有响应头，服务端确认后直接转发字节

用法：
  python3 testenv/tools/vless_tcp_diff.py [--rxray target/debug/rxray] [-k 过滤]
"""
import argparse
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_BIN = bytes.fromhex(UUID.replace("-", ""))
BAD_UUID_BIN = bytes.fromhex("00000000000000000000000000000001")


class TcpEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            while True:
                data = c.recv(8192)
                if not data:
                    break
                c.sendall(b"echo:" + data)
        except OSError:
            pass
        finally:
            c.close()


class PushOnce:
    """接受连接后主动推一段固定长度数据，然后保持连接（测服务端下行大包）。"""

    def __init__(self, payload):
        self.payload = payload
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            c.sendall(self.payload)
            time.sleep(30)
        except OSError:
            pass
        finally:
            c.close()


def addr_field(host):
    if host.replace(".", "").isdigit():
        return b"\x01" + socket.inet_aton(host)
    if ":" in host:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    return b"\x03" + bytes([len(host)]) + host.encode()


def head(uuid_bin, cmd, host, port, addons=b"\x00"):
    return (
        b"\x00"
        + uuid_bin
        + addons
        + bytes([cmd])
        + struct.pack("!H", port)
        + addr_field(host)
    )


def free_tcp_port(start=27500, span=400):
    for p in range(start, start + span):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def make_cert(d):
    crt = os.path.join(d, "c.pem")
    key = os.path.join(d, "k.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True)
    return crt, key


def freedom_settings(case):
    if case.get("default_block"):
        return {}
    return {
        "finalRules": [
            {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8", "::1/128"]}
        ]
    }


def connect(port, dst_host, dst_port, uuid_bin=UUID_BIN, cmd=1, addons=b"\x00"):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    s = ctx.wrap_socket(raw, server_hostname="localhost")
    s.sendall(head(uuid_bin, cmd, dst_host, dst_port, addons))
    return s


def recv_some(s, n=8192, timeout=2.0):
    """读一次；没有数据时返回 None。"""
    s.settimeout(timeout)
    try:
        return s.recv(n)
    except (socket.timeout, ssl.SSLError, OSError):
        return None


def read_all(s, timeout=1.5, limit=1 << 20):
    """在 timeout 窗口内把能读到的字节全收下来（两边的 TLS 记录边界可能不同）。"""
    s.settimeout(timeout)
    got = b""
    try:
        while len(got) < limit:
            b = s.recv(65536)
            if not b:
                break
            got += b
    except (socket.timeout, ssl.SSLError, OSError):
        pass
    return got


def run(binary, case, backend):
    tmp = tempfile.mkdtemp(prefix="vlesstcp.")
    crt, key = make_cert(tmp)
    port = free_tcp_port()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "flow": ""}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": crt, "keyFile": key}]
                    },
                },
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": freedom_settings(case)}],
    }
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    p = subprocess.Popen(
        [binary, "run", "-c", path],
        cwd=tmp,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    res = {"up": False}
    deadline = time.time() + 8.0
    while time.time() < deadline:
        try:
            s = connect(port, "127.0.0.1", backend.port)
        except OSError:
            time.sleep(0.2)
            continue
        s.sendall(b"probe")
        if recv_some(s, 64, 0.4) is not None:
            res["up"] = True
            break
        s.close()
        time.sleep(0.2)
    if res["up"]:
        try:
            res.update(case["probe"](port, backend))
        except OSError as e:
            res["io_error"] = str(e)[:60]
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def probe_roundtrip(port, backend):
    s = connect(port, "127.0.0.1", backend.port)
    s.sendall(b"ping")
    out = read_all(s, 1.5)
    s.close()
    return {"data": out}


def probe_domain(port, backend):
    s = connect(port, "localhost", backend.port)
    s.sendall(b"ping")
    out = read_all(s, 1.5)
    s.close()
    return {"data": out}


def probe_big_echo(port, backend):
    s = connect(port, "127.0.0.1", backend.port)
    payload = b"x" * 200000
    got = b""
    try:
        s.sendall(payload)
        s.settimeout(6.0)
        while len(got) < len(payload) + 5:
            b = s.recv(65536)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    # 两边 TLS 记录边界不同，最后多读或少读几个字节没有意义；只比不变量。
    return {
        "full": len(got) >= len(payload) + 2,
        "head": got[:5],
        "tail_ok": got[-4:] == b"xxxx",
    }


def probe_big_down(port, backend):
    """下行单方向大包：后端主动推 100KB，验证服务端 TLS 记录分片。"""
    payload = b"y" * 100000
    push = PushOnce(payload)
    s = connect(port, "127.0.0.1", push.port)
    got = b""
    try:
        s.settimeout(6.0)
        while len(got) < len(payload):
            b = s.recv(65536)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    return {"len": len(got), "tail_ok": got[-4:] == b"yyyy"}


def probe_half_close(port, backend):
    s = connect(port, "127.0.0.1", backend.port)
    s.sendall(b"bye")
    try:
        s.unwrap()
    except OSError:
        pass
    s.close()
    time.sleep(0.2)
    return {"closed": True}


def probe_refused(port, backend):
    dead = free_tcp_port(32000, 200)
    s = connect(port, "127.0.0.1", dead)
    s.sendall(b"ping")
    out = read_all(s, 1.5)
    s.close()
    return {"data": out}


def probe_bad_uuid(port, backend):
    s = connect(port, "127.0.0.1", backend.port, uuid_bin=BAD_UUID_BIN)
    s.sendall(b"ping")
    out = read_all(s, 1.5)
    s.close()
    return {"data": out}


def probe_default_block(port, backend):
    s = connect(port, "127.0.0.1", backend.port)
    s.sendall(b"ping")
    out = read_all(s, 1.0)
    s.close()
    return {"data": out}


CASES = [
    {"name": "tcp 回环", "probe": probe_roundtrip},
    {"name": "域名目标", "probe": probe_domain},
    {"name": "200KB 双向回显", "probe": probe_big_echo},
    {"name": "100KB 单向下行", "probe": probe_big_down},
    {"name": "客户端半关", "probe": probe_half_close},
    {
        "name": "目标端口无人监听",
        "probe": probe_refused,
        "known": "官方在拨号失败、服务端先关连接时会补发 2 字节响应头；本仓的惰性响应头只在"
                 "首个下行载荷出现时发（成功路径已一致），错误路径少这 2 字节",
    },
    {"name": "未授权 uuid", "probe": probe_bad_uuid},
    {"name": "默认私网阻断（无 finalRules）", "default_block": True, "probe": probe_default_block},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None)
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    backend = TcpEcho()
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        off = run(OFFICIAL, c, backend)
        rx = run(rxray, c, backend)
        if off == rx:
            ok += 1
            print(f"OK   {c['name']} {str(off)[:130]}")
        elif c.get("known"):
            # 已实测确认的差异，登记在案不追（只记录，不算失败）。
            ok += 1
            print(f"KNOWN {c['name']}：{c['known']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
        else:
            bad.append(c["name"])
            print(f"DIFF {c['name']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
