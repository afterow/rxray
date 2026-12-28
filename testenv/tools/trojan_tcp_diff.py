#!/usr/bin/env python3
"""trojan 入站 TCP（cmd=0x01 CONNECT）数据面对拍（官方 vs rxray）。

python 侧做最小 trojan 客户端（TLS + 握手头），连到本机 TCP echo 后端，比较转发行为：

- 握手头：`hex(sha224(password))(56) || CRLF || cmd(1) || 地址头(port 在前?) || CRLF`
  （trojan 的地址头是 `类型|地址|端口`，端口在大端 2 字节里跟在地址后面）
- 之后就是裸字节流

用法：
  python3 testenv/tools/trojan_tcp_diff.py [--rxray target/debug/rxray] [-k 过滤]
"""
import argparse
import hashlib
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

PASSWORD = "trojan-pass"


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


class Silent:
    """只接受连接、不回任何字节的 TCP 后端（用于半关与超时用例）。"""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(c)


def addr_header(host, port):
    if host.replace(".", "").isdigit():
        head = b"\x01" + socket.inet_aton(host)
    else:
        head = b"\x03" + bytes([len(host)]) + host.encode()
    return head + struct.pack("!H", port)


def free_tcp_port(start=27000, span=400):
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


def stream_of(case, crt, key):
    if case.get("plain"):
        return {"network": "tcp", "security": "none"}
    return {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {"certificates": [{"certificateFile": crt, "keyFile": key}]},
    }


def connect(port, dst_host, dst_port, password=PASSWORD, cmd=1, plain=False, split=0, case_split_at=0):
    """`plain=True` 时走 `security: none` 的裸 TCP；`split` 为握手头分几段写。"""
    if plain:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    else:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        s = ctx.wrap_socket(raw, server_hostname="localhost")
    head = (
        hashlib.sha224(password.encode()).hexdigest().encode()
        + b"\r\n"
        + bytes([cmd])
        + addr_header(dst_host, dst_port)
        + b"\r\n"
    )
    if case_split_at and len(head) > case_split_at:
        s.sendall(head[:case_split_at])
        time.sleep(0.05)
        s.sendall(head[case_split_at:])
    elif split <= 1:
        s.sendall(head)
    else:
        # 每段长度均分，段间小睡，模拟分片写。
        step = max(1, len(head) // split)
        for off in range(0, len(head), step):
            s.sendall(head[off:off + step])
            time.sleep(0.03)
    return s


def recv_some(s, n=8192, timeout=2.0):
    s.settimeout(timeout)
    try:
        return s.recv(n)
    except (socket.timeout, ssl.SSLError, OSError):
        return None


def run(binary, case, backend, silent):
    tmp = tempfile.mkdtemp(prefix="trojantcp.")
    crt, key = make_cert(tmp)
    port = free_tcp_port()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PASSWORD}]},
                "streamSettings": stream_of(case, crt, key),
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
            s = connect(port, "127.0.0.1", backend.port, plain=case.get("plain", False),
                split=case.get("split", 0), case_split_at=case.get("split_at", 0))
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
            res.update(case["probe"](port, backend, silent, case))
        except OSError as e:
            res["io_error"] = str(e)[:60]
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def probe_roundtrip(port, backend, silent, case):
    s = connect(port, "127.0.0.1", backend.port, plain=case.get("plain", False),
                split=case.get("split", 0), case_split_at=case.get("split_at", 0))
    s.sendall(b"ping")
    out = recv_some(s, 64, 2.0)
    s.close()
    return {"data": out}


def probe_domain(port, backend, silent, case):
    s = connect(port, "localhost", backend.port, plain=case.get("plain", False))
    s.sendall(b"ping")
    out = recv_some(s, 64, 2.0)
    s.close()
    return {"data": out}


def probe_big(port, backend, silent, case):
    s = connect(port, "127.0.0.1", backend.port, plain=case.get("plain", False),
                split=case.get("split", 0), case_split_at=case.get("split_at", 0))
    payload = b"x" * 200000
    got = b""
    try:
        s.sendall(payload)
        s.settimeout(5.0)
        while len(got) < len(payload) + 5:
            b = s.recv(65536)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    return {"len": len(got), "head": got[:5], "tail_ok": got[-4:] == b"xxxx"}


def probe_big_1m(port, backend, silent, case):
    s = connect(port, "127.0.0.1", backend.port)
    payload = b"z" * (1 << 20)
    got = b""
    try:
        s.sendall(payload)
        s.settimeout(15.0)
        while len(got) < len(payload) + 5:
            b = s.recv(65536)
            if not b:
                break
            got += b
    except OSError:
        pass
    s.close()
    return {"full": len(got) >= len(payload) + 5, "head": got[:5], "tail_ok": got[-4:] == b"zzzz"}


def probe_half_close(port, backend, silent, case):
    """写完后半关：官方把 EOF 透传给后端，后端回完数据再关。"""
    s = connect(port, "127.0.0.1", backend.port, plain=case.get("plain", False),
                split=case.get("split", 0), case_split_at=case.get("split_at", 0))
    s.sendall(b"bye")
    try:
        s.unwrap()
    except OSError:
        pass
    s.close()
    time.sleep(0.2)
    return {"closed": True}


def probe_refused(port, backend, silent, case):
    """目标端口没人监听：官方直接关连接（不回数据）。"""
    dead = free_tcp_port(31500, 200)
    s = connect(port, "127.0.0.1", dead, plain=case.get("plain", False))
    s.sendall(b"ping")
    out = recv_some(s, 64, 1.5)
    s.close()
    return {"data": out}


def probe_default_block(port, backend, silent, case):
    s = connect(port, "127.0.0.1", backend.port, plain=case.get("plain", False),
                split=case.get("split", 0), case_split_at=case.get("split_at", 0))
    s.sendall(b"ping")
    out = recv_some(s, 64, 1.0)
    s.close()
    return {"data": out}


CASES = [
    {"name": "tcp 回环", "probe": probe_roundtrip},
    {"name": "域名目标", "probe": probe_domain},
    {"name": "200KB 双向", "probe": probe_big},
    {"name": "客户端半关", "probe": probe_half_close},
    {"name": "目标端口无人监听", "probe": probe_refused},
    {"name": "默认私网阻断（无 finalRules）", "default_block": True, "probe": probe_default_block},
    {"name": "明文 tcp（security none）", "plain": True, "probe": probe_roundtrip},
    {"name": "握手头分三段写", "split": 3, "probe": probe_roundtrip},
    {"name": "首包 58 字节后再分段写", "split_at": 58, "probe": probe_roundtrip},
    {"name": "1MB 双向", "probe": probe_big_1m},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None)
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    backend = TcpEcho()
    silent = Silent()
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        off = run(OFFICIAL, c, backend, silent)
        rx = run(rxray, c, backend, silent)
        if off == rx:
            ok += 1
            print(f"OK   {c['name']} {str(off)[:130]}")
        else:
            bad.append(c["name"])
            print(f"DIFF {c['name']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
