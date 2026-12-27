#!/usr/bin/env python3
"""trojan 入站 UDP（cmd=0x03 UDP associate）数据面对拍（官方 vs rxray）。

用 python 侧实现一个最小 trojan 客户端（TLS + 明文握手头），在一条 TLS 连接上做
UDP associate，比较服务端回的 UDP 帧：

- 请求：`hex(sha224(password))(56) || CRLF || cmd(1) || 地址头 || CRLF || 载荷`
- UDP 帧：`地址头 || 长度(2, 大端) || CRLF || 载荷`（双向同格式）

用法：
  python3 testenv/tools/trojan_udp_diff.py [--rxray target/debug/rxray] [-k 过滤]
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


class UdpEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(8192)
            except OSError:
                return
            try:
                self.sock.sendto(b"echo:" + data, addr)
            except OSError:
                pass


def addr_header(host, port):
    if host.replace(".", "").isdigit():
        return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    return b"\x03" + bytes([len(host)]) + host.encode() + struct.pack("!H", port)


def split_addr(d):
    atyp = d[0]
    i = 1
    if atyp == 1:
        host = socket.inet_ntoa(d[i:i + 4])
        i += 4
    elif atyp == 3:
        n = d[i]
        host = d[i + 1:i + 1 + n].decode(errors="replace")
        i += 1 + n
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, d[i:i + 16])
        i += 16
    else:
        return None
    port = struct.unpack("!H", d[i:i + 2])[0]
    return atyp, host, port, i + 2


def hex_sha224(s):
    return hashlib.sha224(s.encode()).hexdigest().encode()


def recv_exact(s, n, timeout=2.0):
    s.settimeout(timeout)
    buf = b""
    try:
        while len(buf) < n:
            b = s.recv(n - len(buf))
            if not b:
                return None
            buf += b
    except (socket.timeout, ssl.SSLError, OSError):
        return None
    return buf


def read_frame(s, timeout=1.5):
    """读一个 UDP 帧 → (atyp, host, port, payload) 或状态串。"""
    hdr = recv_exact(s, 1, timeout)
    if hdr is None:
        return {"stage": "timeout"}
    if hdr[0] == 1:
        need = 1 + 4
    elif hdr[0] == 4:
        need = 1 + 16
    elif hdr[0] == 3:
        ln = recv_exact(s, 1, timeout)
        if ln is None:
            return {"stage": "short"}
        body = recv_exact(s, ln[0] + 2, timeout)
        if body is None:
            return {"stage": "short"}
        host = body[:ln[0]].decode(errors="replace")
        port = struct.unpack("!H", body[ln[0]:ln[0] + 2])[0]
        tail = recv_exact(s, 4, timeout)
        if tail is None:
            return {"stage": "short"}
        return _finish(s, 3, host, port, tail)
    else:
        return {"stage": "atyp", "atyp": hdr[0]}
    body = recv_exact(s, need - 1 + 2, timeout)
    if body is None:
        return {"stage": "short"}
    full = hdr + body
    parts = split_addr(full)
    if parts is None:
        return {"stage": "addr"}
    atyp, host, port, off = parts
    tail = recv_exact(s, 4, timeout)
    if tail is None:
        return {"stage": "short"}
    return _finish(s, atyp, host, port, tail)


def _finish(s, atyp, host, port, tail):
    if tail[2:] != b"\r\n":
        return {"stage": "frame", "tail": tail[:4].hex()}
    ln = struct.unpack("!H", tail[:2])[0]
    payload = b""
    if ln:
        payload = recv_exact(s, ln)
        if payload is None:
            return {"stage": "short"}
    return {"stage": "ok", "atyp": atyp, "host": host, "port": port, "payload": payload}


def free_tcp_port(start=26000, span=400):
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


def connect(port, password=PASSWORD, cmd=3, host="127.0.0.1", dport=None, plain_tls=True):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", port), timeout=3)
    s = ctx.wrap_socket(raw, server_hostname="localhost")
    if not plain_tls:
        return s
    head = hex_sha224(password) + b"\r\n" + bytes([cmd]) + addr_header(host, dport) + b"\r\n"
    s.sendall(head)
    return s


def send_frame(s, host, port, payload):
    s.sendall(addr_header(host, port) + struct.pack("!H", len(payload)) + b"\r\n" + payload)


def run(binary, case, backend):
    tmp = tempfile.mkdtemp(prefix="trojanudp.")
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
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [
                            {"certificateFile": crt, "keyFile": key}
                        ]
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
            s = connect(port, dport=backend.port)
        except OSError:
            time.sleep(0.2)
            continue
        send_frame(s, "127.0.0.1", backend.port, b"probe")
        r = read_frame(s, 0.3)
        if r.get("stage") == "ok":
            res["up"] = True
            break
        s.close()
        time.sleep(0.2)
    if res["up"]:
        try:
            res.update(case["probe"](s, backend, port))
        except OSError as e:
            res["io_error"] = str(e)[:60]
        s.close()
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def probe_roundtrip2(s, backend, port):
    send_frame(s, "127.0.0.1", backend.port, b"ping")
    return read_frame(s)


def probe_domain(s, backend, port):
    send_frame(s, "localhost", backend.port, b"ping")
    return read_frame(s)


def probe_multi(s, backend, port):
    out = []
    for i in range(3):
        send_frame(s, "127.0.0.1", backend.port, ("m%d" % i).encode())
        out.append(read_frame(s).get("payload"))
    return {"replies": out}


def probe_big(s, backend, port):
    send_frame(s, "127.0.0.1", backend.port, b"z" * 4000)
    r = read_frame(s, 3.0)
    return {"len": len(r.get("payload", b"")), "head": r.get("payload", b"")[:5]}


def probe_empty(s, backend, port):
    send_frame(s, "127.0.0.1", backend.port, b"")
    return read_frame(s)


def probe_wrong_password(s, backend, port):
    """口令错：握手头校验失败，官方直接关连接、不回任何数据。"""
    try:
        s2 = connect(port, password="nope", dport=backend.port)
    except OSError as e:
        return {"connect_error": type(e).__name__}
    send_frame(s2, "127.0.0.1", backend.port, b"ping")
    r = read_frame(s2, 1.0)
    s2.close()
    return r


def probe_bad_cmd(s, backend, port):
    """cmd=0x09 未定义：官方关闭连接。"""
    try:
        s2 = connect(port, cmd=9, dport=backend.port)
    except OSError as e:
        return {"connect_error": type(e).__name__}
    send_frame(s2, "127.0.0.1", backend.port, b"ping")
    r = read_frame(s2, 1.0)
    s2.close()
    return r


def probe_split_write(s, backend, port):
    """地址头与 CRLF/载荷拆成两次写：服务端要能按缓冲区拼起来。"""
    hdr = addr_header("127.0.0.1", backend.port) + struct.pack("!H", 4)
    s.sendall(hdr)
    time.sleep(0.1)
    s.sendall(b"\r\nping")
    return read_frame(s)


def probe_default_block(s, backend, port):
    send_frame(s, "127.0.0.1", backend.port, b"ping")
    return read_frame(s, 1.0)


CASES = [
    {"name": "udp 回环", "probe": probe_roundtrip2},
    {"name": "域名目标回封", "probe": probe_domain},
    {"name": "同连接连发 3 帧", "probe": probe_multi},
    {"name": "4000 字节载荷", "probe": probe_big},
    {"name": "空载荷帧", "probe": probe_empty},
    {"name": "口令错误", "probe": probe_wrong_password},
    {"name": "未定义 cmd", "probe": probe_bad_cmd},
    {"name": "地址与载荷分两次写", "probe": probe_split_write},
    {"name": "默认私网阻断（无 finalRules）", "default_block": True, "probe": probe_default_block},
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None)
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    backend = UdpEcho()
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        off = run(OFFICIAL, c, backend)
        rx = run(rxray, c, backend)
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
