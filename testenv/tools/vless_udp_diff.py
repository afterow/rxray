#!/usr/bin/env python3
"""VLESS 入站 UDP（command=0x02 UDP over TCP）数据面对拍（官方 vs rxray）。

用 python 侧实现一个最小 VLESS 客户端（无 TLS，`security: none`），发 UDP 命令后按
长度前缀分帧收发，比较服务端回的帧：

- 请求头：`版本(0) | uuid(16) | addon 长度(1)=0 | command(1)=2 | port(2) | 地址头`
- 响应头：`版本(0) | addon 长度(1)=0`，之后是载荷帧
- 帧：`长度(2, 大端) | 载荷`（双向同格式，官方 `LengthPacketReader/Writer`）

用法：
  python3 testenv/tools/vless_udp_diff.py [--rxray target/debug/rxray] [-k 过滤]
"""
import argparse
import json
import os
import socket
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


def addr_field(host):
    """VLESS 头里地址不带端口：端口在大端 2 字节里先于地址类型出现。"""
    if host.replace(".", "").isdigit():
        return b"\x01" + socket.inet_aton(host)
    if ":" in host:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    return b"\x03" + bytes([len(host)]) + host.encode()


def head(uuid_bin, cmd, host, port):
    return (
        b"\x00"
        + uuid_bin
        + b"\x00"
        + bytes([cmd])
        + struct.pack("!H", port)
        + addr_field(host)
    )


def free_tcp_port(start=26500, span=400):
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


def freedom_settings(case):
    if case.get("default_block"):
        return {}
    return {
        "finalRules": [
            {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8", "::1/128"]}
        ]
    }


def recv_exact(s, n, timeout=2.0):
    s.settimeout(timeout)
    buf = b""
    try:
        while len(buf) < n:
            b = s.recv(n - len(buf))
            if not b:
                return None
            buf += b
    except (socket.timeout, OSError):
        return None
    return buf


def read_frame(s, timeout=1.5):
    ln = recv_exact(s, 2, timeout)
    if ln is None:
        return {"stage": "timeout"}
    n = struct.unpack("!H", ln)[0]
    if n == 0:
        return {"stage": "empty"}
    payload = recv_exact(s, n, timeout)
    if payload is None:
        return {"stage": "short"}
    return {"stage": "ok", "payload": payload}


def send_frame(s, payload):
    s.sendall(struct.pack("!H", len(payload)) + payload)


def run(binary, case, backend):
    tmp = tempfile.mkdtemp(prefix="vlessudp.")
    port = free_tcp_port()
    cmd = case.get("cmd", 2)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID}],
                    "decryption": "none",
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
            s = socket.create_connection(("127.0.0.1", port), timeout=3)
        except OSError:
            time.sleep(0.2)
            continue
        s.sendall(head(case.get("uuid", UUID_BIN), cmd, "127.0.0.1", backend.port))
        # 官方是把响应头和数据一起 flush 的：先等响应头会死等，所以先发一帧。
        send_frame(s, b"probe")
        hdr = recv_exact(s, 2, 0.6)
        if hdr is not None:
            r = read_frame(s, 0.4)
            if r.get("stage") == "ok":
                res["up"] = True
                res["resp_header"] = hdr.hex()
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


def probe_roundtrip(s, backend, port):
    send_frame(s, b"ping")
    return read_frame(s)


def probe_multi(s, backend, port):
    out = []
    for i in range(3):
        send_frame(s, ("m%d" % i).encode())
        out.append(read_frame(s).get("payload"))
    return {"replies": out}


def probe_big(s, backend, port):
    send_frame(s, b"q" * 4000)
    r = read_frame(s, 3.0)
    return {"len": len(r.get("payload", b"")), "head": r.get("payload", b"")[:5]}


def probe_empty(s, backend, port):
    """长度 0 的帧：官方读成空 MultiBuffer，`SplitFirst` 得到 nil 直接跳过。"""
    send_frame(s, b"")
    return read_frame(s, 1.0)


def probe_split(s, backend, port):
    s.sendall(struct.pack("!H", 4))
    time.sleep(0.1)
    s.sendall(b"ping")
    return read_frame(s)


def probe_bad_uuid(s, backend, port):
    """换一个未授权的 uuid：协议头校验失败，官方直接关连接。"""
    try:
        s2 = socket.create_connection(("127.0.0.1", port), timeout=3)
    except OSError as e:
        return {"connect_error": type(e).__name__}
    s2.sendall(head(bytes(16), 2, "127.0.0.1", backend.port))
    r = read_frame(s2, 1.0)
    s2.close()
    return r


def probe_bad_cmd(s, backend, port):
    """cmd=5 未定义：官方应在协议头校验后关闭连接。"""
    try:
        s2 = socket.create_connection(("127.0.0.1", port), timeout=3)
    except OSError as e:
        return {"connect_error": type(e).__name__}
    s2.sendall(head(UUID_BIN, 5, "127.0.0.1", backend.port))
    r = read_frame(s2, 1.0)
    s2.close()
    return r


CASES = [
    {"name": "udp 回环", "probe": probe_roundtrip},
    {"name": "同连接连发 3 帧", "probe": probe_multi},
    {"name": "4000 字节载荷", "probe": probe_big},
    {"name": "长度 0 的帧", "probe": probe_empty},
    {"name": "长度与载荷分两次写", "probe": probe_split},
    {"name": "未授权 uuid", "probe": probe_bad_uuid},
    {"name": "未定义 cmd", "probe": probe_bad_cmd},
    {"name": "默认私网阻断（无 finalRules）", "default_block": True, "probe": probe_roundtrip},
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
