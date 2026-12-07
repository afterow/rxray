#!/usr/bin/env python3
"""mux xudp 的 full-cone 复用（`#52`）。

官方客户端（vmess + `mux.xudpConcurrency`）经同一条 SOCKS5 UDP 关联把报文打到
两个不同目标。官方 `common/mux` 的服务端按 GlobalID 复用**一个** UDP 套接字，
所以两个目标看到的来源端口相同；rxray 以前是「每个 mux 子流一个 socket」，
两个目标会拿到不同端口。

用例用两个 UDP 回显服务记录来源端口，断言：
  1. 两个目标都能收到 `echo:` 回包；
  2. 两次的来源端口相同（full-cone 生效）；
再对官方服务端跑一遍同样的断言做口径对照。

# E2E_PORTS: 26561-26569
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RX = os.path.join(ROOT, "target", "debug", "rxray")
OFF = os.path.join(ROOT, "testenv", "bin", "xray")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SRV = 26561
SOCKS = 26562
PORT_A = 26563
PORT_B = 26564
ALLOW = {
    "finalRules": [
        {
            "action": "allow",
            "ip": [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fd00::/8",
            ],
        }
    ]
}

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


def echo_server(port, seen):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))

    def loop():
        while True:
            try:
                d, addr = s.recvfrom(4096)
            except OSError:
                return
            seen.setdefault(port, set()).add(addr[1])
            try:
                s.sendto(b"echo:" + d, addr)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return s


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def read_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise OSError("eof")
        buf += d
    return buf


def socks_udp_two_targets(seen):
    """一条 SOCKS5 UDP 关联里依次打两个目标，返回两个回包（失败为 None）。"""
    s = socket.create_connection(("127.0.0.1", SOCKS), 2)
    s.settimeout(2)
    s.sendall(b"\x05\x01\x00")
    read_exact(s, 2)
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    read_exact(s, 4)
    rest = read_exact(s, 6)
    relay_port = struct.unpack(">H", rest[4:6])[0]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2)
    out = []
    for port in (PORT_A, PORT_B):
        pkt = (
            b"\x00\x00\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + struct.pack(">H", port)
            + b"hi"
        )
        u.sendto(pkt, ("127.0.0.1", relay_port))
        try:
            data = u.recv(4096)
        except OSError:
            data = b""
        out.append(data)
        time.sleep(0.3)
    u.close()
    s.close()
    return out


def run_case(bin_path, tag):
    seen = {}
    keep = [echo_server(PORT_A, seen), echo_server(PORT_B, seen)]
    tmp = tempfile.mkdtemp()
    srv = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SRV,
                "protocol": "vmess",
                "settings": {"clients": [{"id": UUID}]},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": ALLOW}],
    }
    sp = os.path.join(tmp, "s.json")
    with open(sp, "w") as f:
        json.dump(srv, f)
    cli = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": SRV,
                            "users": [{"id": UUID, "security": "auto"}],
                        }
                    ]
                },
                "mux": {"enabled": True, "concurrency": 8, "xudpConcurrency": 8},
            }
        ],
    }
    cp = os.path.join(tmp, "c.json")
    with open(cp, "w") as f:
        json.dump(cli, f)
    procs = [
        subprocess.Popen(
            [bin_path, "run", "-c", sp],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ),
        subprocess.Popen(
            [OFF, "run", "-c", cp],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ),
    ]
    try:
        if not (wait_port(SRV) and wait_port(SOCKS)):
            check(f"{tag}: 起进程", False, "监听未就绪")
            return
        got = socks_udp_two_targets(seen)
        check(f"{tag}: 目标 A 回包", got[0] != b"" and got[0].endswith(b"echo:hi"), repr(got[0]))
        check(f"{tag}: 目标 B 回包", got[1] != b"" and got[1].endswith(b"echo:hi"), repr(got[1]))
        pa, pb = seen.get(PORT_A, set()), seen.get(PORT_B, set())
        print(f"  INFO {tag}: 来源端口 A={pa} B={pb}")
        check(
            f"{tag}: 两个目标共用同一来源端口",
            len(pa) == 1 and len(pb) == 1 and pa == pb,
            f"A={pa} B={pb}",
        )
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        for s in keep:
            s.close()


def main():
    print("mux xudp full-cone（#52）")
    run_case(RX, "rxray")
    run_case(OFF, "official")
    print(f"RESULT ok={ok} fail={fail}")


if __name__ == "__main__":
    main()
