#!/usr/bin/env python3
"""VMess UDP 数据面互操作对拍：官方与本仓互为客户端/服务端。

VMess 的 UDP 走 `command=0x02`（UDP over TCP 连接），与 VLESS/SS 的 UDP 形态完全不同，
此前完全没有覆盖。这里用同一份配置分别跑 `官方服务端 + 本仓客户端` 与
`本仓服务端 + 官方客户端`，两方向结果必须一致。

覆盖 udp 回环 / 域名目标 / 连续多包 / 4KB 大包 / 默认私网阻断。

用法：
    python3 testenv/tools/vmess_udp_interop.py --rxray target/debug/rxray
"""

import argparse
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402  复用后端桩与基础工具

UUID_BAD = V.UUID_BAD


class UdpEcho:
    """UDP 回声桩：收到什么回什么。"""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(3.0)
        self.port = self.sock.getsockname()[1]

    def start_echo(self, n=1):
        """后台回声 n 个包（必须在发包前调用，收包是阻塞的）。"""
        self._n = n

        def loop():
            for _ in range(n):
                try:
                    data, addr = self.sock.recvfrom(65535)
                except OSError:
                    return
                try:
                    self.sock.sendto(data, addr)
                except OSError:
                    return

        self._th = threading.Thread(target=loop, daemon=True)
        self._th.start()

    def join(self):
        th = getattr(self, "_th", None)
        if th is not None:
            th.join(timeout=8)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def server_config(case, port, crt, key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vmess",
                "settings": {"clients": [{"id": V.UUID, "alterId": 0}]},
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": crt, "keyFile": key}]
                    },
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def client_config(case, socks_port, server_port, crt):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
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
                            "port": server_port,
                            "users": [{"id": case.get("client_uuid", V.UUID), "alterId": 0}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": V.cert_sha256(crt),
                    },
                },
            }
        ],
    }


class SocksUdp:
    """socks5 UDP ASSOCIATE 的最小实现。"""

    def __init__(self, socks_port):
        self.tcp = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
        self.tcp.sendall(b"\x05\x01\x00")
        if V.recv_exact(self.tcp, 2, 3.0) != b"\x05\x00":
            raise OSError("greeting")
        self.tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("127.0.0.1") + b"\x00\x00")
        rep = V.recv_exact(self.tcp, 10, 5.0)
        if len(rep) < 10 or rep[1] != 0:
            raise OSError(f"associate rep {rep!r}")
        self.relay = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.settimeout(3.0)

    def send(self, host, port, payload):
        if host == "localhost":
            hdr = b"\x00\x00\x00\x03" + bytes([len(host)]) + host.encode()
        else:
            hdr = b"\x00\x00\x00\x01" + socket.inet_aton(host)
        self.udp.sendto(hdr + port.to_bytes(2, "big") + payload, self.relay)

    def recv(self, timeout=3.0):
        self.udp.settimeout(timeout)
        data, _ = self.udp.recvfrom(65535)
        # 跳过 socks5 UDP 响应头（ATYP=1 时 10 字节）
        if len(data) >= 10 and data[3] == 1:
            return data[10:]
        if len(data) >= 3 and data[3] == 3:
            n = data[4]
            return data[5 + n + 2 :]
        return data

    def close(self):
        for s in (self.udp, self.tcp):
            try:
                s.close()
            except OSError:
                pass


def probe_roundtrip(port, backend, silent, case):
    backend.start_echo(1)
    su = SocksUdp(port)
    try:
        su.send("127.0.0.1", backend.port, b"udp-ping")
        got = su.recv()
        return {"up": got == b"udp-ping", "data": got}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        su.close()


def probe_domain(port, backend, silent, case):
    backend.start_echo(1)
    su = SocksUdp(port)
    try:
        su.send("localhost", backend.port, b"udp-domain")
        got = su.recv()
        return {"up": got == b"udp-domain", "data": got}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        su.close()


def probe_multi(port, backend, silent, case):
    backend.start_echo(3)
    su = SocksUdp(port)
    try:
        out = []
        for i in range(3):
            su.send("127.0.0.1", backend.port, ("m%d" % i).encode())
        for _ in range(3):
            out.append(su.recv())
        # UDP 不保证顺序（尤其是不同服务端实现的上报路径），比内容集合而不是到达顺序。
        return {"replies": sorted(out)}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        su.close()


def probe_4k(port, backend, silent, case):
    payload = b"q" * 4000
    backend.start_echo(1)
    su = SocksUdp(port)
    try:
        su.send("127.0.0.1", backend.port, payload)
        got = su.recv(5.0)
        return {"len": len(got), "ok": got == payload}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        su.close()


def probe_block(port, backend, silent, case):
    """默认私网阻断：包被丢，客户端收不到回应（两侧都应超时）。"""
    try:
        su = SocksUdp(port)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        su.send("127.0.0.1", backend.port, b"blocked")
        got = su.recv(1.5)
        return {"up": True, "data": got}
    except OSError:
        return {"up": False}
    finally:
        su.close()


def build_cases():
    allow = V.ALLOW_LOCAL
    return [
        {"name": "udp 回环", "final_rules": allow, "probe": probe_roundtrip},
        {"name": "域名目标", "final_rules": allow, "probe": probe_domain},
        {"name": "连续多包", "final_rules": allow, "probe": probe_multi},
        {"name": "4KB 大包", "final_rules": allow, "probe": probe_4k},
        {"name": "默认私网阻断", "final_rules": [], "probe": probe_block},
    ]


def run_direction(server_bin, client_bin, case, tmp, tag):
    workdir = tempfile.mkdtemp(dir=tmp)
    crt, key = V.make_cert(workdir)
    backend = UdpEcho()
    server_port = V.free_port()
    while True:
        socks_port = V.free_port()
        if socks_port != server_port:
            break
    srv = V.Instance(server_bin, server_config(case, server_port, crt, key), workdir, "srv")
    cli = V.Instance(client_bin, client_config(case, socks_port, server_port, crt), workdir, "cli")
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        res = case["probe"](socks_port, backend, False, case)
        return res, srv.log_path, cli.log_path
    finally:
        cli.stop()
        srv.stop()
        backend.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", "--filter", default=None)
    args = ap.parse_args()
    rxray = os.path.abspath(args.rxray)
    if not os.access(V.OFFICIAL, os.X_OK):
        print(f"缺少官方二进制：{V.OFFICIAL}")
        return 2
    cases = [c for c in build_cases() if not args.filter or args.filter in c["name"]]
    tmp = tempfile.mkdtemp()
    bad = 0
    for case in cases:
        a, a_srv, a_cli = run_direction(V.OFFICIAL, rxray, case, tmp, "os")
        b, b_srv, b_cli = run_direction(rxray, V.OFFICIAL, case, tmp, "so")
        if a != b:
            bad += 1
            print(f"DIFF {case['name']}")
            print(f"  --- 官方服务端 + 本仓客户端 {a}")
            print(f"  +++ 本仓服务端 + 官方客户端 {b}")
            for p in (a_srv, a_cli, b_srv, b_cli):
                print(f"  log {p}")
        else:
            print(f"OK   {case['name']} {a}")
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
