#!/usr/bin/env python3
"""mux 出站载波复用对拍：并发会话共用一条载波，并发度（concurrency）按官方归一化。

官方两处语义（v26.11.9）：
1. `app/proxyman/outbound/handler.go` 的归一化——`concurrency < 0` 关闭 mux；
   0..=128（含显式 0 与缺省）一律置为 **128**；>128 用原值。
2. `common/mux/client.go` 的 picker——持锁期间「找空闲 worker / 建新 worker」，
   新建 worker 先入池再拨号，所以并发的会话都会落到同一条载波上，只有
   worker 的活跃会话数达到上限时才新建下一条。

本脚本用「只 accept 不回包」的握持型后端制造长存活子流，验证：
- concurrency 取 8 或 16（都会被归一成 128）时，20 条并发会话只用 **1 条**载波；
- concurrency 取 129 时，140 条并发会话用 **2 条**载波。

用法：
    python3 testenv/tools/mux_concurrency_diff.py --rxray target/devthin/rxray [-k 关键字]
"""

import argparse
import os
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402
import mux_outbound_interop as M  # noqa: E402
import mux_inbound_log_diff as MI  # noqa: E402


def hold_backend():
    """只 accept、不回包的后端：子流保持活跃，用来观察载波分配。"""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(256)
    conns = []

    def accept_loop():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            conns.append(conn)

    threading.Thread(target=accept_loop, daemon=True).start()
    return sock, sock.getsockname()[1]


def run_once(server_bin, client_bin, proto, concurrency, sessions):
    tmp = tempfile.mkdtemp()
    backend, backend_port = hold_backend()
    crt = key = cert_sha = None
    if proto == "trojan":
        crt, key = V.make_cert(tmp)
        cert_sha = V.cert_sha256(crt)
    server_port = V.free_port()
    server = V.Instance(
        server_bin,
        MI.server_config(proto, server_port, crt, key),
        tmp,
        "srv",
    )
    client = None
    try:
        if not MI.wait_port(server_port):
            raise SystemExit(f"{proto} 服务端未就绪")
        socks_port = V.free_port()
        while socks_port == server_port:
            socks_port = V.free_port()
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"udp": False},
                    "tag": "cli-in",
                }
            ],
            "outbounds": [
                dict(
                    MI.client_outbound(proto, server_port, cert_sha),
                    mux={"enabled": True, "concurrency": concurrency},
                )
            ],
        }
        client = V.Instance(V.OFFICIAL, cfg, tmp, "cli")
        if not MI.wait_port(socks_port):
            raise SystemExit(f"{proto} 客户端未就绪")
        socks = []
        for i in range(sessions):
            try:
                s = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
                s.sendall(b"\x05\x01\x00")
                if s.recv(2) != b"\x05\x00":
                    s.close()
                    continue
                s.sendall(
                    b"\x05\x01\x00\x01"
                    + socket.inet_aton("127.0.0.1")
                    + backend_port.to_bytes(2, "big")
                )
                rep = s.recv(10)
                if len(rep) < 2 or rep[1] != 0:
                    s.close()
                    continue
                s.sendall(b"ping%d" % i)
                socks.append(s)
            except OSError:
                pass
        time.sleep(1.0)
        carriers = M.carrier_connects(server.log_path, proto)
        return carriers, len(socks)
    finally:
        for s in locals().get("socks", []):
            try:
                s.close()
            except OSError:
                pass
        if client is not None:
            client.stop()
        server.stop()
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

    cases = []
    for proto in ("socks", "http", "vless", "vmess", "ss", "trojan"):
        cases.append(
            {
                "name": f"{proto} concurrency=8 / 20 会话",
                "proto": proto,
                "concurrency": 8,
                "sessions": 20,
                "expect": 1,
            }
        )
    for proto in ("socks", "http"):
        cases.append(
            {
                "name": f"{proto} concurrency=129 / 140 会话",
                "proto": proto,
                "concurrency": 129,
                "sessions": 140,
                "expect": 2,
            }
        )
    cases = [c for c in cases if not args.filter or args.filter in c["name"]]

    bad = 0
    for case in cases:
        proto = case["proto"]
        base, base_n = run_once(V.OFFICIAL, V.OFFICIAL, proto, case["concurrency"], case["sessions"])
        ours, our_n = run_once(V.OFFICIAL, rxray, proto, case["concurrency"], case["sessions"])
        problems = []
        if base_n != our_n:
            problems.append(f"建连数不同 base={base_n} ours={our_n}")
        if ours != base:
            problems.append(f"载波数不同 base={base} ours={ours}")
        if ours != case["expect"]:
            problems.append(f"载波数不是预期 {case['expect']}：{ours}")
        if problems:
            bad += 1
            print(f"DIFF {case['name']}")
            for p in problems:
                print(f"  {p}")
        else:
            print(f"OK   {case['name']} 载波={ours}（官方 {base}）")
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
