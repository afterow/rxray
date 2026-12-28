"""xudp 载波池归属对拍：`xudpConcurrency` 打开时 UDP 走**独立的**载波池。

官方 `app/proxyman/outbound/handler.go` 把 UDP 分给两个互不相干的管理器：

- `xudpConcurrency > 0` → `h.xudp`（xudp 管理器），载波池与并发上限都由它自己管，
  上限就是配置里的原值（不像 `mux.concurrency` 那样把 0..=128 归一成 128）；
- `xudpConcurrency == 0`（含缺省）→ `h.xudp` 为 nil，UDP 与 TCP 一样落在 `h.mux`
  的池里，共用一个并发名额。

两边混用一个池时，先建立的 TCP 会话会占掉名额，UDP 会话只能另拨载波或反过来，
载波条数与归属都和官方不同。本脚本用「先占 mux 池、再打多个 UDP 目标」的方式把
这个差异量出来：

| 维度 | 观测点 |
| --- | --- |
| 阶段 A（只打 TCP） | 服务端 `received request for tcp:v1.mux.cool` 行数 = mux 池载波数 |
| 阶段 B（同时打 N 个 UDP 目标） | 上面行数的总增量 = xudp 池新增载波数 |
| 数据面 | 每个目标的 UDP 回声 |

顺序（逐个目标、前一个关联先关）与并发（N 条关联同时打开、同时发包）两种节奏
都要一致：顺序时名额应当归还、复用同一条载波；并发时按 `xudpConcurrency` 上限
拆载波。
"""
import argparse
import os
import socket
import struct
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mux_concurrency_diff as MC  # noqa: E402
import udp_data_diff as DD  # noqa: E402
import vmess_tcp_interop as V  # noqa: E402
import vmess_udp_interop as U  # noqa: E402
import xudp_diff as X  # noqa: E402

CARRIER = "received request for tcp:v1.mux.cool"


def hold_backend():
    """只 accept、不回包的 TCP 后端：让 mux 子流保持活跃，占住 mux 池名额。"""
    return MC.hold_backend()


def s5_connect(port, dst_port):
    """建立一条 socks5 CONNECT 到 `127.0.0.1:dst_port`，返回连接（失败返回 None）。"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            s.close()
            return None
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst_port.to_bytes(2, "big")
        )
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            s.close()
            return None
        s.sendall(b"ping")
        return s
    except OSError:
        return None


def udp_packet(dst_port, payload=b"hi"):
    return (
        b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dst_port) + payload
    )


def run_once(server_bin, client_bin, mux, tcp_sessions=2, udp_targets=3, mode="seq"):
    tmp = tempfile.mkdtemp()
    back, back_port = hold_backend()
    echoes = [U.UdpEcho() for _ in range(udp_targets)]
    for e in echoes:
        e.start_echo(1)
    server_port = V.free_port()
    while True:
        socks_port = V.free_port()
        if socks_port != server_port:
            break
    srv = V.Instance(server_bin, X.server_config(server_port), tmp, "srv")
    cli = V.Instance(client_bin, X.client_config(socks_port, server_port, mux), tmp, "cli")
    socks = []
    udp_socks = []
    try:
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        # 阶段 A：占住 mux 池
        for _ in range(tcp_sessions):
            s = s5_connect(socks_port, back_port)
            if s is not None:
                socks.append(s)
        time.sleep(0.6)
        base = open(srv.log_path, errors="replace").read().count(CARRIER)

        # 阶段 B：打 udp_targets 个 UDP 目标
        ok = 0
        if mode == "seq":
            for e in echoes:
                r = DD.s5_udp_roundtrip(socks_port, e.port)
                if r.get("stage") == "ok":
                    ok += 1
                time.sleep(0.4)
        else:
            for e in echoes:
                hs, err = DD.s5_handshake(socks_port)
                if err:
                    raise SystemExit(f"socks UDP ASSOCIATE 失败：{err}")
                ctrl, host, rport = hs
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.settimeout(2.0)
                udp_socks.append((ctrl, u, host, rport, e.port))
            for _, u, host, rport, dport in udp_socks:
                u.sendto(udp_packet(dport), (host, rport))
            for _, u, *_ in udp_socks:
                try:
                    u.recvfrom(4096)
                    ok += 1
                except OSError:
                    pass
        time.sleep(0.8)
        text = open(srv.log_path, errors="replace").read()
        return {"base": base, "total": text.count(CARRIER), "ok": ok, "want": udp_targets}
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        for item in udp_socks:
            for s in (item[0], item[1]):
                try:
                    s.close()
                except OSError:
                    pass
        cli.stop()
        srv.stop()
        back.close()


CASES = [
    {
        "name": "顺序 xudpConcurrency=2",
        "mux": {"enabled": True, "concurrency": 8, "xudpConcurrency": 2},
        "mode": "seq",
        "expect": 2,
    },
    {
        "name": "顺序 xudpConcurrency=1",
        "mux": {"enabled": True, "concurrency": 8, "xudpConcurrency": 1},
        "mode": "seq",
        "expect": 2,
    },
    {
        "name": "顺序 xudp缺省（共用 mux 池）",
        "mux": {"enabled": True, "concurrency": 8},
        "mode": "seq",
        "expect": 1,
    },
    {
        "name": "并发 xudpConcurrency=1",
        "mux": {"enabled": True, "concurrency": 8, "xudpConcurrency": 1},
        "mode": "par",
        "expect": 4,
    },
    {
        "name": "并发 xudpConcurrency=2",
        "mux": {"enabled": True, "concurrency": 8, "xudpConcurrency": 2},
        "mode": "par",
        "expect": 3,
    },
    {
        "name": "并发 xudp缺省（共用 mux 池）",
        "mux": {"enabled": True, "concurrency": 8},
        "mode": "par",
        "expect": 1,
    },
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", "--filter", default=None)
    args = ap.parse_args()
    rxray = os.path.abspath(args.rxray)
    if not os.access(V.OFFICIAL, os.X_OK):
        print(f"缺少官方二进制：{V.OFFICIAL}")
        return 2
    cases = [c for c in CASES if not args.filter or args.filter in c["name"]]
    bad = 0
    for case in cases:
        base = run_once(V.OFFICIAL, V.OFFICIAL, case["mux"], mode=case["mode"])
        ours = run_once(V.OFFICIAL, rxray, case["mux"], mode=case["mode"])
        problems = []
        if base["base"] != ours["base"]:
            problems.append(f"阶段 A 载波数不同 base={base['base']} ours={ours['base']}")
        if ours["base"] != 1:
            problems.append(f"阶段 A 载波数不是 1：{ours['base']}")
        if base["total"] != ours["total"]:
            problems.append(
                f"总载波数不同 base={base['total']} ours={ours['total']}"
                f"（阶段 A {ours['base']} + xudp 池）"
            )
        if ours["total"] != case["expect"]:
            problems.append(f"总载波数不是预期 {case['expect']}：{ours['total']}")
        if base["ok"] != ours["ok"] or ours["ok"] != ours["want"]:
            problems.append(
                f"UDP 回声数不同 base={base['ok']} ours={ours['ok']} want={ours['want']}"
            )
        if problems:
            bad += 1
            print(f"FAIL {case['name']}")
            for p in problems:
                print(f"     {p}")
        else:
            print(
                f"OK   {case['name']} 载波 {ours['base']}+{ours['total'] - ours['base']}"
                f"（官方 {base['base']}+{base['total'] - base['base']}），"
                f"回声 {ours['ok']}/{ours['want']}"
            )
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
