#!/usr/bin/env python3
"""trojan 入站 TCP 互操作对拍：官方与本仓互为客户端/服务端。

此前 trojan 的数据面验证都集中在服务端（`trojan_tcp_diff.py` 用 Python 客户端打两侧
服务端），本仓 trojan **出站**从未与官方服务端对过。这里用同一份配置分别跑
`官方服务端 + 本仓客户端` 与 `本仓服务端 + 官方客户端`，两方向结果必须一致。

覆盖回环 / 域名目标 / 200KB 双向 / 1MB 双向 / 客户端半关 / 口令不匹配 / 默认私网阻断。

用法：
    python3 testenv/tools/trojan_tcp_interop.py --rxray target/debug/rxray
"""

import argparse
import os
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402  复用后端桩与基础工具

PASSWORD = "rxx-trojan-pw"
PASSWORD_BAD = "rxx-trojan-wrong"


def server_config(case, port, crt, key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "trojan",
                "settings": {
                    "clients": [{"password": case.get("server_psw", PASSWORD)}],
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
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def client_config(case, socks_port, server_port, crt):
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "trojan",
                "settings": {
                    # 26.12.22：出站扁平化，`servers[0]` 迁移为 settings 直接字段。
                    "address": "127.0.0.1",
                    "port": server_port,
                    "password": case.get("client_psw", PASSWORD),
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
    if case.get("mux"):
        # 26.12.22：mux 挂在出站 `settings.multiplex`。
        out = dict(cfg["outbounds"][0])
        out["settings"] = {**out["settings"], "multiplex": {"maxInnerConns": 8, "xudpConcurrency": 8}}
        cfg["outbounds"] = [out]
    return cfg


def _probe_mux(port, backend):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port, delay_ok=6.0)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def probe_roundtrip(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def probe_domain(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "localhost", backend.port)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def _socks_connect(port, backend):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(b"\x05\x01\x00")
    if V.recv_exact(s, 2, 3.0) != b"\x05\x00":
        raise OSError("greeting")
    s.sendall(
        b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
    )
    rep = V.recv_exact(s, 10, 8.0)
    if len(rep) < 2 or rep[1] != 0:
        raise OSError(f"rep {rep!r}")
    return s


def probe_200k(port, backend, silent, case):
    payload = b"z" * 200_000
    try:
        s = _socks_connect(port, backend)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(payload)
        got = V.recv_some(s, len(payload) + 5, 15.0)
        return {"up": True, "len": len(got), "head": got[:5], "tail_ok": got[-4:] == b"zzzz"}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_1m(port, backend, silent, case):
    payload = b"m" * 1_000_000
    try:
        s = _socks_connect(port, backend)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(payload)
        got = V.recv_some(s, len(payload) + 5, 40.0)
        return {"up": True, "len": len(got), "head": got[:5], "tail_ok": got[-4:] == b"mmmm"}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_half_close(port, backend, silent, case):
    """发完立刻半关：trojan 的 EOF 靠 TCP 半关传达，两侧都应回显后收尾。"""
    try:
        s = _socks_connect(port, backend)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"half")
        s.shutdown(socket.SHUT_WR)
        got = V.recv_some(s, 9, 8.0)
        return {"up": got == b"echo:half", "data": got}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_bad_psw(port, backend, silent, case):
    """客户端口令不在服务端表里：两侧都拒绝，CONNECT 报错或无回显。"""
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port, delay_ok=1.0)
    if up and data != b"echo:ping":
        up = False
    return {"up": up, "data": data}


def probe_block(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port, delay_ok=1.0)
    return {"up": up, "data": data}


def build_cases():
    allow = V.ALLOW_LOCAL
    return [
        {"name": "tcp 回环", "final_rules": allow, "probe": probe_roundtrip},
        {"name": "域名目标", "final_rules": allow, "probe": probe_domain},
        {"name": "200KB 双向", "final_rules": allow, "probe": probe_200k},
        {"name": "1MB 双向", "final_rules": allow, "probe": probe_1m},
        {"name": "客户端半关", "final_rules": allow, "probe": probe_half_close},
        {
            "name": "mux 回环",
            "final_rules": allow,
            "mux": True,
            # mux 要先建 smux 会话再开子流，回显比裸连慢，放宽等待。
            "probe": lambda port, backend, silent, case: _probe_mux(port, backend),
        },
        {
            "name": "口令不匹配",
            "final_rules": allow,
            "client_psw": PASSWORD_BAD,
            "probe": probe_bad_psw,
        },
        {"name": "默认私网阻断", "final_rules": [], "probe": probe_block},
    ]


def run_direction(server_bin, client_bin, case, tmp, tag):
    workdir = tempfile.mkdtemp(dir=tmp)
    crt, key = V.make_cert(workdir)
    backend = V.TcpEcho()
    server_port = V.free_port()
    while True:
        socks_port = V.free_port()
        if socks_port != server_port:
            break
    srv = V.Instance(server_bin, server_config(case, server_port, crt, key), workdir, "srv")
    cli = V.Instance(client_bin, client_config(case, socks_port, server_port, crt), workdir, "cli")
    import time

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
