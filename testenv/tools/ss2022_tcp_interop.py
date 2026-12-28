#!/usr/bin/env python3
"""shadowsocks-2022 入站 TCP 互操作对拍：官方与本仓互为客户端/服务端。

同一份 ss-2022 配置分别跑 `官方服务端 + 本仓客户端` 与 `本仓服务端 + 官方客户端`，
两方向结果必须一致。覆盖 aes-128/256-gcm、chacha20-poly1305 三种方法，
以及回环 / 域名目标 / 200KB 双向 / 口令不匹配 / 默认私网阻断。

用法：
    python3 testenv/tools/ss2022_tcp_interop.py --rxray target/debug/rxray
"""

import argparse
import base64
import os
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmess_tcp_interop as V  # noqa: E402  复用后端桩与基础工具

METHODS = [
    ("2022-blake3-aes-128-gcm", 16),
    ("2022-blake3-aes-256-gcm", 32),
    ("2022-blake3-chacha20-poly1305", 32),
]


def psk(nbytes, seed):
    raw = bytes((seed + i) % 256 for i in range(nbytes))
    return base64.b64encode(raw).decode()


PSK_OK = psk(32, 7)
PSK_A128 = psk(16, 11)
PSK_BAD = psk(32, 99)
MU_SERVER_PSK = psk(32, 41)
MU_USER_A = psk(32, 43)
MU_USER_B = psk(32, 45)
MU_USER_C = psk(32, 47)


def server_config(case, port, crt, key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": case["method"],
                    "password": case.get("server_psw", psk_for(case["method"])),
                    **(
                        {"clients": [{"password": c} for c in case["server_clients"]]}
                        if case.get("server_clients")
                        else {}
                    ),
                    "network": "tcp",
                },
                "streamSettings": {"network": "tcp"},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def psk_for(method):
    return PSK_A128 if method.endswith("aes-128-gcm") else PSK_OK


def client_config(case, socks_port, server_port):
    outbound = {
        "protocol": "shadowsocks",
        "settings": {
            # 26.12.22：出站扁平化，`servers[0]` 迁移为 settings 直接字段。
            "address": "127.0.0.1",
            "port": server_port,
            "method": case["method"],
            "password": case.get("client_psw", psk_for(case["method"])),
        },
    }
    if case.get("mux"):
        # 官方 mux 是出站级开关，ss-2022 同样生效：首条 worker 是指向
        # `v1.mux.cool:9527` 的普通 2022 隧道。26.12.22 起挂在 `settings.multiplex`。
        outbound["settings"] = {**outbound["settings"], "multiplex": {"maxInnerConns": 8}}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [outbound],
    }


def probe_roundtrip(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def probe_domain(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "localhost", backend.port)
    return {"up": up, "data": data} if up else {"up": up, "err": err}


def probe_200k(port, backend, silent, case):
    payload = b"z" * 200_000
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"\x05\x01\x00")
        if V.recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
        )
        rep = V.recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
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


def probe_half_close(port, backend, silent, case):
    """发完立刻半关：2022 的每块带长度、EOF 靠 TCP 半关传达，两边都应回显后收尾。"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"\x05\x01\x00")
        if V.recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
        )
        rep = V.recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
        s.sendall(b"half")
        s.shutdown(socket.SHUT_WR)
        got = V.recv_some(s, 9, 5.0)
        return {"up": got == b"echo:half", "data": got}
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
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"\x05\x01\x00")
        if V.recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
        )
        rep = V.recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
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


def probe_bad_psw(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port, delay_ok=1.0)
    if up and data != b"echo:ping":
        up = False
    return {"up": up, "data": data}


def probe_block(port, backend, silent, case):
    up, data, err = V.probe_socks(port, "127.0.0.1", backend.port, delay_ok=1.0)
    return {"up": up, "data": data}


def probe_mux(port, backend, silent, case):
    """同一 mux carrier 上顺序开三条子流，验证复用而不是每条新建隧道。"""
    datas = []
    for i in range(3):
        up, data, err = V.probe_socks(
            port, "127.0.0.1", backend.port, delay_ok=8.0 if i == 0 else 4.0
        )
        if not up:
            return {"up": False, "round": i, "err": err}
        datas.append(data)
    return {"up": True, "data": datas}


def build_cases():
    cases = []
    for method, _n in METHODS:
        cases.append(
            {
                "name": f"{method.split('-')[-2]}-gcm 回环" if "gcm" in method else "chacha20 回环",
                "method": method,
                "final_rules": V.ALLOW_LOCAL,
                "probe": probe_roundtrip,
            }
        )
    cases.append(
        {
            "name": "域名目标",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_domain,
        }
    )
    cases.append(
        {
            "name": "200KB 双向",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_200k,
        }
    )
    cases.append(
        {
            "name": "客户端半关",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_half_close,
        }
    )
    cases.append(
        {
            "name": "1MB 双向",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_1m,
        }
    )
    cases.append(
        {
            "name": "chacha20 1MB 双向",
            "method": "2022-blake3-chacha20-poly1305",
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_1m,
        }
    )
    # SS2022 多用户（EIH）：服务端给 clients 表，客户端口令是「serverPSK:userPSK」。
    cases.append(
        {
            "name": "多用户表（第二个用户）",
            "method": "2022-blake3-aes-256-gcm",
            "server_psw": MU_SERVER_PSK,
            "server_clients": [MU_USER_A, MU_USER_B],
            "client_psw": MU_SERVER_PSK + ":" + MU_USER_B,
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_roundtrip,
        }
    )
    cases.append(
        {
            "name": "多用户表 + 表外用户",
            "method": "2022-blake3-aes-256-gcm",
            "server_psw": MU_SERVER_PSK,
            "server_clients": [MU_USER_A, MU_USER_B],
            "client_psw": MU_SERVER_PSK + ":" + MU_USER_C,
            "final_rules": V.ALLOW_LOCAL,
            "probe": probe_bad_psw,
        }
    )
    cases.append(
        {
            "name": "口令不匹配",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": V.ALLOW_LOCAL,
            "client_psw": PSK_BAD,
            "probe": probe_bad_psw,
        }
    )
    cases.append(
        {
            "name": "mux 回环",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": V.ALLOW_LOCAL,
            "mux": True,
            "probe": probe_mux,
        }
    )
    cases.append(
        {
            "name": "默认私网阻断",
            "method": "2022-blake3-aes-256-gcm",
            "final_rules": [],
            "probe": probe_block,
        }
    )
    return cases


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
    cli = V.Instance(client_bin, client_config(case, socks_port, server_port), workdir, "cli")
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
