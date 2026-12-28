#!/usr/bin/env python3
"""mux 出站子流的半关日志对拍。

场景：socks 入站 → <协议> 出站（mux 开启）→ TCP 后端。客户端发完数据后
`shutdown(SHUT_WR)` 半关写侧，后端读到 EOF 才回包（此时子流已被对端关闭，回包到不了）。

官方语义（`common/mux/client.go`）：子流读到 EOF 就 `Close()`，给对端发一帧 END；
服务端 `handle` 的读管道关闭，`buf.Copy` 报 closed pipe 并打 `session N ends.`。

本仓原先 shutdown 是空实现，上行半关时对端收不到 END，服务端少了这一行。
用例固定为 vless / vmess / ss / trojan 四种出站，比较回包、服务端日志多重集、客户端日志多重集。

用法：python3 testenv/tools/mux_halfclose_log_diff.py --rxray /abs/path/rxray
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
import xudp_diff as XU  # noqa: E402
import vmess_tcp_interop as VT  # noqa: E402
import ss_tcp_interop as ST  # noqa: E402
import trojan_tcp_interop as TT  # noqa: E402
import vmess_tcp_interop as V  # noqa: E402

CASES = ["vless", "vmess", "ss", "trojan"]
MUX = {"enabled": True, "concurrency": 8}


def backend():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    port = s.getsockname()[1]

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        data = b""
        while True:
            try:
                b = c.recv(4096)
            except OSError:
                break
            if not b:
                break
            data += b
        try:
            c.sendall(b"got:" + data)
        except OSError:
            pass
        c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s, port


def socks_connect(port, host, dport):
    c = socket.create_connection(("127.0.0.1", port), 4)
    c.sendall(b"\x05\x01\x00")
    c.recv(2)
    c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", dport))
    rep = c.recv(10)
    return c, rep


def norm(line):
    out = []
    for tok in line.split():
        if tok.startswith("[") and tok.endswith("]"):
            continue
        if ":" in tok and tok.rsplit(":", 1)[-1].isdigit():
            tok = tok.rsplit(":", 1)[0] + ":PORT"
        out.append(tok)
    return " ".join(out)


def pick(path):
    keys = ("mux", "tunneling request", "received request")
    lines = []
    for raw in open(path, errors="replace").read().splitlines():
        body = raw.split("] ", 1)[-1] if "] " in raw else raw
        if any(k in body for k in keys):
            lines.append(norm(body))
    return sorted(lines)


def run(case, server_bin, client_bin):
    tmp = tempfile.mkdtemp()
    be, bport = backend()
    sp, cp = V.free_port(), V.free_port()
    while cp == sp:
        cp = V.free_port()
    if case == "vless":
        srv_cfg = XU.server_config(sp)
        cli_cfg = XU.client_config(cp, sp, dict(MUX))
    elif case == "vmess":
        crt, key = V.make_cert(tmp)
        c = {"final_rules": V.ALLOW_LOCAL, "mux": dict(MUX)}
        srv_cfg = VT.server_config(c, sp, crt, key)
        cli_cfg = VT.client_config(c, cp, sp, crt)
    elif case == "ss":
        c = {"final_rules": V.ALLOW_LOCAL, "method": "aes-256-gcm",
             "password": "ss-a256", "mux": dict(MUX)}
        srv_cfg = ST.server_config(c, sp)
        cli_cfg = ST.client_config(c, cp, sp)
    else:
        crt, key = V.make_cert(tmp)
        c = {"final_rules": V.ALLOW_LOCAL, "mux": dict(MUX)}
        srv_cfg = TT.server_config(c, sp, crt, key)
        cli_cfg = TT.client_config(c, cp, sp, crt)
    # 这些构造函数默认 warning，这里要 info 才能逐行比对。
    srv_cfg["log"]["loglevel"] = "info"
    cli_cfg["log"]["loglevel"] = "info"
    srv = V.Instance(server_bin, srv_cfg, tmp, "srv")
    cli = V.Instance(client_bin, cli_cfg, tmp, "cli")
    try:
        end = time.time() + 8
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", cp), 1).close()
                break
            except OSError:
                time.sleep(0.2)
        c, rep = socks_connect(cp, "127.0.0.1", bport)
        c.sendall(b"hi")
        c.shutdown(socket.SHUT_WR)
        c.settimeout(4)
        out = b""
        try:
            while True:
                b = c.recv(4096)
                if not b:
                    break
                out += b
        except OSError:
            pass
        c.close()
        time.sleep(0.8)
        return {"rep": rep[1], "out": out}, pick(srv.log_path), pick(cli.log_path)
    finally:
        cli.stop()
        srv.stop()
        be.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True, help="本仓二进制绝对路径")
    a = ap.parse_args()
    mine = os.path.abspath(a.rxray)
    ok = 0
    for case in CASES:
        base = run(case, V.OFFICIAL, V.OFFICIAL)
        got = run(case, V.OFFICIAL, mine)
        diffs = [k for k in ("data", "srv", "cli") if base[i_of(k)] != got[i_of(k)]]
        if diffs:
            print(f"DIFF {case} 出站 mux 半关：{diffs}")
            for k, i in (("data", 0), ("srv", 1), ("cli", 2)):
                if k in diffs:
                    print(f"   {k} 官方={base[i]}")
                    print(f"   {k} 本仓={got[i]}")
        else:
            print(f"OK   {case} 出站 mux 半关 回包={got[0]} 日志一致（{len(got[1])}/{len(got[2])} 行）")
            ok += 1
    print(f"TOTAL {ok}/{len(CASES)} 一致")
    return 0 if ok == len(CASES) else 1


def i_of(k):
    return {"data": 0, "srv": 1, "cli": 2}[k]


if __name__ == "__main__":
    sys.exit(main())
