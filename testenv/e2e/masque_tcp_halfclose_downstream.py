#!/usr/bin/env python3
"""masque 入站 TCP 的客户端半关只关一个方向：目标读到 EOF 后仍能继续回包。

场景：客户端 shutdown(SHUT_WR) 之后，目标读到 EOF，但仍要能继续往客户端发数据
（半关只关「客户端 → 目标」这一个方向）。

改前：客户端这一侧的 pump 读到 EOF 就直接 break 并 close socket，「数据 + FIN」既没
发完也没进隧道；服务端 take_ready_flows 只认 Established，CloseWait 的连接被永久跳过。
改后：客户端先推完数据再 close（发出 FIN），继续只读隧道方向；服务端接受 CloseWait，
并把客户端半关转成真实目标的 FIN（shutdown(write)）。

用例：
  1. 发 "payload-before-fin" → shutdown(SHUT_WR)，目标读到 EOF；
  2. 目标在 EOF 之后连发三段（after-eof-1/2/3，每段之间 sleep），客户端必须全部收到；
  3. 最后收到 EOF（目标 close）。
"""

import functools
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
MPORT = 12616
SOCKS = 12617
TARGET = 12618

ok = 0
fail = 0
seen = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def socks_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def eof_echo_server(port):
    """只有读到 EOF 才回包：证明客户端半关真的传到了这里。"""
    l = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port))
    l.listen(8)
    while True:
        try:
            c, _ = l.accept()
        except OSError:
            return
        threading.Thread(target=serve_eof_echo, args=(c,), daemon=True).start()


def serve_eof_echo(c):
    data = b""
    c.settimeout(15)
    try:
        while True:
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    if data:
        seen.append(data)
        for part in (b"after-eof-1", b"after-eof-2", b"after-eof-3"):
            try:
                c.sendall(part)
            except OSError:
                break
            time.sleep(0.2)
    try:
        c.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    c.close()


def round_trip():
    s = socks_connect(SOCKS, "127.0.0.1", TARGET)
    s.settimeout(15)
    payload = b"payload-before-fin"
    s.sendall(payload)
    time.sleep(0.5)
    s.shutdown(socket.SHUT_WR)
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return payload, data


def main():
    d = tempfile.mkdtemp()
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": MPORT,
            "settings": {"address": ["10.0.0.1/24"],
                         "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h2"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }
    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": MPORT, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h2"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1",
                                                             "pass": "p1"}}}],
    }
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w"))
    cp = os.path.join(d, "client.json"); json.dump(client, open(cp, "w"))

    threading.Thread(target=eof_echo_server, args=(TARGET,), daemon=True).start()
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(MPORT) or not wait_port(SOCKS):
            check("监听", False)
            return 1
        time.sleep(0.5)
        payload, data = round_trip()
        check("半关后目标仍能连续回包", data == b"after-eof-1after-eof-2after-eof-3", f"data={data[:80]!r}")
        check("目标收到 EOF 与数据", bool(seen) and seen[0] == payload, f"seen={seen!r}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
