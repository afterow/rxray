#!/usr/bin/env python3
"""masque 入站 TCP：客户端半关后目标迟到 RST，不能让服务端栈把还活着的搬运任务打崩。

场景：客户端 shutdown(SHUT_WR)，目标读到 EOF 之后不再回包、直接 RST（SO_LINGER=0）。
服务端 smoltcp 的 socket 会因为 RST 直接走到 Closed，`gc_closed` 会把 socket 和 NAT 记录回收；
但 `splice_flow` 任务还握着那个 SocketHandle，如果它继续访问已删除的 socket 就会 panic。

用例：
  1. 第一条连接走完「数据 + FIN → 目标 RST」，客户端应读到 EOF/错误；
  2. 服务端进程仍然存活；
  3. 同一入口再连一次仍能完成 socks 握手（说明栈没崩、NAT 也没被搞坏）。
"""

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
MPORT = 12619
SOCKS = 12620
TARGET = 12621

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


def reset_server(port):
    """读到 EOF 就 RST 掉连接。"""
    l = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port))
    l.listen(8)
    while True:
        try:
            c, _ = l.accept()
        except OSError:
            return
        threading.Thread(target=reset_conn, args=(c,), daemon=True).start()


def reset_conn(c):
    try:
        c.settimeout(10)
        while c.recv(4096):
            pass
    except OSError:
        pass
    # SO_LINGER=0 → close 时直接发 RST，而不是正常的 FIN。
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


def half_close_round():
    s = socks_connect(SOCKS, "127.0.0.1", TARGET)
    s.settimeout(10)
    s.sendall(b"payload-before-rst")
    time.sleep(0.3)
    s.shutdown(socket.SHUT_WR)
    data = b""
    eof = False
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                eof = True
                break
            data += chunk
    except OSError:
        eof = True
    s.close()
    return data, eof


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

    threading.Thread(target=reset_server, args=(TARGET,), daemon=True).start()
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL
                           , stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(MPORT) or not wait_port(SOCKS):
            check("监听", False)
            return 1
        time.sleep(0.5)
        data, eof = half_close_round()
        check("目标 RST 后客户端不再等", eof and data == b"", f"data={data[:60]!r} eof={eof}")
        time.sleep(0.5)
        check("服务端进程存活", srv.poll() is None, f"exit={srv.poll()}")
        try:
            s2 = socks_connect(SOCKS, "127.0.0.1", TARGET)
            s2.close()
            alive = True
        except OSError:
            alive = False
        check("第二条连接仍能握手", alive)
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
