#!/usr/bin/env python3
"""masque 出站：半关进行中隧道断掉，本地这一侧要立刻收到 EOF，而不是挂住。

场景：客户端已经 shutdown(SHUT_WR)（半关），目标一直不回包；此时隧道被关掉
（服务端进程退出）。旧实现里 pump 只在「对端收尾」或 60s 兜底时才退出，
这条 socks 连接就会一直挂着；修完之后泵任务发现隧道已死立刻收尾，
本地客户端能马上读到 EOF。

用例：
  1. 半关后把 msque 服务端杀掉；
  2. socks 客户端要在 5s 内读到 EOF（不是超时）。
"""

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
MPORT = 12613
SOCKS = 12614
TARGET = 12615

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


def hold_server(port):
    """收数据但永远不回包、也不关连接。"""
    l = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port))
    l.listen(8)
    while True:
        try:
            c, _ = l.accept()
        except OSError:
            return
        threading.Thread(target=hold_conn, args=(c,), daemon=True).start()


def hold_conn(c):
    try:
        while c.recv(4096):
            pass
    except OSError:
        pass
    # 故意不 close：让「目标不回包」保持住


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

    threading.Thread(target=hold_server, args=(TARGET,), daemon=True).start()
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(MPORT) or not wait_port(SOCKS):
            check("监听", False)
            return 1
        time.sleep(0.5)
        s = socks_connect(SOCKS, "127.0.0.1", TARGET)
        s.sendall(b"payload-before-fin")
        time.sleep(0.5)
        s.shutdown(socket.SHUT_WR)
        time.sleep(1.0)
        # 半关进行中把隧道打断（服务端进程直接退出）。
        srv.kill(); srv.wait()
        s.settimeout(5)
        t0 = time.time()
        eof = False
        try:
            eof = s.recv(4096) == b""
        except OSError:
            eof = False
        check("隧道断掉后本地半关连接立刻收尾", eof, f"eof={eof} elapsed={time.time()-t0:.2f}s")
        s.close()
    finally:
        cli.kill(); cli.wait()
        try:
            srv.kill(); srv.wait()
        except Exception:
            pass
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
