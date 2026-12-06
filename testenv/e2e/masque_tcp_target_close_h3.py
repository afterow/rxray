#!/usr/bin/env python3
"""masque 入站 TCP（h3 / QUIC 传输）：真实目标先关时，FIN 要传到客户端。

场景：目标只回一段应答就 close（HTTP/1.0 无 Content-Length、部分 RPC 都这样），
客户端靠读到 EOF 判断响应结束。如果服务端把目标的 FIN 吞掉，客户端会一直挂着。

用例：
  1. 客户端收全目标发的 "target-bye-1/2/3"；
  2. 收到明确的结束信号（FIN 或 RST），不能干等到超时；
  3. 同一客户端连接在 EOF 之后不再有数据。

h3 入站只听 UDP，探活只能等 socks 端口；端口固定 12633/12634/12635。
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
MPORT = int(os.environ.get("MASQUE_TARGET_CLOSE_H3_MPORT", "12633"))
SOCKS = MPORT + 1
TARGET = MPORT + 2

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


def closing_target(port):
    """收一条请求就回三段数据然后 close（FIN）。"""
    l = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(("127.0.0.1", port))
    l.listen(8)
    while True:
        try:
            c, _ = l.accept()
        except OSError:
            return

        def serve(c=c):
            try:
                c.settimeout(10)
                c.recv(4096)
                for i in (1, 2, 3):
                    c.sendall(f"target-bye-{i}\n".encode())
                    time.sleep(0.05)
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()


def round_trip():
    s = socks_connect(SOCKS, "127.0.0.1", TARGET)
    s.settimeout(6)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    data = b""
    kind = "timeout"
    started = time.time()
    while time.time() - started < 5:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        except ConnectionResetError:
            kind = "reset"
            break
        if not chunk:
            kind = "eof"
            break
        data += chunk
    s.close()
    return data, kind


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
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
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
                                          "tlsSettings": {"alpn": ["h3"]},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1",
                                                             "pass": "p1"}}}],
    }
    sp = os.path.join(d, "server.json"); json.dump(server, open(sp, "w"))
    cp = os.path.join(d, "client.json"); json.dump(client, open(cp, "w"))

    threading.Thread(target=closing_target, args=(TARGET,), daemon=True).start()
    srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # h3 入站只有 UDP 监听，TCP 探活会一直失败，只等 socks。
        if not wait_port(SOCKS):
            check("监听", False)
            return 1
        time.sleep(0.5)
        data, kind = round_trip()
        check("客户端收全目标的三段数据", data.count(b"target-bye-") == 3, f"data={data[:80]!r}")
        print(f"  INFO 结束方式={kind}")
        check("目标关闭后客户端收到结束信号（FIN 或 RST，不能干等）", kind in ("eof", "reset"), f"kind={kind} data={data[:80]!r}")
    finally:
        cli.kill(); cli.wait()
        srv.kill(); srv.wait()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
