#!/usr/bin/env python3
"""masque 入站 UDP 会话上限：客户端狂造四元组不能把服务端 fd/内存吃干净。

每条 UDP 会话在服务端独占一个本机 socket，上限 256。超出之后新会话直接丢包并打一行
`masque udp 会话数已达上限`，既有会话不受影响。

用例：
  1. 连续建 300 条「不同本地源端口」的 socks UDP 会话，各发一个 datagram 给 echo；
  2. 服务端进程必须存活；
  3. 新会话（第 301 条）仍然能收到 echo 回包（上限是丢新会话，不是把整条隧道搞坏）；
  4. 服务端日志里出现过上限提示。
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
MPORT = 12622
SOCKS = 12623
ECHO = 12624
N = 300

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


def socks_udp_associate(port):
    ctl = socket.create_connection(("127.0.0.1", port), timeout=10)
    ctl.sendall(b"\x05\x01\x00")
    if ctl.recv(2) != b"\x05\x00":
        return None, None, None
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = ctl.recv(10)
    if len(rep) < 10 or rep[1] != 0:
        return None, None, None
    relay = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(5)
    return (ctl, relay, udp)


def udp_roundtrip(socks_port, payload, timeout=5):
    ctl, relay, udp = socks_udp_associate(socks_port)
    if ctl is None:
        return None
    try:
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO.to_bytes(2, "big")
        udp.sendto(hdr + payload, relay)
        udp.settimeout(timeout)
        data, _ = udp.recvfrom(4096)
        # 跳过 socks UDP 头（RSV2 + FRAG1 + ATYP1 + ADDR4 + PORT2）
        return data[10:]
    except OSError:
        return None
    finally:
        udp.close()
        ctl.close()


def echo_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    while True:
        try:
            data, addr = s.recvfrom(65535)
        except OSError:
            return
        try:
            s.sendto(data, addr)
        except OSError:
            pass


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
                      "settings": {"auth": "noauth", "udp": True}}],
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
    slog = os.path.join(d, "server.log")

    threading.Thread(target=echo_server, args=(ECHO,), daemon=True).start()
    with open(slog, "w") as sf:
        srv = subprocess.Popen([BIN, "run", "-c", sp], stdout=sf, stderr=subprocess.STDOUT)
        cli = subprocess.Popen([BIN, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not wait_port(MPORT) or not wait_port(SOCKS):
                check("监听", False)
                return 1
            time.sleep(0.5)
            # 一条基准会话先确认链路可用。
            got = udp_roundtrip(SOCKS, b"warmup")
            check("基准 UDP 会话可用", got == b"warmup", f"got={got!r}")
            # 连续造会话：每条用一个新的 socks 控制连接 + 新 UDP 源端口。
            sent = 0
            for i in range(N):
                p = f"burst-{i}".encode()
                r = udp_roundtrip(SOCKS, p, timeout=2)
                if r == p:
                    sent += 1
            print(f"  INFO burst ok={sent}/{N}")
            check("服务端进程存活", srv.poll() is None, f"exit={srv.poll()}")
            got = udp_roundtrip(SOCKS, b"after-limit", timeout=5)
            check("上限之后新会话仍可用", got == b"after-limit", f"got={got!r}")
            time.sleep(0.3)
            sf.flush()
            with open(slog) as f:
                log = f.read()
            check("日志出现会话上限提示", "会话数已达上限" in log, "")
        finally:
            cli.kill(); cli.wait()
            srv.kill(); srv.wait()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
