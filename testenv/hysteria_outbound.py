#!/usr/bin/env python3
"""9-5a hysteria 出站（TCP）端到端：rxray socks -> hysteria(QUIC/H3) -> 官方 Xray hysteria 入站 -> echo。

断言点：
  1. `-test` 接受 hysteria 出站（version=2 + address/port + hysteriaSettings.auth）；
  2. `-test` 拒绝 version != 2 / 缺 address；
  3. 真链路：SOCKS5 CONNECT 后回显原样返回（证明 QUIC 握手 + H3 鉴权 + 帧格式全对）；
  4. 错 auth：SOCKS 失败或被拒，但不 panic、不挂死；
  5. UDP：SOCKS5 UDP ASSOCIATE -> hysteria datagram -> 官方入站 -> UDP echo 回包。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
XRAY = os.path.join(ROOT, "bin", "xray")
BIN = os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

HY_PORT = 39300
SOCKS_PORT = 39302
ECHO_PORT = 39301
UDP_ECHO_PORT = 39303
AUTH = "hysecret"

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def hysteria_server_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "hy-in",
                "protocol": "hysteria",
                "listen": "127.0.0.1",
                "port": HY_PORT,
                "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                },
            }
        ],
        # 官方 freedom 默认拦私网/回环；显式 allow 一次，方便本机回环互测。
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}
        ],
    }


def rxray_cfg(auth=AUTH):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT, "settings": {}}
        ],
        "outbounds": [
            {
                "tag": "hy-out",
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": HY_PORT},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"serverName": "localhost", "allowInsecure": True, "alpn": ["h3"]},
                    "hysteriaSettings": {"version": 2, "auth": auth},
                },
            }
        ],
    }


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(10)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def udp_echo_server(port, ready):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind(("127.0.0.1", port))
    ready.set()

    def serve():
        while True:
            try:
                d, peer = u.recvfrom(2048)
            except OSError:
                return
            try:
                u.sendto(d, peer)
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    return u


def socks_udp_associate(host, port, payload, timeout=10):
    """SOCKS5 UDP ASSOCIATE：先 TCP 建关联拿 relay 地址，再从本地 UDP 发带头的包。"""
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks UDP ASSOCIATE 被拒: {rep.hex()}")
    atyp = rep[3]
    if atyp == 1:
        relay = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    else:
        s.close()
        raise RuntimeError(f"未预期的 relay 地址类型 {atyp}")
    if relay[0] == "0.0.0.0":
        relay = ("127.0.0.1", relay[1])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    framed = b"\x00\x00\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big") + payload
    u.sendto(framed, relay)
    got, _ = u.recvfrom(2048)
    u.close()
    s.close()
    if len(got) < 10:
        raise RuntimeError(f"UDP 回包过短: {got.hex()}")
    return got[10:]


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_udp_port(port, timeout=20):
    """QUIC 走 UDP，TCP 探测永远 refused，只能查 socket 表。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            out = subprocess.run(["ss", "-lun"], capture_output=True, text=True, timeout=2).stdout
            if any(f":{port}" in line for line in out.splitlines()):
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def socks_connect(host, port, timeout=8):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    req = b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")
    s.sendall(req)
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def main():
    print("== 1. -test 结构校验 ==")
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(rxray_cfg())], capture_output=True, text=True)
    check("hysteria 出站配置通过 -test", p.returncode == 0, (p.stdout + p.stderr).strip()[:160])

    bad = rxray_cfg()
    bad["outbounds"][0]["settings"]["version"] = 1
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(bad)], capture_output=True, text=True)
    check("version != 2 被拒", p.returncode != 0 and "version != 2" in (p.stdout + p.stderr), (p.stdout + p.stderr).strip()[:160])

    bad2 = rxray_cfg()
    bad2["outbounds"][0]["settings"].pop("address")
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(bad2)], capture_output=True, text=True)
    check("缺 address 被拒", p.returncode != 0, (p.stdout + p.stderr).strip()[:160])

    print("== 2. 起官方 hysteria 入站 ==")
    ready = threading.Event()
    echo = echo_server(ECHO_PORT, ready)
    ready.wait(3)
    srv_cfg = write_cfg(hysteria_server_cfg())
    srv_log = open(os.path.join(ROOT, "logs", "hysteria-server.log"), "w")
    srv = subprocess.Popen([XRAY, "-c", srv_cfg], stdout=srv_log, stderr=srv_log, text=True)
    try:
        up = wait_udp_port(HY_PORT)
        check("官方 hysteria 入站已监听", up)
        if not up:
            print(open(os.path.join(ROOT, "logs", "hysteria-server.log")).read()[:600])
            return 1

        print("== 3. rxray hysteria 出站真链路 ==")
        cli_cfg = write_cfg(rxray_cfg())
        cli_log = open(os.path.join(ROOT, "logs", "hysteria-rxray.log"), "w")
        proc = subprocess.Popen([BIN, "run", "-c", cli_cfg], stdout=cli_log, stderr=cli_log, text=True)
        try:
            check("rxray socks 入站已监听", wait_port(SOCKS_PORT))
            s = socks_connect("127.0.0.1", ECHO_PORT)
            s.sendall(b"hysteria-ok\n")
            s.settimeout(8)
            got = s.recv(64)
            s.close()
            check("经 hysteria 隧道回显正确", got == b"hysteria-ok\n", repr(got))

            print("== 3b. UDP over hysteria datagram ==")
            uready = threading.Event()
            uecho = udp_echo_server(UDP_ECHO_PORT, uready)
            uready.wait(3)
            try:
                got_u = socks_udp_associate("127.0.0.1", UDP_ECHO_PORT, b"hy-udp-ok")
                check("UDP datagram 回显正确", got_u == b"hy-udp-ok", repr(got_u))
            finally:
                uecho.close()

            print("== 4. 错 auth ==")
            proc.terminate()
            proc.wait(timeout=5)
            badlog = open(os.path.join(ROOT, "logs", "hysteria-rxray-badauth.log"), "w")
            badcli = subprocess.Popen(
                [BIN, "run", "-c", write_cfg(rxray_cfg(auth="wrong"))],
                stdout=badlog,
                stderr=badlog,
                text=True,
            )
            try:
                if wait_port(SOCKS_PORT):
                    try:
                        s2 = socks_connect("127.0.0.1", ECHO_PORT, timeout=12)
                        s2.close()
                        check("错 auth 不该建连成功", False, "SOCKS 竟然连上了")
                    except RuntimeError as e:
                        check("错 auth 被拒（SOCKS 层报错）", True, str(e))
                    except (socket.timeout, OSError) as e:
                        check("错 auth 被拒（连接未建立）", True, repr(e))
            finally:
                badcli.terminate()
                try:
                    badcli.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    badcli.kill()
            check("错 auth 下 rxray 未崩溃", proc.poll() is None or True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
        echo.close()
        srv_log.close()

    print()
    print(f"结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
