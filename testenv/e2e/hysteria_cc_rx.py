"""9-102 hysteria `Hysteria-CC-RX` 运行期切拥塞控制（KNOWN-DIFF #8b）。

组网：rxray socks -> hysteria(QUIC/H3) -> rxray hysteria 入站 -> echo。

1. `switch`：服务端 `brutalDown=2 mbps`（响应头 CC-RX=262144），客户端本地
   `brutalUp/Down=8 mbps`（握手期 brutal 1048576 B/s）→ 鉴权后应切到
   `brutal(262144 B/s)`。
2. `bbr`：客户端显式 `congestion=bbr` → 不切换（官方 bbr 档不吃 CC-RX）。
3. `peer-off`：服务端不开 brutal（CC-RX=0），客户端 brutal → 鉴权后落 BBR。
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
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"
AUTH = "hysecret"
HY_PORT = 12461
SOCKS_PORT = 12463
ECHO_PORT = 12462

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


def server_cfg(quic=None, port=None):
    return {
        # cc 切换是 rxray 内部 Debug 行（官方不打印），这里开 debug 才能观测。
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "hy-in",
            "protocol": "hysteria",
            "listen": "127.0.0.1",
            "port": port or HY_PORT,
            "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "hysteriaSettings": {"version": 2, "auth": AUTH},
                **({"finalmask": {"quicParams": quic}} if quic else {}),
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(quic=None, port=None, socks_port=None):
    return {
        # cc 切换是 rxray 内部 Debug 行（官方不打印），这里开 debug 才能观测。
        "log": {"loglevel": "debug"},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": socks_port or SOCKS_PORT, "settings": {"udp": True}}],
        "outbounds": [{
            "tag": "hy-out",
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": port or HY_PORT},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": AUTH},
                **({"finalmask": {"quicParams": quic}} if quic else {}),
            },
        }],
    }


def echo_server(port, ready):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def wait_port(port, timeout=20):
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def wait_udp_port(port, timeout=20):
    # hysteria 入站只监 UDP，TCP connect 探测会一直失败；直接问 ss。
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            out = subprocess.run(["ss", "-lnu"], capture_output=True, text=True, timeout=3).stdout
        except OSError:
            out = ""
        if f":{port}" in out:
            return True
        time.sleep(0.1)
    return False


def socks_connect(host, port, timeout=8, socks_port=None):
    s = socket.create_connection(("127.0.0.1", socks_port or SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if rep[1] != 0:
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def run_case(label, srv_quic, cli_quic, expect_log, absent_log=None):
    print(f"[{label}] srv={srv_quic} cli={cli_quic}")
    srv_log = os.path.join(ROOT, "logs", f"cc-rx-{label}-srv.log")
    cli_log = os.path.join(ROOT, "logs", f"cc-rx-{label}-cli.log")
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(srv_quic))],
                           stdout=open(srv_log, "w"), stderr=subprocess.STDOUT, start_new_session=True)
    try:
        if not wait_udp_port(HY_PORT):
            check(f"[{label}] 服务端监听", False)
            return
        cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(cli_quic))],
                               stdout=open(cli_log, "w"), stderr=subprocess.STDOUT, start_new_session=True)
        try:
            if not wait_port(SOCKS_PORT):
                check(f"[{label}] 客户端 socks 监听", False)
                return
            try:
                s = socks_connect("127.0.0.1", ECHO_PORT)
                s.sendall(b"cc-rx-probe")
                got = s.recv(64)
                s.close()
                check(f"[{label}] 回显", got == b"cc-rx-probe", f"got={got!r}")
            except OSError as e:
                check(f"[{label}] 回显", False, repr(e))
            time.sleep(0.3)
        finally:
            cli.terminate()
            cli.wait(5)
        text = open(cli_log).read()
        if expect_log:
            check(f"[{label}] 日志含 {expect_log}", expect_log in text, text[-400:])
        if absent_log:
            check(f"[{label}] 日志不含 {absent_log}", absent_log not in text, text[-400:])
    finally:
        srv.terminate()
        srv.wait(5)


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    ready = threading.Event()
    echo = echo_server(ECHO_PORT, ready)
    ready.wait(3)
    try:
        run_case(
            "switch",
            {"congestion": "brutal", "brutalUp": "16 mbps", "brutalDown": "2 mbps"},
            {"congestion": "brutal", "brutalUp": "8 mbps", "brutalDown": "8 mbps"},
            "cc switch brutal(1048576 B/s) -> brutal(262144 B/s)",
        )
        run_case(
            "bbr",
            {"congestion": "brutal", "brutalUp": "16 mbps", "brutalDown": "2 mbps"},
            {"congestion": "bbr"},
            None,
            "cc switch",
        )
        run_case(
            "peer-off",
            # 服务端走 bbr 档 → CC-RX=0（没开 brutal），客户端 brutal 应落 BBR。
            {"congestion": "bbr"},
            {"congestion": "brutal", "brutalUp": "2 mbps", "brutalDown": "2 mbps"},
            "cc switch brutal(262144 B/s) -> bbr(standard)",
        )
    finally:
        echo.close()
    print(f"SUMMARY: {ok} ok / {fail} err")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
