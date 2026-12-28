"""9-107 quicParams.maxIdleTimeout / keepAlivePeriod 的运行期验证（批次 88）。

三个用例（同一套 rxray 服务端 + rxray 客户端 + echo）：
1. `idle-drop`：两端 maxIdleTimeout=4s、客户端不设 keepAlivePeriod → 空闲 7s 后
   QUIC 连接应被两端超时关闭；下一次请求会重新拨号（客户端日志里 `hysteria: cc plan`
   出现第 2 次）。
2. `keepalive`：同上但客户端 keepAlivePeriod=2s → 空闲 7s 后连接仍在（日志里
   `cc plan` 仍只有 1 次）。
3. `idle-default`：两端不配 quicParams（缺省 30s）→ 空闲 7s 后连接仍在。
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
HY_PORT = 12464
SOCKS_PORT = 12466
ECHO_PORT = 12465
IDLE = 7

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


def server_cfg(quic=None):
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{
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
                **({"finalmask": {"quicParams": quic}} if quic else {}),
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(quic=None):
    return {
        # 客户端用 debug：官方每次新拨 QUIC 都会打 `transport/internet/hysteria: ECHAccepted false`
        # （批次 436 起用它替代 rxray 自造的 `hysteria: cc plan` 作为拨号计数）。
        "log": {"loglevel": "debug"},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT, "settings": {"udp": True}}],
        "outbounds": [{
            "tag": "hy-out",
            "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": HY_PORT},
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


def wait_udp_port(port, timeout=20):
    dl = time.time() + timeout
    while time.time() < dl:
        out = subprocess.run(["ss", "-lnu"], capture_output=True, text=True, timeout=3).stdout
        if f":{port}" in out:
            return True
        time.sleep(0.1)
    return False


def wait_port(port, timeout=20):
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def socks_echo(tag=""):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=10)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks 握手失败")
    host = b"127.0.0.1"
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + ECHO_PORT.to_bytes(2, "big"))
    rep = s.recv(10)
    if rep[1] != 0:
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    payload = f"idle-{tag}".encode()
    s.sendall(payload)
    got = s.recv(64)
    s.close()
    return got == payload


def dial_count(log_path):
    try:
        return open(log_path).read().count("transport/internet/hysteria: ECHAccepted")
    except FileNotFoundError:
        return 0


def run_case(label, srv_quic, cli_quic, expect_dials, idle=IDLE):
    print(f"[{label}] srv={srv_quic} cli={cli_quic}")
    srv_log = os.path.join(ROOT, "logs", f"qi-{label}-srv.log")
    cli_log = os.path.join(ROOT, "logs", f"qi-{label}-cli.log")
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
                check(f"[{label}] socks 监听", False)
                return
            check(f"[{label}] 首请求回显", socks_echo("a"), "")
            time.sleep(idle)
            # 第二次：可能重拨，也可能复用；用日志里的拨号次数判定。
            try:
                ok2 = socks_echo("b")
            except OSError as e:
                check(f"[{label}] 空闲后请求", False, repr(e))
                ok2 = False
            check(f"[{label}] 空闲 {idle}s 后回显", ok2)
            time.sleep(0.3)
            dials = dial_count(cli_log)
            check(f"[{label}] 拨号次数={expect_dials}", dials == expect_dials, f"actual={dials}")
        finally:
            cli.terminate()
            cli.wait(5)
    finally:
        srv.terminate()
        srv.wait(5)


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    ready = threading.Event()
    echo = echo_server(ECHO_PORT, ready)
    ready.wait(3)
    try:
        run_case("idle-drop", {"maxIdleTimeout": 4}, {"maxIdleTimeout": 4}, 2)
        run_case("keepalive", {"maxIdleTimeout": 4}, {"maxIdleTimeout": 4, "keepAlivePeriod": 2}, 1)
        run_case("idle-default", None, None, 1)
    finally:
        echo.close()
    print(f"SUMMARY: {ok} ok / {fail} err")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
