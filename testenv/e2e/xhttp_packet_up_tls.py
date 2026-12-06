#!/usr/bin/env python3
"""9-319 xhttp `packet-up` 在 TLS 下的上行/下行连接（批次 305）。

官方 `splithttp` 的 `packet-up` 每片上行都是**独立** `httpClient`，带 TLS/REALITY
时每片都要重新握手安全层。rxray 原来在 `post_packet` 里固定裸 `TcpStream::connect`，
于是 TLS/REALITY + `packet-up` 的上行明文打在 TLS 端口上，通路必然断。本批让上行
每片都走 `open_xhttp_conn`（TCP + http 伪装 + finalmask + TLS/REALITY）。

A. TLS + packet-up（无 downloadSettings）：通路通，服务端日志有 POST `/up/` 与 GET `/up/`
B. TLS + packet-up + downloadSettings(`/dl` + address/port)：通路通，POST `/up/` + GET `/dl/`

用法：python3 testenv/xhttp_packet_up_tls.py
端口：12500 服务端、12501 socks、12502 echo。

# E2E_PORTS: 12500-12502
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

SERVER_PORT = 12500
SOCKS_PORT = 12501
TCP_ECHO = 12502
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"


def _local_ip(iface="eth0"):
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", iface]).decode()
        for tok in out.split():
            if tok.count(".") == 3 and tok[0].isdigit():
                return tok.split("/")[0]
    except Exception:
        pass
    return "127.0.0.1"


# vless 入站按官方 `getDefaultFinalRule` 兜底阻断私有地址，回声服务绑非私网地址。
TARGET_IP = os.environ.get("XHTTP_TEST_TARGET_IP") or _local_ip()
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def tcp_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((TARGET_IP, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                d = c.recv(512)
                c.sendall(b"echo:" + d)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def socks_connect(port, target_port, payload):
    s = socket.create_connection(("127.0.0.1", port), 2.0)
    s.settimeout(5.0)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return b""
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET_IP) + target_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return b""
    s.settimeout(3.0)
    s.sendall(payload)
    data = b""
    try:
        data = s.recv(512)
    except OSError:
        pass
    s.close()
    return data


def xhttp_settings(dl):
    xs = {"path": "/up", "host": "example.com", "mode": "packet-up"}
    if dl:
        xs["downloadSettings"] = {
            "network": "xhttp",
            "address": "127.0.0.1",
            "port": SERVER_PORT,
            "xhttpSettings": {"path": "/dl", "host": "example.com"},
        }
    return xs


def server_cfg(dl):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SERVER_PORT,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": CERT, "keyFile": KEY}],
                        "alpn": ["http/1.1"],
                    },
                    "xhttpSettings": xhttp_settings(dl),
                },
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


def client_cfg(dl):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": SOCKS_PORT, "protocol": "socks"}],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {"address": "127.0.0.1", "port": SERVER_PORT, "users": [{"id": UUID, "encryption": "none"}]}
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "alpn": ["http/1.1"],
                        "pinnedPeerCertSha256": "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be",
                    },
                    "xhttpSettings": xhttp_settings(dl),
                },
            }
        ],
    }


def run_case(dl, tag, want_get):
    start = len(procs)
    d = tempfile.mkdtemp()
    sp = os.path.join(d, "srv.json")
    cp = os.path.join(d, "cli.json")
    json.dump(server_cfg(dl), open(sp, "w"))
    json.dump(client_cfg(dl), open(cp, "w"))
    env = dict(os.environ, RXRAY_DBG="1")
    ps = subprocess.Popen([BIN, "-c", sp], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    procs.append(ps)
    pc = subprocess.Popen([BIN, "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    procs.append(pc)
    if not (wait_port(SERVER_PORT) and wait_port(SOCKS_PORT)):
        check(f"{tag}: 监听", False)
        return
    got = socks_connect(SOCKS_PORT, TCP_ECHO, b"hi")
    check(f"{tag}: TLS packet-up 通路", got == b"echo:hi", f"got={got!r}")
    ps.terminate()
    try:
        err = ps.stderr.read().decode(errors="replace")
    except Exception:
        err = ""
    check(f"{tag}: 上行 POST path = /up", "XDBG srv POST /up/" in err,
          "\n".join(l[:80] for l in err.split("\n") if "srv POST" in l)[:150])
    check(f"{tag}: 下行 GET path = {want_get}", f"XDBG srv GET {want_get}/" in err,
          "\n".join(l[:80] for l in err.split("\n") if "srv GET" in l)[:150])
    if pc.poll() is None:
        pc.terminate()
    for q in procs[start:]:
        try:
            q.wait(5)
        except subprocess.TimeoutExpired:
            q.kill()


def main():
    echo = tcp_echo(TCP_ECHO)
    try:
        run_case(False, "A tls packet-up", "/up")
        run_case(True, "B tls packet-up + dl", "/dl")
    finally:
        echo.close()
        for p in procs:
            if p.poll() is None:
                p.terminate()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
