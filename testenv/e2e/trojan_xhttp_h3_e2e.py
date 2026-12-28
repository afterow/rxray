#!/usr/bin/env python3
"""trojan 入站 / 出站走 xhttp + HTTP/3 载体（h3）。

第三批把 trojan 接进了 xhttp hub（`61d44a6`），第五批的 h3 多模式只覆盖了 vless。
官方 26.11.9 对「trojan + network xhttp + alpn h3」是接受的（`-test` 通过），
所以这条也该有真链路用例。四象限：rxray↔rxray、官方↔官方、rxray 服务端+官方客户端、
官方服务端+rxray 客户端，各跑一次 stream-up 回声。

用法：python3 testenv/e2e/trojan_xhttp_h3_e2e.py
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
CERT = os.path.join(TESTENV, "certs", "h3.crt")
KEY = os.path.join(TESTENV, "certs", "h3.key")

PASSWORD = "trojan-h3-pass"
PATH = "/txh3"
HOST = "example.com"
# 26.11.9 移除了 allowInsecure，证书改成固定 sha256。
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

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


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, udp=False, timeout=25.0):
    t = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = socket.socket(socket.AF_INET, t)
        try:
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.05)
        finally:
            s.close()
    return False


def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(32)
    stop = {"v": False}

    def loop():
        while not stop["v"]:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    c.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    import threading
    threading.Thread(target=loop, daemon=True).start()

    def close():
        stop["v"] = True
        try:
            s.close()
        except OSError:
            pass

    return s.getsockname()[1], close


def server_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "tx",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "trojan",
            "settings": {"clients": [{"password": PASSWORD}]},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificateFile": CERT, "keyFile": KEY}],
                    "alpn": ["h3"],
                },
                "xhttpSettings": {"path": PATH, "host": HOST, "mode": "stream-up"},
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def client_cfg(srv_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"udp": False},
        }],
        "outbounds": [{
            "tag": "out",
            "protocol": "trojan",
            "settings": {
    "address": "127.0.0.1",
    "port": srv_port,
    "password": PASSWORD
},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": HOST, "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                "xhttpSettings": {"path": PATH, "host": HOST, "mode": "stream-up"},
            },
        }],
    }


def launch(cfg, name, binary):
    fd, path = tempfile.mkstemp(prefix=f"txh3-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/txh3-{name}.log"
    logf = open(log_path, "wb")
    env = {k: v for k, v in os.environ.items()
           if not k.lower().startswith(("http_proxy", "https_proxy", "all_proxy"))}
    env["XRAY_LOCATION_ASSET"] = TESTENV
    p = subprocess.Popen([binary, "run", "-c", path], stdout=logf, stderr=subprocess.STDOUT, env=env)
    procs.append((p, path, logf))
    return p, path, logf


def stop(p, path, logf):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    logf.close()
    try:
        os.unlink(path)
    except OSError:
        pass


def log_tail(logf, n=12):
    try:
        with open(logf.name, "rb") as f:
            return "\n".join(f.read().decode(errors="replace").splitlines()[-n:])
    except OSError:
        return "<no log>"


def roundtrip(socks_port, echo_port, payload, timeout=30.0):
    s = socket.create_connection(("127.0.0.1", socks_port), 8)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return None
        s.sendall(payload)
        got = b""
        deadline = time.time() + timeout
        while len(got) < len(payload) and time.time() < deadline:
            d = s.recv(4096)
            if not d:
                break
            got += d
        return got
    finally:
        s.close()


def scenario(srv_bin, cli_bin, tag):
    echo_port, echo_close = echo_server()
    srv_port, socks_port = free_port(), free_port()
    sp, spath, slogf = launch(server_cfg(srv_port), "srv", srv_bin)
    cp = cpath = clogf = None
    try:
        if not wait_port(srv_port, udp=True):
            check(f"{tag} 服务端 h3 监听", False, log_tail(slogf))
            return
        cp, cpath, clogf = launch(client_cfg(srv_port, socks_port), "cli", cli_bin)
        if not wait_port(socks_port):
            check(f"{tag} 客户端监听", False, log_tail(clogf))
            return
        payload = b"TROJAN-H3-" + bytes(range(256)) * 24
        try:
            got = roundtrip(socks_port, echo_port, payload)
        except OSError as e:
            got = None
            print(f"  · {tag} 连接异常：{e}")
        check(f"{tag} trojan over h3 回声字节一致（{len(payload)}B）", got == payload,
              f"got={0 if got is None else len(got)}")
    finally:
        for p, path, lf in ((cp, cpath, clogf), (sp, spath, slogf)):
            if p is not None:
                stop(p, path, lf)
        echo_close()


def main():
    if not os.path.exists(BIN):
        print(f"  FAIL 找不到 rxray 二进制：{BIN}")
        return 1
    scenario(BIN, BIN, "rxray-rxray")
    if os.path.exists(OFFICIAL):
        scenario(OFFICIAL, OFFICIAL, "official-official")
        scenario(BIN, OFFICIAL, "rxray-srv-official-cli")
        scenario(OFFICIAL, BIN, "official-srv-rxray-cli")
    else:
        print("  SKIP 未找到官方二进制")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for p, _, logf in procs:
            if p.poll() is None:
                p.kill()
            try:
                logf.close()
            except OSError:
                pass
