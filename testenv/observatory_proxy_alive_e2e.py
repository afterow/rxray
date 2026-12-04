#!/usr/bin/env python3
"""批次 452 e2e：observatory 通过 vless 出站的 alive 行（探活时延写回 rtt）。

服务端：官方 vless 入站 + freedom；客户端：socks 入站 + vless 出站 p1，
observatory 用本地 204 服务做 probeURL。官方与 rxray 各跑一遍，都应有
`the outbound p1 is alive:<秒>`，且没有 dead / no-match 行。
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

OFFICIAL = "/home/user/rxray/testenv/bin/xray"
RXRAY = os.environ.get("RXRAY_BIN", "/home/user/rxray/target/debug/rxray")
ASSET = "/home/user/rxray/testenv/bin"
UUID = "b2f3d4c5-1111-2222-3333-444455556666"

ok = 0
fail = 0
FAILS = []


def check(label, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        FAILS.append(f"{label}: {detail}")
        print(f"FAIL {label}: {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http204(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    c.recv(4000)
                    c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def start(cfg, binary):
    d = tempfile.mkdtemp()
    f = os.path.join(d, "c.json")
    open(f, "w").write(json.dumps(cfg))
    return subprocess.Popen([binary, "run", "-c", f],
                            env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), d


def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def run(binary, srv_port, probe, proto="vless"):
    log = os.path.join(tempfile.mkdtemp(), "e.log")
    cfg = {
        "log": {"loglevel": "info", "access": "none", "error": log},
        "observatory": {"subjectSelector": ["p1"], "probeURL": probe, "probeInterval": "2s"},
        "inbounds": [{"protocol": "socks", "port": free_port(), "listen": "127.0.0.1"}],
        "outbounds": ([{
            "protocol": "vless", "tag": "p1",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": srv_port,
                                    "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp"},
        }] if proto == "vless" else ([{
            "protocol": "shadowsocks", "tag": "p1",
            "settings": {"servers": [{"address": "127.0.0.1", "port": srv_port,
                                      "method": "aes-128-gcm", "password": "pw"}]},
        }] if proto == "ss" else [{
            "protocol": "trojan", "tag": "p1",
            "settings": {"servers": [{"address": "127.0.0.1", "port": srv_port,
                                      "password": "pw"}]},
            "streamSettings": {"network": "tcp"},
        }])),
    }
    p, _ = start(cfg, binary)
    time.sleep(5)
    p.terminate()
    try:
        p.wait(6)
    except subprocess.TimeoutExpired:
        p.kill()
    lines = [l[l.index("app/observatory:"):] for l in open(log).read().splitlines()
             if "app/observatory:" in l]
    return lines


def main():
    port204 = free_port()
    srv = http204(port204)
    srv_port = free_port()
    server = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "vless", "port": srv_port, "listen": "127.0.0.1",
                      "settings": {"clients": [{"id": UUID}], "decryption": "none"}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    }
    sp, _ = start(server, OFFICIAL)
    trojan_port = free_port()
    trojan_srv = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "trojan", "port": trojan_port, "listen": "127.0.0.1",
                      "settings": {"clients": [{"password": "pw"}]}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    }
    ss_port = free_port()
    ss_srv = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "shadowsocks", "port": ss_port, "listen": "127.0.0.1",
                      "settings": {"method": "aes-128-gcm", "password": "pw"}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    }
    tp, _ = start(trojan_srv, OFFICIAL)
    ss_p, _ = start(ss_srv, OFFICIAL)
    try:
        check("服务端起来", wait_port(srv_port))
        check("trojan 服务端起来", wait_port(trojan_port))
        check("ss 服务端起来", wait_port(ss_port))
        probe = f"http://127.0.0.1:{port204}/"
        for name, binary in (("官方", OFFICIAL), ("rxray", RXRAY)):
            lines = run(binary, srv_port, probe)
            alive = [l for l in lines if " is alive:" in l]
            check(f"{name} 有 alive 行", bool(alive), f"lines={len(lines)}")
            check(f"{name} 格式", any(l.startswith("app/observatory: the outbound p1 is alive:") for l in alive))
            check(f"{name} 无 dead", not any(" is dead" in l for l in lines))
            check(f"{name} 无 no-match", not any("no outbound matches" in l for l in lines))
        for name, binary in (("官方-trojan", OFFICIAL), ("rxray-trojan", RXRAY)):
            lines = run(binary, trojan_port, probe, "trojan")
            alive = [l for l in lines if " is alive:" in l]
            check(f"{name} 有 alive 行", bool(alive), f"lines={len(lines)}")
            check(f"{name} 无 dead", not any(" is dead" in l for l in lines))
        for name, binary in (("官方-ss", OFFICIAL), ("rxray-ss", RXRAY)):
            lines = run(binary, ss_port, probe, "ss")
            alive = [l for l in lines if " is alive:" in l]
            check(f"{name} 有 alive 行", bool(alive), f"lines={len(lines)}")
            check(f"{name} 无 dead", not any(" is dead" in l for l in lines))
    finally:
        sp.terminate()
        tp.terminate()
        ss_p.terminate()
        srv.close()
    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
