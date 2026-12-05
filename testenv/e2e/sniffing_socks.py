#!/usr/bin/env python3
"""9-243 入站 sniffing 数据面（批次 226）。

官方 `app/dispatcher` 的 sniffer 在分发前 Peek 首包，按 TCP 嗅探器顺序（HTTP → TLS）
取目标域名；`destOverride` 决定哪些协议的结果会改写路由目标，`domainsExcluded` /
`ipsExcluded` 跳过改写，`routeOnly` 决定改写只作用于路由还是连拨号目标一起改。
rxray 之前只做配置期校验，`enabled`/`destOverride`/`routeOnly` 全部空转。

A. destOverride:["tls"] + 规则「sniff.example.com → block」→ 带该 SNI 的 ClientHello 必须被拦；
B. 同配置换 SNI（other.example.org）→ 必须通（证明不是「一律拦」）；
C. destOverride 为空 → 不改写，同 SNI 也必须通；
D. domainsExcluded:["example.com"] → 子域 sniff.example.com 跳过改写，必须通；
E. routeOnly:true + 规则「sniff.example.com → block」→ 仍然被拦（路由用嗅探域名）；
F. routeOnly:false + 不拦（规则只拦别的域名）→ 拨号目标被改成 sniff.example.com，解析失败 → 不通；
   routeOnly:true 同配置 → 拨号仍是 127.0.0.1 → 通。

端口：SOCKS 39992、TLS 目标 39993。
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

SOCKS = 39992
TARGET = 39993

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


def tcp_server(port, reply=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                c.recv(512)
                c.sendall(reply)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def client_hello(sni):
    """最小可嗅探的 TLS ClientHello（与 src/sniff.rs 单测同构）。"""
    name = sni.encode()
    sni_ext = struct.pack("!H", 3 + len(name)) + b"\x00" + struct.pack("!H", len(name)) + name
    exts = struct.pack("!HH", 0, len(sni_ext)) + sni_ext
    body = b"\x03\x01" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(sniffing, rules):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth"}, "sniffing": sniffing}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
        "routing": {"rules": rules},
    }


def spawn(obj, log_path):
    p = subprocess.Popen([BIN, "run", "-c", write_cfg(obj)],
                         stdout=open(log_path, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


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


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def connect_socks(host, port, timeout=8):
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def trial(sni, timeout=8):
    """连 socks → 发 ClientHello → 看能否拿到目标响应。"""
    try:
        s = connect_socks("127.0.0.1", TARGET, timeout)
    except OSError as e:
        return b"", f"connect err {e}"
    try:
        s.sendall(client_hello(sni))
        s.settimeout(timeout)
        data = s.recv(64)
    except OSError as e:
        return b"", f"io err {e}"
    finally:
        s.close()
    return data, ""


def run_case(name, sniffing, rules, sni):
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    spawn(cfg(sniffing, rules), log)
    up = wait_port(SOCKS)
    time.sleep(0.3)
    data, err = trial(sni) if up else (b"", "port not up")
    time.sleep(0.2)
    killall()
    return data, log, err


BLOCK_RULE = [{"type": "field", "domain": ["sniff.example.com"], "outboundTag": "block"}]
ALLOW_ANY = [{"type": "field", "domain": ["never.example.net"], "outboundTag": "block"}]


def main():
    target = tcp_server(TARGET)
    try:
        print('== A. destOverride:["tls"] + 规则 block sniff.example.com ==')
        data, log, err = run_case("A", {"enabled": True, "destOverride": ["tls"], "routeOnly": True},
                                  BLOCK_RULE, "sniff.example.com")
        check("[sniff-block] 被拦（收不到目标响应）", b"200 OK" not in data, f"data={data[:40]!r} {err}")

        print("== B. 同配置换 SNI other.example.org（对照） ==")
        data, log, err = run_case("B", {"enabled": True, "destOverride": ["tls"], "routeOnly": True},
                                  BLOCK_RULE, "other.example.org")
        check("[sniff-other] 正常拿到响应", b"200 OK" in data, f"data={data[:40]!r} {err}")

        print("== C. destOverride 为空（不改写） ==")
        data, log, err = run_case("C", {"enabled": True, "destOverride": [], "routeOnly": True},
                                  BLOCK_RULE, "sniff.example.com")
        check("[sniff-nodest] 不改写，正常拿到响应", b"200 OK" in data, f"data={data[:40]!r} {err}")

        print("== D. domainsExcluded 命中（跳过改写） ==")
        data, log, err = run_case("D", {"enabled": True, "destOverride": ["tls"], "routeOnly": True,
                                        "domainsExcluded": ["example.com"]},
                                  BLOCK_RULE, "sniff.example.com")
        check("[sniff-excluded] 跳过改写，正常拿到响应", b"200 OK" in data, f"data={data[:40]!r} {err}")

        print("== E. routeOnly:true 仍然按嗅探域名路由 ==")
        data, log, err = run_case("E", {"enabled": True, "destOverride": ["tls"], "routeOnly": True},
                                  BLOCK_RULE, "sniff.example.com")
        check("[sniff-routeonly] 被拦", b"200 OK" not in data, f"data={data[:40]!r} {err}")

        print("== F. routeOnly:false 连拨号目标一起改写（拨 sniff.example.com 必然失败） ==")
        data, log, err = run_case("F", {"enabled": True, "destOverride": ["tls"], "routeOnly": False},
                                  ALLOW_ANY, "sniff.example.com")
        check("[sniff-override] 拨号目标被改成域名，解析失败 → 不通", b"200 OK" not in data,
              f"data={data[:40]!r} {err}")

        print("== G. routeOnly:true 同配置反过来必须通（拨号仍是 127.0.0.1） ==")
        data, log, err = run_case("G", {"enabled": True, "destOverride": ["tls"], "routeOnly": True},
                                  ALLOW_ANY, "sniff.example.com")
        check("[sniff-routeonly-dial] 正常拿到响应", b"200 OK" in data, f"data={data[:40]!r} {err}")
    finally:
        killall()
        target.close()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
