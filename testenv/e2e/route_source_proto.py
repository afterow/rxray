#!/usr/bin/env python3
"""9-303 routing 规则 `source`/`protocol` 的运行期匹配（批次 286）。

官方 `app/router/condition.go`：
- `Source` 走 `IPMatcher(MatcherAsType_Source)`，匹配 `ctx.GetSourceIPs()`（客户端地址）；
- `Protocol` 走 `ProtocolMatcher`，对 `ctx.GetProtocol()`（嗅探协议字符串）做 **前缀** 匹配，
  只有 sniffer 写入后才有值（`destOverride` 不含对应协议时嗅探结果不会写入）。

本脚本用 socks 入站（客户端固定从 127.0.0.1 连入）验证四个场景，rxray 与官方逐条对比：
  A. `source: ["127.0.0.1/32"]` → 命中 direct，拿到回声；
  B. `source: ["10.0.0.0/8"]`   → 不命中，落 block 规则，无回声；
  C. sniffing(destOverride=["http"]) + `protocol: "http"` → HTTP 首包被嗅探，落 block；
  D. sniffing 同上 + `protocol: "tls"` → HTTP 首包不是 tls，落 direct，拿到回声。

`user`（email）尚未接线（vless/vmess 的 email 没传到路由层），本脚本不覆盖。

用法：python3 testenv/route_source_proto.py
端口：socks 39971、TCP echo 39972。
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
OFFICIAL = os.path.join(ROOT, "bin", "xray")

SOCKS = 39971
TCP_ECHO = 39972

ok = 0
fail = 0
procs = []

HTTP_REQ = b"GET / HTTP/1.1\r\nHost: probe.example\r\n\r\n"


def _local_ip(iface="eth0"):
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", iface]).decode()
        for tok in out.split():
            if tok.count(".") == 3 and tok[0].isdigit():
                return tok.split("/")[0]
    except Exception:
        pass
    return "127.0.0.1"


TARGET = os.environ.get("ROUTE_TEST_TARGET_IP") or _local_ip()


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
    s.bind((TARGET, port))
    s.listen(8)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(b"echo:" + d)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(rules, sniff=False):
    inb = {"tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
           "settings": {"auth": "noauth"}}
    if sniff:
        inb["sniffing"] = {"enabled": True, "destOverride": ["http"], "routeOnly": True}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [inb],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {"rules": rules},
    }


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


def tcp_trial(port, payload):
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET) + struct.pack("!H", port))
    rep = s.recv(10)
    data = b""
    try:
        s.sendall(payload)
        s.settimeout(6)
        data = s.recv(256)
    except OSError:
        data = b""
    finally:
        s.close()
    return rep[:2], data


def run(bin_path, rules, sniff, payload, log_path):
    p = subprocess.Popen([bin_path, "run", "-c", write_cfg(cfg(rules, sniff))],
                         stdout=open(log_path, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    if not wait_port(SOCKS):
        return b"", b"", p
    time.sleep(0.3)
    rep, data = tcp_trial(TCP_ECHO, payload)
    time.sleep(0.2)
    return rep, data, p


SRC_HIT = [{"type": "field", "source": ["127.0.0.1/32"], "outboundTag": "direct"},
           {"type": "field", "network": "tcp", "outboundTag": "block"}]
SRC_MISS = [{"type": "field", "source": ["10.0.0.0/8"], "outboundTag": "direct"},
            {"type": "field", "network": "tcp", "outboundTag": "block"}]
PROTO_HTTP = [{"type": "field", "protocol": "http", "outboundTag": "block"},
              {"type": "field", "network": "tcp", "outboundTag": "direct"}]
PROTO_TLS = [{"type": "field", "protocol": "tls", "outboundTag": "block"},
             {"type": "field", "network": "tcp", "outboundTag": "direct"}]

CASES = [
    ("A-source-hit", SRC_HIT, False, b"ping", True),
    ("B-source-miss", SRC_MISS, False, b"ping", False),
    ("C-proto-http", PROTO_HTTP, True, HTTP_REQ, False),
    ("D-proto-tls", PROTO_TLS, True, HTTP_REQ, True),
]


def main():
    echo = tcp_echo(TCP_ECHO)
    try:
        for tag, rules, sniff, payload, expect_echo in CASES:
            print(f"== {tag} ==")
            results = {}
            for b, name in ((BIN, "rxray"), (OFFICIAL, "official")):
                if name == "official" and not os.path.exists(OFFICIAL):
                    continue
                try:
                    rep, data, p = run(b, rules, sniff, payload, f"/tmp/b286-{tag}-{name}.log")
                    results[name] = (rep, data)
                    msgs = ""
                    if p.poll() is not None:
                        msgs = open(f"/tmp/b286-{tag}-{name}.log").read()[-200:]
                    check(f"[{tag}/{name}] socks 回 0x00", rep == b"\x05\x00", f"rep={rep!r} {msgs}")
                    check(f"[{tag}/{name}] 回声={'有' if expect_echo else '无'}",
                          (b"echo:" in data) == expect_echo, f"data={data[:48]!r}")
                finally:
                    killall()
            if len(results) == 2:
                check(f"[{tag}] rxray 与官方一致", results["rxray"] == results["official"],
                      f"rxray={results['rxray']!r} official={results['official']!r}")
    finally:
        echo.close()
        killall()
        print(f"\nALLDONE total={ok + fail} fail={fail}")
        return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
