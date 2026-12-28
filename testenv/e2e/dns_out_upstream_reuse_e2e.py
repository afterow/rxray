#!/usr/bin/env python3
"""`dns` 出站的上游连接复用（对齐官方 `proxy/dns` 的 `Process`）。

官方 `Process` 只 dial 一次上游 `conn`，之后 `request()` 在一问一答里复用同一
条连接，直到会话结束。rxray 早期版本每条查询新建连接、答完即关。

验证方式：起一个同时监听 UDP/TCP 的假 DNS 服务器并统计 TCP 连接数，配置
`dns` 出站 `network: "tcp"`，然后同一条 socks TCP 会话里连发 3 条 TXT 查询。

- 每条应答的 id 都对得上；
- 上游 TCP 连接数 == 1（复用）；
- 客户端断开后上游连接归零（跟随会话关闭）。
官方二进制跑同一份配置做对照，同样是 1 条连接。

用法：python3 testenv/e2e/dns_out_upstream_reuse_e2e.py
端口：socks = E2E_PORT_BASE+1、dns = E2E_PORT_BASE+2。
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

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")

BASE = int(os.environ.get("E2E_PORT_BASE", "27000"))
SOCKS_PORT = BASE + 1
DNS_PORT = BASE + 2

results = []
stats = {"tcp_conns": 0, "tcp_active": 0, "udp_hits": 0}
lock = threading.Lock()


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def wait_port(port, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def answer(data):
    """同 id、QR=1、原样回 question；A 查询带 127.0.0.1 一条记录。"""
    off = question_end(data, 12)
    qtype = struct.unpack(">H", data[off:off + 2])[0]
    question = data[12:off + 4]
    n = 1 if qtype == 1 else 0
    hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, n, 0, 0)
    ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1") if n else b""
    return hdr + question + ans


def serve_udp(sock):
    while True:
        try:
            data, peer = sock.recvfrom(2048)
        except OSError:
            return
        if len(data) < 12:
            continue
        with lock:
            stats["udp_hits"] += 1
        sock.sendto(answer(data), peer)


def serve_tcp(srv):
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with lock:
            stats["tcp_conns"] += 1
            stats["tcp_active"] += 1
        threading.Thread(target=tcp_conn, args=(conn,), daemon=True).start()


def tcp_conn(conn):
    try:
        while True:
            head = conn.recv(2)
            if len(head) < 2:
                return
            n = struct.unpack(">H", head)[0]
            buf = b""
            while len(buf) < n:
                part = conn.recv(n - len(buf))
                if not part:
                    return
                buf += part
            resp = answer(buf)
            conn.sendall(struct.pack(">H", len(resp)) + resp)
    except OSError:
        return
    finally:
        with lock:
            stats["tcp_active"] -= 1
        conn.close()


def start_dns():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind(("127.0.0.1", DNS_PORT))
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(("127.0.0.1", DNS_PORT))
    t.listen(8)
    threading.Thread(target=serve_udp, args=(u,), daemon=True).start()
    threading.Thread(target=serve_tcp, args=(t,), daemon=True).start()
    return u, t


def reset_stats():
    with lock:
        stats["tcp_conns"] = 0
        stats["tcp_active"] = 0
        stats["udp_hits"] = 0


def build_query(name, qtype, qid):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)


def socks_tcp(port, target):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target[0]) + struct.pack(">H", target[1]))
    rep = s.recv(10)
    assert rep[1] == 0, rep
    return s


def tcp_query(stream, payload, timeout=6):
    stream.sendall(struct.pack(">H", len(payload)) + payload)
    stream.settimeout(timeout)
    n = struct.unpack(">H", stream.recv(2))[0]
    buf = b""
    while len(buf) < n:
        buf += stream.recv(n - len(buf))
    return buf


def config():
    return {
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": [{"address": "127.0.0.1", "port": DNS_PORT}],
            "queryStrategy": "UseIP",
        },
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {
                "tag": "dns-out",
                "protocol": "dns",
                # address/port 是官方 `rewriteAddress`/`rewritePort` 的别名；
                # network 不写，让上游网络跟随来源（TCP 来源 -> TCP 上游）。
                # `rules[].action = direct`：所有查询都转发上游（不发 rules 时
                # 非 A/AAAA 走 Return、A/AAAA 走 Hijack，都不碰上游）。
                "settings": {
                    "address": "127.0.0.1",
                    "port": DNS_PORT,
                    "rules": [{"action": "direct"}],
                },
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "network": "tcp", "port": "53", "outboundTag": "dns-out"},
                {"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"},
            ],
        },
    }


def run_with(binary, workdir, tag):
    path = os.path.join(workdir, f"reuse-{tag}.json")
    with open(path, "w") as f:
        json.dump(config(), f)
    p = subprocess.run([binary, "run", "-test", "-c", path], capture_output=True, text=True, timeout=25)
    check(f"[{tag}] config passes -test", p.returncode == 0, f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:100]}")
    reset_stats()
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        cwd=workdir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        if not wait_port(SOCKS_PORT):
            check(f"[{tag}] socks inbound up", False, "port never opened")
            return
        s = socks_tcp(SOCKS_PORT, ("8.8.8.8", 53))
        ids = []
        for qid in (0x1111, 0x2222, 0x3333):
            resp = tcp_query(s, build_query("example.com", 16, qid))
            ids.append(struct.unpack(">H", resp[:2])[0])
            time.sleep(0.5)
        check(f"[{tag}] three queries answered with matching ids", ids == [0x1111, 0x2222, 0x3333], f"ids={[hex(i) for i in ids]}")
        with lock:
            conns = stats["tcp_conns"]
            hits = stats["udp_hits"]
        check(f"[{tag}] upstream tcp connection reused (1 conn for 3 queries)", conns == 1, f"conns={conns} udp={hits}")
        s.close()
        deadline = time.time() + 3
        while time.time() < deadline:
            with lock:
                if stats["tcp_active"] == 0:
                    break
            time.sleep(0.05)
        with lock:
            active = stats["tcp_active"]
        check(f"[{tag}] upstream closed after client session ends", active == 0, f"active={active}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        time.sleep(0.3)


def main():
    workdir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="dns-reuse-")
    os.makedirs(workdir, exist_ok=True)
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN} (run cargo build first)")
        return 2
    if wait_port(SOCKS_PORT, 0.1):
        print(f"port {SOCKS_PORT} already in use; stop the stale process first")
        return 2

    u, t = start_dns()
    try:
        run_with(BIN, workdir, "rxray")
        if os.path.exists(OFFICIAL):
            run_with(OFFICIAL, workdir, "official")
        else:
            print(f"skip official comparison: {OFFICIAL} missing")
    finally:
        u.close()
        t.close()

    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())