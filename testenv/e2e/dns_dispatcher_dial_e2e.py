#!/usr/bin/env python3
"""`tcp://` 上游真的经 dispatcher 拨号（而不是直连）。

官方 `nameserver_tcp.go` 分两条路：
- 不带 `+local`：`internet.Dial(ctx, dest)`，也就是交给 dispatcher——照样走路由规则，
  默认出站是代理出站时，DNS 查询也就从代理发出去；
- 带 `+local`：`internet.DialSystem`，直连，不经过任何出站。

本用例让默认出站是一个 socks 出站（指向本地 socks5 桩），再看 socks 桩有没有被用到：
  1. `tcp://127.0.0.1:<DNS 桩>`：socks 桩必须收到 `CONNECT 127.0.0.1:<DNS 桩>`，
     且 rxray 仍能拿到 DNS 桩给的地址；
  2. `tcp+local://127.0.0.1:<DNS 桩>`：socks 桩一条都不能收到，查询照样成功；
  3. `h2c://127.0.0.1:<h2c 桩>`：官方走 `dispatcher.Dispatch`（仍经出站），socks 桩要收到；
  4. `h2c+local://…`：直连，socks 桩收不到。

端口：DNS 入口 UDP 19861 / 19862，DNS over TCP 桩与 socks 桩各随机。
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

try:
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, RequestReceived, StreamEnded
except ImportError:  # pragma: no cover
    H2Connection = None

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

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


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def tcp_dns_server(hits):
    """DNS over TCP 桩：回 127.0.0.1、TTL 45。"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(30)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                c.settimeout(5)
                head = c.recv(2)
                if len(head) < 2:
                    continue
                need = struct.unpack("!H", head)[0]
                data = b""
                while len(data) < need:
                    chunk = c.recv(need - len(data))
                    if not chunk:
                        break
                    data += chunk
                if len(data) < 12:
                    continue
                end = question_end(data, 12)
                qtype = struct.unpack("!H", data[end:end + 2])[0]
                hits.append(qtype)
                q = data[12:end + 4]
                answers = 1 if qtype == 1 else 0
                body = b""
                if answers:
                    body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 45, 4) + bytes([127, 0, 0, 1])
                reply = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body
                c.sendall(struct.pack("!H", len(reply)) + reply)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def socks5_server(conns):
    """最小 socks5 服务端：只支持无认证 CONNECT，记录目标后双向转发。"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(16)
    s.settimeout(30)

    def relay(a, b):
        def one_way(x, y):
            try:
                while True:
                    d = x.recv(65536)
                    if not d:
                        break
                    y.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    y.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=one_way, args=(b, a), daemon=True)
        t.start()
        one_way(a, b)
        t.join(timeout=5)

    def handle(c):
        try:
            c.settimeout(10)
            head = c.recv(3)
            if len(head) < 3 or head[0] != 5:
                return
            c.sendall(b"\x05\x00")
            req = c.recv(4)
            if len(req) < 4:
                return
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(c.recv(4))
            elif atyp == 3:
                n = c.recv(1)[0]
                host = c.recv(n).decode()
            else:
                c.recv(16)
                host = "::1"
            port = struct.unpack("!H", c.recv(2))[0]
            conns.append((host, port))
            try:
                up = socket.create_connection((host, port), 5)
            except OSError:
                c.sendall(b"\x05\x05\x00\x01" + bytes(6))
                return
            c.sendall(b"\x05\x00\x00\x01" + bytes(6))
            relay(c, up)
            up.close()
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


def dns_reply(query_bytes, ip="127.0.0.1", ttl=60):
    end = question_end(query_bytes, 12)
    qtype = struct.unpack("!H", query_bytes[end:end + 2])[0]
    q = query_bytes[12:end + 4]
    answers = 1 if qtype == 1 else 0
    body = b""
    if answers:
        body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
    return query_bytes[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body


def h2c_doh_server(hits):
    """明文 HTTP/2 的 DoH 桩（prior knowledge）。缺 `h2` 包时返回 None。"""
    if H2Connection is None:
        return None
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(30)

    def serve(sock):
        try:
            _serve(sock)
        except Exception:  # noqa: BLE001  明文桩收到 TLS 握手数据是预期情况，直接断开
            return
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _serve(sock):
        conn = H2Connection(config=H2Configuration(client_side=False))
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        bodies = {}
        while True:
            try:
                data = sock.recv(65535)
            except OSError:
                return
            if not data:
                return
            for ev in conn.receive_data(data):
                if isinstance(ev, RequestReceived):
                    bodies[ev.stream_id] = b""
                elif isinstance(ev, DataReceived):
                    bodies[ev.stream_id] += ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, StreamEnded):
                    body = bodies.pop(ev.stream_id, b"")
                    hits.append(len(body))
                    reply = dns_reply(body)
                    conn.send_headers(
                        ev.stream_id,
                        [
                            (":status", "200"),
                            ("content-type", "application/dns-message"),
                            ("content-length", str(len(reply))),
                        ],
                    )
                    conn.send_data(ev.stream_id, reply, end_stream=True)
            try:
                sock.sendall(conn.data_to_send())
            except OSError:
                return

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


def query(port, name, timeout=6):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x7C41
    msg = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        msg += bytes([len(label)]) + label.encode()
    msg += b"\x00" + struct.pack("!HH", 1, 1)
    sock.sendto(msg, ("127.0.0.1", port))
    data, _ = sock.recvfrom(2048)
    sock.close()
    flags, ancount = struct.unpack("!HH", data[2:6])
    rcode = flags & 0xF
    off = 12
    while data[off] != 0:
        if data[off] & 0xC0 == 0xC0:
            off += 1
            break
        off += 1 + data[off]
    off += 5
    ips = []
    for _ in range(ancount):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            off += 1
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
    return ips, rcode


def config(dns_port, server, socks_port):
    return {
        "log": {"loglevel": "info", "access": "none", "error": ""},
        "dns": {"servers": [server]},
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": dns_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"},
            }
        ],
        # 第一个出站就是默认出站：DNS 上游拨号会走到它（socks 桩）。
        "outbounds": [
            {
                "tag": "via-socks",
                "protocol": "socks",
                "settings": {
                    "address": "127.0.0.1",
                    "port": socks_port
                },
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"}
            ]
        },
    }


def run_once(binary, cfg, dns_port):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    time.sleep(1.5)
    try:
        ips, rcode = query(dns_port, "dispatcher.test")
    except Exception as e:  # noqa: BLE001
        ips, rcode = [], f"异常 {e}"
    p.terminate()
    try:
        p.communicate(timeout=8)
    except Exception:  # noqa: BLE001
        p.kill()
        p.communicate()
    try:
        os.unlink(f.name)
    except OSError:
        pass
    return ips, rcode


def main():
    dns_hits = []
    socks_conns = []
    dns_port = tcp_dns_server(dns_hits)
    socks_port = socks5_server(socks_conns)
    print(f"DNS over TCP 桩 {dns_port}，socks 桩 {socks_port}")

    port = 19861
    for binary, label in [(OFFICIAL, "官方"), (RXRAY, "rxray")]:
        # 1) tcp:// 经 dispatcher → 默认出站是 socks 桩
        before = len(socks_conns)
        ips, rcode = run_once(binary, config(port, f"tcp://127.0.0.1:{dns_port}", socks_port), port)
        check(f"{label} tcp:// 拿到期望地址", "127.0.0.1" in ips, f"ips={ips} rcode={rcode}")
        got = socks_conns[before:]
        check(
            f"{label} tcp:// 经 dispatcher 走了 socks 出站",
            any(h == "127.0.0.1" and pt == dns_port for h, pt in got),
            f"conns={got}",
        )
        port += 1

        # 2) tcp+local:// 直连 → socks 桩一条都不该收到
        before = len(socks_conns)
        ips, rcode = run_once(binary, config(port, f"tcp+local://127.0.0.1:{dns_port}", socks_port), port)
        check(f"{label} tcp+local:// 拿到期望地址", "127.0.0.1" in ips, f"ips={ips} rcode={rcode}")
        got = socks_conns[before:]
        check(f"{label} tcp+local:// 不经出站", not got, f"conns={got}")
        port += 1

    # 3) / 4) DoH 的 h2c：官方走 dispatcher.Dispatch（经出站），+local 直连。
    h2_hits = []
    doh_port = h2c_doh_server(h2_hits)
    if doh_port is None:
        print("  SKIP h2c 用例（缺少 python h2 包）")
    else:
        print(f"h2c DoH 桩 {doh_port}")
        for scheme, want_socks in [("h2c://", True), ("h2c+local://", False)]:
            for binary, label in [(OFFICIAL, "官方"), (RXRAY, "rxray")]:
                before_socks = len(socks_conns)
                before_hits = len(h2_hits)
                ips, rcode = run_once(
                    binary, config(port, f"{scheme}127.0.0.1:{doh_port}/dns-query", socks_port), port
                )
                check(
                    f"{label} {scheme} 拿到期望地址",
                    "127.0.0.1" in ips,
                    f"ips={ips} rcode={rcode}",
                )
                check(
                    f"{label} {scheme} 桩收到 POST",
                    len(h2_hits) > before_hits,
                    f"hits={h2_hits[before_hits:]}",
                )
                got = socks_conns[before_socks:]
                if want_socks:
                    check(
                        f"{label} {scheme} 经 dispatcher 走了 socks 出站",
                        any(h == "127.0.0.1" and pt == doh_port for h, pt in got),
                        f"conns={got}",
                    )
                else:
                    check(f"{label} {scheme} 不经出站", not got, f"conns={got}")
                port += 1

        # 5) `https://`（TLS 版 DoH）同样经 dispatcher：桩是明文 h2，TLS 必然握手失败，
        #    但只要 socks 桩收到 `CONNECT`，就说明拨号确实走了出站。
        for binary, label in [(OFFICIAL, "官方"), (RXRAY, "rxray")]:
            before_socks = len(socks_conns)
            run_once(binary, config(port, f"https://127.0.0.1:{doh_port}/dns-query", socks_port), port)
            got = socks_conns[before_socks:]
            check(
                f"{label} https:// 经 dispatcher 走了 socks 出站",
                any(h == "127.0.0.1" and pt == doh_port for h, pt in got),
                f"conns={got}",
            )
            port += 1

    print(f"\n{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())