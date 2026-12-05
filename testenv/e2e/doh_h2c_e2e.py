#!/usr/bin/env python3
"""`dns.servers: ["h2c://…"]`（明文 HTTP/2 的 DoH）数据面验收。

官方（26.11.9）的语义：
- `h2c://` / `h2c+local://` 用 `http2.Transport` 走**明文 HTTP/2**（prior knowledge），
  不是 HTTP/1.1；
- 请求是 `POST <path>`，`content-type` / `accept` 都是 `application/dns-message`，
  body 就是那条 DNS 查询报文；应答 body 是 DNS 应答报文，TTL 原样带回。

用例：本机起一个明文 h2 的 DoH 桩（回 127.0.0.1、TTL 60），两侧各起一份 xray，
用 dokodemo UDP + `dns` 出站做 DNS 入口，查 `a.test`：
  1. 拿到 127.0.0.1 与 TTL 60；
  2. 桩确实收到一次 POST（说明真的走了 h2c，而不是回落 UDP/HTTP1）。

依赖 python `h2` 包；缺失时整条跳过（CI 里由 workflow 装）。
端口：DNS 入口 UDP 19781 / 19782，h2c 桩随机。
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

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

try:
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, RequestReceived, StreamEnded
except ImportError:  # pragma: no cover
    print("SKIP: 缺少 python h2 包（pip install h2）")
    sys.exit(0)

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


def dns_reply(query, ip="127.0.0.1", ttl=60):
    end = question_end(query, 12)
    qtype = struct.unpack("!H", query[end:end + 2])[0]
    q = query[12:end + 4]
    answers = 1 if qtype == 1 else 0
    body = b""
    if answers:
        packed = socket.inet_aton(ip)
        body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + packed
    return query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body


def h2c_doh_server(hits):
    """明文 HTTP/2 的 DoH 桩（prior knowledge）。"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(4)
    s.settimeout(30)

    def serve(sock):
        conn = H2Connection(config=H2Configuration(client_side=False))
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        bodies, paths = {}, {}
        while True:
            data = sock.recv(65535)
            if not data:
                return
            for ev in conn.receive_data(data):
                if isinstance(ev, RequestReceived):
                    bodies[ev.stream_id] = b""
                    paths[ev.stream_id] = dict(ev.headers).get(b":path", b"")
                elif isinstance(ev, DataReceived):
                    bodies[ev.stream_id] += ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, StreamEnded):
                    body = bodies.pop(ev.stream_id, b"")
                    # 记下查询报文的 ID（前 2 字节）：官方 DoH 的 newReqID() 恒为 0。
                    qid = struct.unpack("!H", body[:2])[0] if len(body) >= 2 else -1
                    hits.append((paths.get(ev.stream_id, b""), len(body), qid))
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
            sock.sendall(conn.data_to_send())

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                c.settimeout(10)
                serve(c)
            except Exception:  # noqa: BLE001
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def query(port, name, timeout=6):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x1D0F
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
    ips, ttls = [], []
    for _ in range(ancount):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            off += 1
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
            ttls.append(ttl)
    return ips, ttls, rcode


def config(dns_port, up_port, access="none"):
    return {
        "log": {"loglevel": "debug", "access": access, "error": ""},
        "dns": {"servers": [f"h2c://127.0.0.1:{up_port}/dns-query"]},
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": dns_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"},
            }
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"}
            ]
        },
    }


def main():
    hits = []
    up = h2c_doh_server(hits)
    print(f"h2c DoH 桩端口 {up}")

    for binary, dns_port, label in [(OFFICIAL, 19781, "官方"), (RXRAY, 19782, "rxray")]:
        before = len(hits)
        access = os.path.join(tempfile.gettempdir(), f"doh-access-{dns_port}.log")
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(config(dns_port, up, access=access), f)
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
            ips, ttls, rcode = query(dns_port, "a.test")
        except Exception as e:  # noqa: BLE001
            ips, ttls, rcode = [], [], f"异常 {e}"
        # 第二次查询应命中缓存：桩不再收到请求，TTL 变成剩余秒数（官方 CacheController）。
        time.sleep(1.2)
        try:
            ips2, ttls2, rcode2 = query(dns_port, "a.test")
        except Exception as e:  # noqa: BLE001
            ips2, ttls2, rcode2 = [], [], f"异常 {e}"
        p.terminate()
        try:
            out, err = p.communicate(timeout=8)
        except Exception:  # noqa: BLE001
            p.kill()
            out, err = p.communicate()
        try:
            os.unlink(f.name)
        except OSError:
            pass
        check(f"{label}: DoH(h2c) 拿到期望地址", "127.0.0.1" in ips, f"ips={ips} rcode={rcode}")
        check(f"{label}: TTL=60", ttls == [60] * len(ips) and bool(ips), f"ttls={ttls}")
        seen = hits[before:]
        check(f"{label}: 第二次命中缓存", ips2 == ips and bool(ips2), f"ips2={ips2} rcode2={rcode2}")
        check(
            f"{label}: 缓存回剩余 TTL",
            bool(ttls2) and bool(ttls) and ttls2[0] < ttls[0] and ttls2[0] > 0,
            f"first={ttls} second={ttls2}",
        )
        check(
            f"{label}: 桩收到 POST /dns-query",
            bool(seen) and seen[0][0] == b"/dns-query",
            f"seen={seen}",
        )
        check(
            f"{label}: 查询报文 ID 为 0（官方 newReqID）",
            bool(seen) and seen[0][2] == 0,
            f"seen={seen}",
        )
        # 官方 DoH 经 dispatcher 拨号，access 里是 `DNS ... h2c://... [<system> >> <出站>]`。
        try:
            with open(access, encoding="utf-8") as fh:
                lines = [ln.strip() for ln in fh if ln.strip()]
        except OSError:
            lines = []
        dns_lines = [ln for ln in lines if " from DNS " in ln and "https://127.0.0.1" in ln]
        check(f"{label}: 有 DoH 拨号日志", bool(dns_lines), f"lines={lines}")
        check(
            f"{label}: DoH detour 含 >>",
            bool(dns_lines) and ">>" in dns_lines[0],
            f"line={dns_lines[0] if dns_lines else lines}",
        )
        try:
            os.unlink(access)
        except OSError:
            pass
        if not ips:
            print("    stderr:", (out + err).decode("utf-8", "replace")[-400:])

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())