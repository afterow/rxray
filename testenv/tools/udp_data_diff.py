#!/usr/bin/env python3
"""UDP 数据面对拍（官方 vs rxray）：socks5 UDP associate / dokodemo-door udp / dns 出站。

只比较数据面可见结果（回包字节、应答头字段、错误应答的 REP 码、超时行为），
不比较日志文本（日志已由 runtime_diff.py / logdiff_diff.py 覆盖）。

用法：
  python3 testenv/tools/udp_data_diff.py [--rxray target/debug/rxray] [-k 过滤]
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")


class UdpEcho:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            try:
                self.sock.sendto(b"echo:" + data, addr)
            except OSError:
                pass


class TcpEcho:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(c,), daemon=True).start()

    def _conn(self, c):
        try:
            while True:
                b = c.recv(4096)
                if not b:
                    break
                c.sendall(b)
        except OSError:
            pass
        finally:
            c.close()


class FakeDns:
    """最小 DNS 应答器：把 A 查询固定答成 10.0.0.7。"""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.seen = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            self.seen.append(data)
            if len(data) < 12:
                continue
            tid = data[:2]
            # 取问题段原文（直到 QTYPE/QCLASS 之后）
            i = 12
            while i < len(data) and data[i] != 0:
                i += 1 + data[i]
            qend = i + 1 + 4
            if qend > len(data):
                continue
            q = data[12:qend]
            ans = struct.pack("!HHHHHH", 0x8180, 1, 1, 0, 0, 0) + q
            ans += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([10, 0, 0, 7])
            self.sock.sendto(tid + ans, addr)


def free_port(start=24700, span=400):
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_tcp(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.02)
    return False


def s5_handshake(port, want_udp=True):
    s = socket.create_connection(("127.0.0.1", port), 3)
    s.sendall(b"\x05\x01\x00")
    rep = s.recv(2)
    if rep != b"\x05\x00":
        s.close()
        return None, ("method", rep)
    # UDP ASSOCIATE，地址 0.0.0.0:0
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(10)
    if not rep or rep[1] != 0:
        s.close()
        return None, ("associate", rep)
    atyp = rep[3]
    if atyp == 1:
        host = socket.inet_ntoa(rep[4:8])
        rport = struct.unpack("!H", rep[8:10])[0]
    else:
        s.close()
        return None, ("atyp", rep)
    if host == "0.0.0.0":
        host = "127.0.0.1"
    return (s, host, rport), None


def s5_udp_roundtrip(port, dest_port, payload=b"ping"):
    hs, err = s5_handshake(port)
    if err:
        return {"stage": "handshake", "detail": err}
    ctrl, host, rport = hs
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2.0)
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dest_port) + payload
    u.sendto(pkt, (host, rport))
    try:
        data, _ = u.recvfrom(4096)
    except socket.timeout:
        u.close()
        ctrl.close()
        return {"stage": "recv", "detail": "timeout"}
    u.close()
    ctrl.close()
    parts = split_s5_udp(data)
    if parts is None:
        return {"stage": "short", "detail": data}
    _, atyp, host, dport, payload = parts
    return {"stage": "ok", "atyp": atyp, "host": host, "port": dport, "payload": payload}


def dokodemo_roundtrip(port, payload=b"hi"):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2.0)
    u.sendto(payload, ("127.0.0.1", port))
    try:
        data, _ = u.recvfrom(4096)
    except socket.timeout:
        u.close()
        return {"stage": "recv", "detail": "timeout"}
    u.close()
    return {"stage": "ok", "payload": data}


def dns_query(port, name="example.com"):
    q = b"\x12\x34" + struct.pack("!HHHHH", 1, 0, 1, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack("!HH", 1, 1)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2.0)
    u.sendto(q, ("127.0.0.1", port))
    try:
        data, _ = u.recvfrom(4096)
    except socket.timeout:
        u.close()
        return {"stage": "recv", "detail": "timeout"}
    u.close()
    return {"stage": "ok", "len": len(data), "tail": data[-4:].hex()}


def run(binary, case, backend, dns):
    tmp = tempfile.mkdtemp(prefix="udpdata.")
    port = free_port()
    inb = case["inbound"](port, backend, dns)
    cfg = {"log": {"loglevel": "warning"}, "inbounds": [inb], "outbounds": [{"protocol": "freedom"}]}
    if "dns" in case:
        cfg["dns"] = case["dns"](dns)
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    p = subprocess.Popen(
        [binary, "run", "-c", path],
        cwd=tmp,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    if case.get("tcp", True):
        up = wait_tcp(port)
    else:
        # UDP 入站没有握手：按 50ms 重试探测，直到用例自己的探测拿到回包
        up = False
        end = time.time() + 5.0
        while time.time() < end:
            if case["probe"](port, backend, dns).get("stage") == "ok":
                up = True
                break
            time.sleep(0.05)
    res = {"up": up}
    if up and case.get("tcp", True):
        time.sleep(0.1)
        res.update(case["probe"](port, backend, dns))
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    return res


def wait_dns(port, timeout=5.0):
    # UDP 入站没有 TCP 握手可探，按固定间隔重试一次探测查询
    end = time.time() + timeout
    while time.time() < end:
        r = dns_probe_once(port)
        if r.get("stage") == "ok":
            return True
        time.sleep(0.05)
    return False


def dns_probe_once(port):
    return dns_query(port)


def socks_inbound(udp=None):
    def make(port, backend, dns):
        s = {"auth": "noauth"}
        if udp is not None:
            s["udp"] = udp
        return {"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": s}

    return make


def dokodemo_inbound(port, backend, dns):
    return {
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "dokodemo-door",
        "settings": {
            "address": "127.0.0.1",
            "port": backend.port,
            "network": "udp",
        },
    }


def dokodemo_both(port, backend, dns):
    return {
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "dokodemo-door",
        "settings": {
            "address": "127.0.0.1",
            "port": backend.tcp.port,
            "network": "tcp,udp",
        },
    }


def dns_inbound(port, backend, dns):
    return {
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1", "port": dns.port, "network": "udp"},
    }


def probe_s5(port, backend, dns):
    return s5_udp_roundtrip(port, backend.port)


def split_s5_udp(data):
    """拆 socks5 UDP 回包：返回 (RSV+FRAG, ATYP, 地址host, port, payload)。"""
    if len(data) < 4:
        return None
    atyp = data[3]
    i = 4
    if atyp == 1:
        host = socket.inet_ntoa(data[i:i + 4])
        i += 4
    elif atyp == 3:
        n = data[i]
        host = data[i + 1:i + 1 + n].decode(errors="replace")
        i += 1 + n
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, data[i:i + 16])
        i += 16
    else:
        return None
    port = struct.unpack("!H", data[i:i + 2])[0]
    i += 2
    return data[:3], atyp, host, port, data[i:]


def s5_udp_to(port, host, dest_port, payload=b"ping"):
    """UDP associate 后往指定目标（域名字符串或 IP）发一包，返回回包 payload。"""
    hs, err = s5_handshake(port)
    if err:
        return {"stage": "handshake", "detail": err}
    ctrl, bound_host, rport = hs
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.5)
    if host.replace(".", "").isdigit():
        addr = b"\x01" + socket.inet_aton(host)
    else:
        addr = b"\x03" + bytes([len(host)]) + host.encode()
    pkt = b"\x00\x00\x00" + addr + struct.pack("!H", dest_port) + payload
    u.sendto(pkt, (bound_host, rport))
    try:
        data, _ = u.recvfrom(4096)
    except socket.timeout:
        u.close()
        ctrl.close()
        return {"stage": "recv", "detail": "timeout"}
    u.close()
    ctrl.close()
    parts = split_s5_udp(data)
    if parts is None:
        return {"stage": "short", "detail": data}
    _, atyp, host, dport, payload = parts
    # 官方按入站侧原始地址回封（域名目标就回 ATYP=3 + 域名），只比较「地址形态 + 回包」
    return {"stage": "ok", "atyp": atyp, "host": host, "port": dport, "payload": payload}


def s5_udp_frag(port, dest_port, payload=b"ping"):
    """把 UDP 头里的 FRAG 置 1：官方 `proxy/socks` 直接丢弃、不回包。"""
    hs, err = s5_handshake(port)
    if err:
        return {"stage": "handshake", "detail": err}
    ctrl, bound_host, rport = hs
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.8)
    pkt = (
        b"\x00\x00\x01\x01"
        + socket.inet_aton("127.0.0.1")
        + struct.pack("!H", dest_port)
        + payload
    )
    u.sendto(pkt, (bound_host, rport))
    try:
        data, _ = u.recvfrom(4096)
        got = ("ok", data)
    except socket.timeout:
        got = ("timeout", None)
    u.close()
    ctrl.close()
    return {"frag": got}


def s5_udp_to_v6(port, dest_port, payload=b"ping"):
    """ATYP=4（::1）目标：本机没有 v6 回声服务，两侧都应是超时。"""
    hs, err = s5_handshake(port)
    if err:
        return {"stage": "handshake", "detail": err}
    ctrl, bound_host, rport = hs
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.0)
    pkt = b"\x00\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", dest_port) + payload
    u.sendto(pkt, (bound_host, rport))
    try:
        data, _ = u.recvfrom(4096)
        got = ("ok", len(data))
    except socket.timeout:
        got = ("timeout", None)
    u.close()
    ctrl.close()
    return {"v6": got}


def s5_udp_multi(port, dest_port, n=3):
    """同一关联、同一目标连发 n 包：官方复用同一条 udp 会话，回包 n 条。"""
    hs, err = s5_handshake(port)
    if err:
        return {"stage": "handshake", "detail": err}
    ctrl, bound_host, rport = hs
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.5)
    got = []
    for i in range(n):
        pkt = (
            b"\x00\x00\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + struct.pack("!H", dest_port)
            + ("m%d" % i).encode()
        )
        u.sendto(pkt, (bound_host, rport))
        try:
            data, _ = u.recvfrom(4096)
        except socket.timeout:
            got.append("timeout")
            continue
        parts = split_s5_udp(data)
        got.append(parts[4] if parts else data)
    u.close()
    ctrl.close()
    return {"stage": "ok", "replies": got}


def probe_dokodemo_tcp(port, backend, dns):
    s = socket.create_connection(("127.0.0.1", port), 2)
    s.sendall(b"hi")
    try:
        got = s.recv(4)
    except OSError:
        got = b""
    s.close()
    return {"stage": "ok", "payload": got}


def probe_dokodemo(port, backend, dns):
    return dokodemo_roundtrip(port)


def probe_dns(port, backend, dns):
    return dns_query(port)


CASES = [
    {"name": "socks udp associate 回环", "inbound": socks_inbound(True), "probe": probe_s5},
    {"name": "socks udp 缺省(false) 拒 UDP", "inbound": socks_inbound(), "probe": probe_s5},
    {"name": "dokodemo udp 回环", "inbound": dokodemo_inbound, "probe": probe_dokodemo, "tcp": False},
    {"name": "dns 出站查询", "inbound": dns_inbound, "probe": probe_dns, "tcp": False},
    {
        "name": "socks udp 目标不可达",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_to(p, "127.0.0.1", 1),
    },
    {
        "name": "socks udp 域名目标",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_to(p, "localhost", b.port),
    },
    {
        "name": "socks udp FRAG=1 丢弃",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_frag(p, b.port),
    },
    {
        "name": "socks udp 大包 8000B",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_roundtrip(p, b.port, b"x" * 8000),
    },
    {
        "name": "socks udp 零长度载荷",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_roundtrip(p, b.port, b""),
    },
    {
        "name": "socks udp 同目标连发 3 包",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_multi(p, b.port),
    },
    {
        "name": "socks udp IPv6 目标",
        "inbound": socks_inbound(True),
        "probe": lambda p, b, d: s5_udp_to_v6(p, b.port),
    },
    {
        "name": "dokodemo tcp,udp 双栈",
        "inbound": dokodemo_both,
        "probe": probe_dokodemo_tcp,
    },
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None)
    a = ap.parse_args()
    rxray = os.path.abspath(a.rxray)
    backend = UdpEcho()
    backend.tcp = TcpEcho()
    dns = FakeDns()
    cases = [c for c in CASES if not a.k or a.k in c["name"]]
    ok = 0
    bad = []
    for c in cases:
        off = run(OFFICIAL, c, backend, dns)
        rx = run(rxray, c, backend, dns)
        if off == rx:
            ok += 1
            print(f"OK   {c['name']} {off}")
        else:
            bad.append(c["name"])
            print(f"DIFF {c['name']}")
            print(f"  --- official {off}")
            print(f"  +++ rxray    {rx}")
    print(f"TOTAL {ok}/{len(cases)} 一致")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
