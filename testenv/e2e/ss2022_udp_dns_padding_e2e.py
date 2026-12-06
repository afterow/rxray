#!/usr/bin/env python3
"""ss-2022 UDP 客户端首包填充：只在 DNS（目标端口 53）时随机。

官方 `proxy/shadowsocks_2022/packet.go` 的 `ClientUDPSession.EncodePacket`：

    var paddingLen int
    if dest.Port == 53 && len(payload) < MaxPaddingLength {   // 900
        paddingLen = mrand.IntN(MaxPaddingLength) + 1
    }
    ... hdr = type | ts | uint16(paddingLen) | zeroPadding[paddingLen] | addrPort | payload

服务端回包（`EncodeServerPacket`）的填充字段恒为 0。rxray 早先把 padlen 写死成 0，
DNS 目标的首包长度因此是固定值，与官方随机分布不同（防放大 / 指纹场景）。

测量方法：在被测客户端与官方 ss-2022 服务端之间插一个 UDP 记录转发器，
转发器只记录每个数据报的长度并原样转发（不回应）。ss-2022 单用户、无 EIH 时
一个包的密文长度是

    16(sessID+packetID 的 AES 块) + 11(type|ts|padlen) + pad + addrPort 7 + payload + 16(tag)
    = 50 + pad + payload

所以 payload 固定 12 字节时：非 53 目标恒为 62，53 目标落在 63～962。
"""
import base64
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

SS_METHOD = "2022-blake3-aes-128-gcm"
SS_KEY = base64.b64encode(b"0123456789abcdef").decode()
PAYLOAD = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"  # 12 字节，模拟 DNS 头
SAMPLES = 12
FIXED_LEN = 62          # 50 + payload 12（无填充）
MIN_DNS_LEN = 63        # 62 + 1
MAX_DNS_LEN = 962       # 62 + 900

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


class Recorder:
    """UDP 记录转发器：记下每个数据报的长度，再原样转给真实 ss 服务端。"""

    def __init__(self, upstream_port):
        self.upstream = ("127.0.0.1", upstream_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sizes = []
        self.lock = threading.Lock()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                data, _ = self.sock.recvfrom(65535)
            except OSError:
                return
            with self.lock:
                self.sizes.append(len(data))
            try:
                self.sock.sendto(data, self.upstream)
            except OSError:
                pass

    def take(self):
        with self.lock:
            out = self.sizes[:]
            self.sizes.clear()
        return out


def stat_block():
    return {
        "api": {"tag": "api", "services": ["StatsService"]},
        "stats": {},
        "policy": {
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            }
        },
    }


def server_cfg(tport):
    c = stat_block()
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
        {
            "tag": "p-in",
            "listen": "127.0.0.1",
            "port": tport,
            "protocol": "shadowsocks",
            "settings": {"method": SS_METHOD, "password": SS_KEY, "network": "udp"},
        }
    ]
    c["outbounds"] = [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"finalRules": [{"action": "allow"}]},
        }
    ]
    return c


def client_cfg(sport, relay_port):
    c = stat_block()
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": sport,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }
    ]
    c["outbounds"] = [
        {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": relay_port,
                        "method": SS_METHOD,
                        "password": SS_KEY,
                    }
                ]
            },
        }
    ]
    return c


def start(binary, conf):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(conf, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    p._cfg = f.name  # noqa: SLF001
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    try:
        os.unlink(p._cfg)  # noqa: SLF001
    except OSError:
        pass


def wait_port(port, timeout=15, udp=False):
    end = time.time() + timeout
    while time.time() < end:
        if udp:
            return True  # UDP 无法探活，靠 socks 端口判断进程状态
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def read_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("eof")
        buf += chunk
    return buf


def socks_udp_associate(port):
    """建 socks5 UDP associate，返回 (控制连接, 关联到的 UDP 端口)。"""
    s = socket.create_connection(("127.0.0.1", port), 2.0)
    s.settimeout(3.0)
    s.sendall(b"\x05\x01\x00")
    assert read_exact(s, 2) == b"\x05\x00"
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    head = read_exact(s, 3)
    assert head[1] == 0, head
    atyp = read_exact(s, 1)[0]
    if atyp == 1:
        read_exact(s, 4)
    elif atyp == 4:
        read_exact(s, 16)
    rport = struct.unpack(">H", read_exact(s, 2))[0]
    return s, rport


def send_udp(sport, target, dport, payload, count):
    ctl, rport = socks_udp_associate(sport)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _ in range(count):
            pkt = (
                b"\x00\x00\x00\x01"
                + socket.inet_aton(target)
                + struct.pack(">H", dport)
                + payload
            )
            u.sendto(pkt, ("127.0.0.1", rport))
            time.sleep(0.05)
        time.sleep(0.5)
    finally:
        u.close()
        ctl.close()


def run_side(label, client_bin, ports):
    tport, sport = ports
    sp = start(OFFICIAL, server_cfg(tport))
    rec = Recorder(tport)
    cp = start(client_bin, client_cfg(sport, rec.port))
    try:
        # 服务端是 UDP-only 监听，探不到 TCP；用它自己的启动日志判断无意义，
        # 后面「抓到 N 个包」本身就是服务端/转发链路已就绪的证据。
        check(f"{label} 客户端 socks 已监听", wait_port(sport), "端口未就绪")

        send_udp(sport, "1.1.1.1", 53, PAYLOAD, SAMPLES)
        dns = rec.take()
        send_udp(sport, "1.1.1.1", 80, PAYLOAD, 4)
        plain = rec.take()

        print(f"    {label} 目标 53 的密文长度: {sorted(dns)}")
        print(f"    {label} 目标 80 的密文长度: {sorted(set(plain))}")

        check(f"{label} 目标 53 抓到 {SAMPLES} 个包", len(dns) == SAMPLES, f"got={len(dns)}")
        check(
            f"{label} 目标 53 的包长落在 [{MIN_DNS_LEN}, {MAX_DNS_LEN}]",
            all(MIN_DNS_LEN <= n <= MAX_DNS_LEN for n in dns),
            f"got={sorted(dns)}",
        )
        check(
            f"{label} 目标 80 不填充（恒为 {FIXED_LEN}）",
            set(plain) == {FIXED_LEN},
            f"got={sorted(set(plain))}",
        )
        return dns, plain
    finally:
        stop(cp)
        stop(sp)


def main():
    print("ss-2022 UDP 客户端首包填充（服务端统一官方 26.11.9，中间插长度记录器）")
    off_dns, off_plain = run_side("官方", OFFICIAL, (36001, 36101))
    rc_dns, rc_plain = run_side("rxray", RXRAY, (36002, 36102))

    # rxray 侧必须表现出与官方同规格的随机填充；官方侧只作参照，但随机性要成立。
    for label, dns in (("官方", off_dns), ("rxray", rc_dns)):
        distinct = len(set(dns))
        check(
            f"{label} 目标 53 填充长度随机（{len(dns)} 次至少 {len(dns) - 4} 个不同值）",
            distinct >= len(dns) - 4,
            f"distinct={distinct} got={sorted(dns)}",
        )
        spread = max(dns) - min(dns) if dns else 0
        check(f"{label} 目标 53 填充跨度 > 300", spread > 300, f"spread={spread}")
    check(
        "rxray 与官方的非 DNS 包长一致",
        rc_plain and off_plain and set(rc_plain) == set(off_plain),
        f"rxray={sorted(set(rc_plain))} 官方={sorted(set(off_plain))}",
    )
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())