#!/usr/bin/env python3
"""9-220 freedom 出站 UDP 直连的 `streamSettings.sockopt`。

官方 UDP 与 TCP 共用 `DialSystem`：UDP 目标解析先走 `sockopt.domainStrategy`
（xray 自己的 dns client），建 socket 时应用 `applyOutboundSocketOptions`
（`mark` 失败只记日志，`interface` 失败是 `*BindError` → 拨号整体失败）。

rxray 之前 freedom 的 UDP 直连直接 `UdpSocket::bind(local)`，整份 sockopt 被忽略：
写了不存在的网卡照样能通。这里用「坏网卡必须不通」做反向判定，再用 `lo` 与
`domainStrategy`（本地 DNS 只认 udptarget.test）证明正向路径真的生效。

端口：DNS 39970、UDP echo 39971、socks 39972/39973/39974/39975。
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

DNS = 39911
ECHO = 39912
SOCKS_OK = 39913
SOCKS_BAD = 39914
SOCKS_PLAIN = 39915
SOCKS_DNS = 39916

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


# ---------------------------------------------------------------- DNS / echo
ZONE = {"udptarget.test": socket.inet_aton("127.0.0.1")}


def dns_server(sock):
    while True:
        try:
            data, peer = sock.recvfrom(2048)
        except OSError:
            return
        if len(data) < 12:
            continue
        tid = data[:2]
        off = 12
        labels = []
        while off < len(data) and data[off] != 0:
            n = data[off]
            labels.append(data[off + 1:off + 1 + n].decode("ascii", "ignore"))
            off += 1 + n
        off += 1
        qtype = struct.unpack("!H", data[off:off + 2])[0]
        off += 4
        name = ".".join(labels).lower()
        ip = ZONE.get(name)
        if qtype == 1 and ip:
            body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + ip
            resp = tid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + data[12:off] + body
        else:
            resp = tid + struct.pack("!HHHHH", 0x8180 | 3, 1, 0, 0, 0) + data[12:off]
        sock.sendto(resp, peer)


def udp_echo_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))

    def loop():
        while True:
            try:
                data, peer = s.recvfrom(65535)
            except OSError:
                return
            s.sendto(b"echo:" + data, peer)

    threading.Thread(target=loop, daemon=True).start()
    return s


# ---------------------------------------------------------------- config / io
def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(sport, stream=None, dns=False):
    out = {"tag": "f", "protocol": "freedom",
           "settings": {"finalRules": [{"action": "allow"}]}}
    if stream is not None:
        out["streamSettings"] = {"sockopt": stream}
    c = {
        "log": {"loglevel": "info"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": sport, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [out],
    }
    if dns:
        c["dns"] = {"servers": [{"address": "127.0.0.1", "port": DNS}]}
    return c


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


def udp_associate(socks_port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks udp associate reply {rep}")
    relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
    return s, relay


def udp_header(host, port):
    try:
        ip = socket.inet_aton(host)
        return b"\x00\x00\x00\x01" + ip + struct.pack("!H", port)
    except OSError:
        return b"\x00\x00\x00\x03" + len(host).to_bytes(1, "big") + host.encode() + struct.pack("!H", port)


def udp_roundtrip(socks_port, host, port, payload=b"ping", timeout=3):
    ctrl, relay = udp_associate(socks_port)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    u.sendto(udp_header(host, port) + payload, relay)
    try:
        data, _ = u.recvfrom(65535)
    except OSError:
        return b""
    finally:
        u.close()
        ctrl.close()
    # 跳 SOCKS UDP 头（域名目标时官方回 ATYP=3，头部长度随域名变）；
    # 不同实现对端返回地址时也会带不同长度的头，断言里只认载荷子串。
    if not data:
        return b""
    atyp = data[3]
    if atyp == 1:
        off = 4 + 4
    elif atyp == 4:
        off = 4 + 16
    else:
        off = 4 + data[4]
    return data[off + 2:]


def start(cfg_path, log_path):
    log = open(log_path, "w")
    p = subprocess.Popen([BIN, "run", "-c", cfg_path], stdout=log, stderr=subprocess.STDOUT)
    return p, log


def stop(p, log):
    p.terminate()
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    log.close()


def main():
    dnss = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dnss.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dnss.bind(("127.0.0.1", DNS))
    threading.Thread(target=dns_server, args=(dnss,), daemon=True).start()
    echo = udp_echo_server(ECHO)

    tmp = tempfile.mkdtemp(prefix="fudp-")
    pa, la = start(write_cfg(cfg(SOCKS_OK, {"interface": "lo", "mark": 1234})), os.path.join(tmp, "a.log"))
    pb, lb = start(write_cfg(cfg(SOCKS_BAD, {"interface": "rxray-no-such-if0"})), os.path.join(tmp, "b.log"))
    pc, lc = start(write_cfg(cfg(SOCKS_PLAIN)), os.path.join(tmp, "c.log"))
    pd, ld = start(write_cfg(cfg(SOCKS_DNS, {"domainStrategy": "UseIP"}, dns=True)), os.path.join(tmp, "d.log"))
    try:
        check("ok socks up", wait_port(SOCKS_OK))
        check("bad socks up", wait_port(SOCKS_BAD))
        check("plain socks up", wait_port(SOCKS_PLAIN))
        check("dns socks up", wait_port(SOCKS_DNS))

        # A：interface=lo（可绑）+ mark（非 root 失败只记日志）→ UDP 通。
        r = udp_roundtrip(SOCKS_OK, "127.0.0.1", ECHO)
        check("A interface=lo + mark: udp echo", b"echo:ping" in r, r[:60])

        # B：不存在的网卡 → 官方 BindError 让 UDP 拨号整体失败，收不到回包。
        r = udp_roundtrip(SOCKS_BAD, "127.0.0.1", ECHO, timeout=4)
        check("B bogus interface: no reply (bind error fatal)", r == b"", r[:60])

        # C：不写 sockopt 的老路径不受影响。
        r = udp_roundtrip(SOCKS_PLAIN, "127.0.0.1", ECHO)
        check("C no sockopt: udp echo", b"echo:ping" in r, r[:60])

        # D：domainStrategy=UseIP 用配置 DNS 解析 udptarget.test（系统解析器不认识它）。
        r = udp_roundtrip(SOCKS_DNS, "udptarget.test", ECHO)
        check("D domainStrategy resolves via dns.servers", b"echo:ping" in r, r[:60])
    finally:
        stop(pa, la)
        stop(pb, lb)
        stop(pc, lc)
        stop(pd, ld)
        dnss.close()
        echo.close()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1



if __name__ == "__main__":
    sys.exit(main())
