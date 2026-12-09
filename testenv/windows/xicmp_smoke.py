#!/usr/bin/env python3
"""Windows 单机冒烟：masque 的 QUIC socket 挂 xicmp（raw ICMP echo 隧道）。

Linux 上的同类用例是 `testenv/e2e/masque_finalmask.py` 的 E 段，但那边靠 `sudo`
提权、走 `sudo pkill` 清理；Windows 上管理员权限本身就有（GitHub 的 windows
runner 是 elevated 上下文），没有任何提权辅助，所以单独写一份能直接在 windows
上跑的脚本，由 `.github/workflows/windows-icmp.yml` 手动触发。

这条冒烟要证的三件事（都是 `os_windows.rs` 里只有推断、没被真跑过的部分）：

  1. raw ICMP socket 能在 Windows 上建起来并收发（`SOCK_RAW + IPPROTO_ICMP`）；
  2. Windows raw 收 IPv4 **带** IP 头，`strip_ipv4_header` 剥完能解析出 echo 头；
  3. 没有 `IP_PKTINFO` 时 `dst = src` 的降级不会挡住回包（服务端回给请求的源地址）。

单机会被系统自动回一条 echo reply（载荷是我们发出去的原样，前 8 字节就是 clientID），
`XicmpClientSocket::poll_recv` 里「`data[..8] == client_id` 就跳过」那条判断正是为它写的。

用法：python target\\debug\\rxray.exe 由脚本自己找；直接 `python testenv/windows/xicmp_smoke.py`。
"""

import functools
import http.server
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
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray.exe")
CERT = os.path.join(ROOT, "testenv", "certs", "h3.crt")
KEY = os.path.join(ROOT, "testenv", "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

# 固定端口，避开 e2e 的 12346-60999 临时端口段
M_IN = 25960
UP_RX = 25961
WEB = 25962
UECHO = 25963

# Windows 控制台默认不是 UTF-8（runner 上 pwsh 的 codepage 会让中文 print 直接抛
# UnicodeEncodeError，第一次跑就是这么红的）。这里自己把输出流改 UTF-8，不依赖 shell 设置。
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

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


def wait_port(port, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def cksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def raw4_ok():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()
        return True
    except OSError:
        return False


def icmp_self_echo_reach_raw():
    """本机往 127.0.0.1 发的 echo request，会不会出现在 raw socket 上。

    探针（run 48317648686）实测：发 type=8 之后，raw 只收到内核生成的
    type=0（reply），request 本身没有出现 —— Windows 在 ICMP 层就把
    loopback 的 echo 消费掉了，raw 看不到。只有这道门开了，"同机两个
    rxray 各持 raw 当隧道两端"才成立，所以先探再决定要不要跑隧道断言。
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError:
        return False
    ident = 0x5252
    pkt = bytearray(struct.pack("!BBHHH", 8, 0, 0, ident, 1) + b"selfecho")
    pkt[2:4] = struct.pack("!H", cksum(bytes(pkt)))
    try:
        s.sendto(bytes(pkt), ("127.0.0.1", 0))
    except OSError:
        s.close()
        return False
    s.settimeout(0.3)
    seen = False
    end = time.time() + 2.0
    while time.time() < end:
        try:
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        # 带 IP 头时按 IHL 剥掉（Windows 目前都给），不带就直接当 ICMP。
        icmp = data[(data[0] & 0x0F) * 4:] if data and data[0] >> 4 == 4 else data
        if len(icmp) >= 8 and icmp[0] == 8 and struct.unpack("!H", icmp[4:6])[0] == ident:
            seen = True
            break
    s.close()
    return seen


XICMP = [{"type": "xicmp", "settings": {"dgram": False, "ips": ["127.0.0.1"]}}]


def server_cfg(port, mask):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
                "finalmask": {"udp": mask},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(uport, mport, mask):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"], "pinnedPeerCertSha256": PIN},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                          "finalmask": {"udp": mask}}}],
    }


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    json.dump(obj, f)
    f.close()
    return f.name


def socks_connect(socks_port, host, port):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=20)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, host, port, needle, tries=3):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(socks_port, host, port)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(20)
            while True:
                try:
                    chunk = s.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            s.close()
            last = data
            if needle in data:
                return data
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    return last


def udp_echo(socks_port, dport, payload):
    t = socket.create_connection(("127.0.0.1", socks_port), timeout=20)
    t.sendall(b"\x05\x01\x00")
    if t.recv(2) != b"\x05\x00":
        raise RuntimeError("noauth")
    t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + struct.pack("!H", 0))
    rep = t.recv(10)
    if rep[0] != 5 or rep[1] != 0:
        raise RuntimeError(f"UDP ASSOCIATE {rep}")
    relay = (struct.unpack("!H", rep[8:10])[0], socket.inet_ntoa(rep[4:8]))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(15)
    if relay[1] == "0.0.0.0":
        relay = ("127.0.0.1", relay[0])
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dport) + payload,
             (relay[1], relay[0]))
    data, _ = u.recvfrom(65535)
    t.close()
    return data


def tail(path, n=800):
    try:
        with open(path, "rb") as f:
            return f.read()[-n:].decode("utf-8", "replace")
    except OSError:
        return ""


def main():
    if not os.path.exists(BIN):
        print(f"  FAIL 找不到 {BIN}")
        return 1

    check("Windows 上能建 raw ICMP socket", raw4_ok())
    if not icmp_self_echo_reach_raw():
        print("  SKIP 单机不可验收：Windows 不把 loopback 的 echo request 分发给 raw")
        print("       （icmp_probe 实测只有内核回的 type=0，没有我们自己发的 type=8）")
        print("       隧道两端必须分处两台机器，见 docs/未完成项.md")
        print(f"RESULT ok={ok} fail={fail}")
        return 0

    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("windows-xicmp-probe\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("127.0.0.1", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()

    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind(("127.0.0.1", UECHO))

    def serve():
        while True:
            try:
                data, addr = echo.recvfrom(65535)
            except OSError:
                return
            echo.sendto(data, addr)

    threading.Thread(target=serve, daemon=True).start()

    srv_log_path = os.path.join(tempfile.gettempdir(), "windows-xicmp-srv.log")
    cli_log_path = os.path.join(tempfile.gettempdir(), "windows-xicmp-cli.log")
    srv_log = open(srv_log_path, "wb")
    cli_log = open(cli_log_path, "wb")
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(M_IN, XICMP))],
                           stdout=srv_log, stderr=subprocess.STDOUT)
    time.sleep(1.0)
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(UP_RX, M_IN, XICMP))],
                           stdout=cli_log, stderr=subprocess.STDOUT)
    try:
        if not wait_port(UP_RX):
            check("client socks 监听", False, f"srv={tail(srv_log_path)!r} cli={tail(cli_log_path)!r}")
            return 1
        time.sleep(1.0)
        data = fetch(UP_RX, "127.0.0.1", WEB, b"windows-xicmp-probe")
        check("经 ICMP 隧道取回 TCP 正文", b"windows-xicmp-probe" in data,
              f"data={data[:80]!r} srv={tail(srv_log_path)!r} cli={tail(cli_log_path)!r}")
        try:
            reply = udp_echo(UP_RX, UECHO, b"udp-through-icmp")
            check("经 ICMP 隧道的 UDP 往返", reply.endswith(b"udp-through-icmp"), f"reply={reply[:40]!r}")
        except Exception as e:  # noqa: BLE001
            check("经 ICMP 隧道的 UDP 往返", False, repr(e))
    finally:
        for proc in (cli, srv):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for f in (cli_log, srv_log):
            try:
                f.close()
            except OSError:
                pass
        jet.shutdown()
        echo.close()

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
