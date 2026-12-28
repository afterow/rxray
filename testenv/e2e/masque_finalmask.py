#!/usr/bin/env python3
"""9-204 masque 的 QUIC socket 挂 `finalmask.udp`（官方 `FinalMask.DialUDP` / `ListenPacket`）。

官方在 masque 的 dialer（出站）与 hub（入站）里都会用 finalmask 包住底层 socket，
所以 salamander / noise 这类 udp 链层对 masque 的 QUIC 一样生效。此前 rxray 只在
hysteria 上接了这条链，masque 上是「配置期通过、运行期裸连」。

用例（两端都用 rxray，走 loopback 目标；官方↔rxray 的互通另见 masque_official_interop.py——那边必须用
非 loopback 目标，否则官方服务端 netstack 会把 loopback 目标丢掉）：
A. 无 mask 基线：证明改动没破坏原路径；
B. 两端 salamander → TCP 正文 + UDP datagram 往返；
C. 两端 noise → TCP 正文（证明 noise 也能挂在 masque 的 QUIC socket 上）；
D. h2（TCP）两端 `fragment` → TCP 正文（官方 `FinalMask.DialTCP` 那条链）；
E. 两端 `xicmp` → ICMP echo 隧道里的 TCP 正文 + UDP 往返（服务端要 CAP_NET_RAW，
   借 sudo 起；拿不到就 SKIP）。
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY = os.path.join(ROOT, "bin", "xray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

# 端口固定在内核临时端口范围（12346-60999）之外：CI 上并行分片里有大量用例用
# `free_port()`（bind 0 拿临时端口），固定端口落在该范围就会被抢走，表现为
# 「client socks 监听」25s 超时（串行重试时其它分片仍在跑，照样会撞）。
# E2E_PORTS: 25840-25849, 25860-25861
M_IN = 25840
UP_RX = 25841
WEB = 25842
M_RX = 25843
UP_OFF = 25844
M_NOISE = 25845
UP_NOISE = 25846
UECHO = 25847
M_H2 = 25848
UP_H2 = 25849
M_XICMP = 25860
UP_XICMP = 25861
M_HDR = 25870
UP_HDR = 25871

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


def wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, mask, alpn="h3", tcp_mask=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": [alpn], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
                "finalmask": {"udp": mask, "tcp": tcp_mask or []},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def rxray_client_cfg(uport, mport, mask, alpn="h3", tcp_mask=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": [alpn],
                                                          "pinnedPeerCertSha256": PIN},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                          "finalmask": {"udp": mask, "tcp": tcp_mask or []}}}],
    }


def official_client_cfg(uport, mport, mask):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mport, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"alpn": ["h3"],
                                                          "pinnedPeerCertSha256": PIN},
                                          "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                                          "finalmask": {"udp": mask}}}],
    }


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
            s.settimeout(12)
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
        except Exception:
            time.sleep(0.5)
    return last


def udp_echo(socks_port, dport, payload):
    t = socket.create_connection(("127.0.0.1", socks_port), timeout=12)
    t.sendall(b"\x05\x01\x00")
    if t.recv(2) != b"\x05\x00":
        raise RuntimeError("noauth")
    t.sendall(b"\x05\x03\x00\x01" + b"\x00\x00\x00\x00" + struct.pack("!H", 0))
    rep = t.recv(10)
    if rep[0] != 5 or rep[1] != 0:
        raise RuntimeError(f"UDP ASSOCIATE {rep}")
    relay = (struct.unpack("!H", rep[8:10])[0], socket.inet_ntoa(rep[4:8]))
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(10)
    if relay[1] == "0.0.0.0":
        relay = ("127.0.0.1", relay[0])
    u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dport) + payload,
             (relay[1], relay[0]))
    data, _ = u.recvfrom(65535)
    t.close()
    return data


FRAGMENT = [{"type": "fragment", "settings": {"lengths": ["10-20"], "interval": "1-1", "maxSplit": "2-1"}}]
SALAMANDER = [{"type": "salamander", "settings": {"password": "masque-psk-9"}}]
# 两端都用 raw：Linux 上服务端恒 raw（`OsIcmp::bind(false, true, ..)`），客户端这里也显式
# `dgram: false`。hosted runner 的 `net.ipv4.ping_group_range` 是 `1 0`，非特权 ping socket
# 起不来（连 sudo 下面的 root 都不行），而两端都提权后 raw 一定能建。
# 非特权的 dgram 路径由 `net::xicmp::os::tests::dgram_loopback_kernel_echo` 兜（gates 里会开
# ping_group_range），这里只管隧道本身通不通。
XICMP = [{"type": "xicmp", "settings": {"dgram": False, "ips": ["127.0.0.1"]}}]
NOISE = [{"type": "noise", "settings": {"reset": "1-1", "noise": [{"type": "hex", "packet": "abababababababab", "delay": "0-0"}]}}]


def tail_file(path, n=500):
    try:
        with open(path, "rb") as f:
            return f.read()[-n:].decode("utf-8", "replace")
    except OSError:
        return ""


def run_pair(name, srv_exe, cli_exe, srv_port, cli_socks, mask_srv, mask_cli, needle, needle_file,
             udp=False, alpn="h3", tcp_srv=None, tcp_cli=None, srv_prefix=None, cli_prefix=None):
    # 子进程日志落到文件：启动失败时（例如端口被并行分片抢走）能直接看到原因，
    # 而不是只有一句「client socks 监听」超时。
    srv_log_path = f"/tmp/masque_finalmask-{name}-srv.log"
    cli_log_path = f"/tmp/masque_finalmask-{name}-cli.log"
    srv_log = open(srv_log_path, "wb")
    cli_log = open(cli_log_path, "wb")
    srv_cfg = write_cfg(server_cfg(srv_port, mask_srv, alpn, tcp_srv))
    srv_cmd = list(srv_prefix or []) + [srv_exe, "run", "-c", srv_cfg]
    srv = subprocess.Popen(srv_cmd, stdout=srv_log, stderr=subprocess.STDOUT)
    cli_cfg = write_cfg(rxray_client_cfg(cli_socks, srv_port, mask_cli, alpn, tcp_cli))
    cli = subprocess.Popen(list(cli_prefix or []) + [cli_exe, "run", "-c", cli_cfg],
                           stdout=cli_log, stderr=subprocess.STDOUT)
    try:
        if not wait_port(cli_socks):
            cli_log.flush()
            cli_log.close()
            tail = ""
            try:
                with open(f"/tmp/masque_finalmask-{name}-cli.log", "rb") as f:
                    tail = f.read()[-400:].decode("utf-8", "replace")
            except OSError:
                pass
            check(f"[{name}] client socks 监听", False, f"cli_log={tail!r}")
            return
        time.sleep(1.0)
        data = fetch(cli_socks, "127.0.0.1", WEB, needle_file)
        check(f"[{name}] 经 finalmask 的 masque 取回正文", needle_file in data,
              f"data={data[:80]!r} srv={tail_file(srv_log_path)!r} "
              f"cli={tail_file(cli_log_path)!r}")
        if udp:
            try:
                reply = udp_echo(cli_socks, UECHO, needle)
                check(f"[{name}] UDP datagram 往返", reply.endswith(needle), f"reply={reply[:40]!r}")
            except Exception as e:  # noqa: BLE001
                check(f"[{name}] UDP datagram 往返", False, repr(e))
    finally:
        for proc in (cli, srv):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        # 提权起的服务端：`terminate()` 只打到 sudo 本身，rxray 会留成孤儿继续占端口，
        # 下一次运行就会连到这个旧进程上（表现为「配置改了也照样 PASS」的假绿）。
        # 按配置路径补一刀，路径每次唯一。
        for prefix, path in ((srv_prefix, srv_cfg), (cli_prefix, cli_cfg)):
            if prefix:
                subprocess.run([*prefix, "pkill", "-9", "-f", path], capture_output=True)
        for f in (cli_log, srv_log):
            try:
                f.close()
            except OSError:
                pass
        time.sleep(0.3)


def have_root_raw():
    """xicmp 两端都要提权：服务端 raw socket（CAP_NET_RAW），客户端避开 ping_group_range。"""
    if os.geteuid() == 0:
        return True
    try:
        r = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True)
    except OSError as e:
        print(f"  sudo 不可用: {e}")
        return False
    if r.returncode != 0:
        print(f"  sudo -n true 失败 rc={r.returncode}: {r.stderr.strip()[:200]}")
    return r.returncode == 0


# ICMP 自环探针：raw 收一条 dgram 发出的 echo request、回一条带标记的 reply。
# ICMP 隧道在单机上的前提就是这条路径通；hosted runner 与容器的 netns 行为不一样，
# 先探一次，探不通就整段 SKIP 并打出明细，而不是把环境限制记成实现失败。
ICMP_PROBE = r"""
import socket, struct, threading

def cksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return (~s) & 0xffff

seen = {}

def srv():
    r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    r.settimeout(4)
    while True:
        pkt, peer = r.recvfrom(4096)
        ihl = (pkt[0] & 0x0f) * 4
        icmp = pkt[ihl:]
        if icmp[0] != 8:
            continue
        seen["req"] = True
        h = struct.pack("!BBHHH", 0, 0, 0, struct.unpack("!H", icmp[4:6])[0],
                        struct.unpack("!H", icmp[6:8])[0])
        p = bytearray(h + b"PROBE-REPLY" + icmp[8:])
        p[2:4] = struct.pack("!H", cksum(bytes(p)))
        r.sendto(bytes(p), peer)
        return

threading.Thread(target=srv, daemon=True).start()
# 客户端也用 raw（两端同一种 socket，与用例里的 xicmp 配置一致）
c = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
c.settimeout(4)
p = bytearray(struct.pack("!BBHHH", 8, 0, 0, 0, 1) + b"hello")
p[2:4] = struct.pack("!H", cksum(bytes(p)))
c.sendto(bytes(p), ("127.0.0.1", 0))
ok = False
try:
    while True:
        d, _ = c.recvfrom(4096)
        ihl = (d[0] & 0x0f) * 4 if d and (d[0] >> 4) == 4 else 0
        d = d[ihl:]  # raw 收 IPv4 带 IP 头
        if len(d) > 8 and d[8:].startswith(b"PROBE-REPLY"):
            ok = True
            break
except OSError:
    pass
print("OK" if (ok and seen.get("req")) else "FAIL req=%s reply=%s" % (seen.get("req"), ok))
"""


def icmp_loop_ok():
    try:
        r = subprocess.run(["sudo", "-n", "python3", "-c", ICMP_PROBE],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"  探针跑不起来: {e}")
        return False
    out = (r.stdout + r.stderr).strip().replace("\n", " ")[:200]
    print(f"  ICMP 自环探针: rc={r.returncode} {out}")
    return out.startswith("OK")


# header-custom 的 UDP 侧（prefix 模式）：客户端每包前缀 client 序列、服务端剥掉；
# 服务端回包前缀 server 序列、客户端剥掉。两侧序列长度必须各自固定，`rand` 是定长随机。
HDR_CUSTOM = [{"type": "header-custom", "settings": {
    "mode": "prefix",
    "client": [{"packet": [0x48, 0x43]}, {"rand": 2}],
    "server": [{"packet": [0x53, 0x52]}, {"rand": 3}],
}}]


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("masque-finalmask-probe\n")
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
    try:
        print("== A. 无 mask 基线 ==")
        run_pair("A", BIN, BIN, M_IN, UP_RX, [], [], b"plain", b"masque-finalmask-probe", udp=True)
        print("== B. 两端 salamander ==")
        run_pair("B", BIN, BIN, M_RX, UP_OFF, SALAMANDER, SALAMANDER, b"salamander", b"masque-finalmask-probe", udp=True)
        print("== C. 两端 noise ==")
        run_pair("C", BIN, BIN, M_NOISE, UP_NOISE, NOISE, NOISE, b"noise", b"masque-finalmask-probe")
        print("== D. h2 两端 fragment（tcp 链） ==")
        run_pair("D", BIN, BIN, M_H2, UP_H2, [], [], b"fragment", b"masque-finalmask-probe",
                 alpn="h2", tcp_srv=FRAGMENT, tcp_cli=FRAGMENT)
        print("== E. 两端 xicmp ==")
        if not have_root_raw():
            print("  SKIP [E] xicmp 两端都要提权，sudo 不可用")
        elif not icmp_loop_ok():
            print("  SKIP [E] 这台机器的 ICMP 自环不通（raw 收不到 dgram 发的 echo）")
        else:
            # 两端都提权：服务端恒 raw（CAP_NET_RAW），客户端 dgram 走 ping socket ——
            # runner 的 `net.ipv4.ping_group_range` 默认 `1 0`（不覆盖普通用户），
            # root 下两条路都不用额外 sysctl。
            run_pair("E", BIN, BIN, M_XICMP, UP_XICMP, XICMP, XICMP, b"xicmp",
                     b"masque-finalmask-probe", udp=True,
                     srv_prefix=["sudo", "-n"], cli_prefix=["sudo", "-n"])
        print("== F. 两端 header-custom（udp 包级前缀） ==")
        run_pair("F", BIN, BIN, M_HDR, UP_HDR, HDR_CUSTOM, HDR_CUSTOM, b"hdr-custom",
                 b"masque-finalmask-probe", udp=True)
    finally:
        jet.shutdown()
        echo.close()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
