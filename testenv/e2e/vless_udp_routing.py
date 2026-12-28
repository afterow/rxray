#!/usr/bin/env python3
"""9-246 vless / vmess 入站 UDP 接入 routing（批次 229）。

官方 vless 入站的 `Command.UDP` 与 TCP 一样进 `dispatcher`：目标先由 `routing`
判定 block / direct / 交给某个出站。rxray 原先只做「解析成 SocketAddr 后直拨」，
域名目标直接报 `vless: bad udp target`，`block` 规则也不生效。

断言（全部通过一个最小 VLESS 客户端构造请求头 + `[len u16][payload]` 帧）：
  A. 目标端口命中 `routing` 的 `block` → 收不到回声（官方同样丢包）；
  B. 目标端口不在规则里 → 直连回声 `echo:hi`（control）；
  C. `Command.TCP` 走同一条 vless 入站 → 回声正常，证明 A/B 只影响 UDP 分支；
  D. vmess 入站 UDP 命中 `block` → 丢包；未命中 → 回声正常。

用法：python3 testenv/vless_udp_routing.py
端口：vless 12664、vmess 12665、UDP echo 12666、被 block 的 UDP 端口 12667、TCP echo 12668、
    官方 vmess 客户端的 socks 12669、下游 vless 12670、走 proxy 出站的 UDP 目标端口 12671。

另外验证 `Forward` 分支：`routing` 把 `network: udp` + 端口 12671 判给一个 `vless` 出站
（下游是官方 vless 服务端，直连自由度），命令 0x02 与 mux/xudp 两条路径都应拿到回声。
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

VLESS_PORT = 12664
VMESS_PORT = 12665
UDP_ECHO = 12666
UDP_BLOCKED = 12667
TCP_ECHO = 12668
SOCKS_CLIENT = 12669
DOWNSTREAM = 12670
UDP_VIA_OUT = 12671

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
# vless/vmess 入站按官方 `getDefaultFinalRule` 兜底阻断私有地址，回声服务因此绑在
# 本机非私网地址上（容器 eth0 9.176.50.20），避免撞上这条兜底规则。
def _local_ip(iface="eth0"):
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", iface]).decode()
        for tok in out.split():
            if tok.count(".") == 3 and tok[0].isdigit():
                return tok.split("/")[0]
    except Exception:
        pass
    return "127.0.0.1"


TARGET_IP = os.environ.get("VLESS_UDP_TARGET_IP") or _local_ip()
# CI / 容器的 eth0 往往也是私网，freedom 默认阻断私网目标，显式放行后再测 routing。
ECHO_ALLOW = {"finalRules": [{"action": "allow", "ip": [
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fd00::/8", "fe80::/10"]}]}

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


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((TARGET_IP, port))

    def loop():
        while True:
            try:
                d, addr = s.recvfrom(4096)
            except OSError:
                return
            try:
                s.sendto(b"echo:" + d, addr)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return s


def tcp_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((TARGET_IP, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                d = c.recv(512)
                c.sendall(b"echo:" + d)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def wait_free(port, timeout=10.0):
    """等固定端口从上一个用例/上一次运行里释放出来（关掉监听后 TIME_WAIT 也要等）。"""
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.2)
        finally:
            s.close()
    return False


def uuid_bytes(u):
    h = u.replace("-", "")
    return bytes.fromhex(h)


def vless_tcp(target, port, payload):
    """Command=TCP(1) 的 VLESS 请求，返回收到的原始字节。"""
    s = socket.create_connection(("127.0.0.1", VLESS_PORT), 1.5)
    s.settimeout(3.0)
    hdr = b"\x00" + uuid_bytes(UUID) + b"\x00" + b"\x01"
    hdr += struct.pack(">H", port) + b"\x01" + socket.inet_aton(target)
    # 真实客户端把请求头和首个 payload 一起发出，服务端随后才回响应头。
    s.sendall(hdr + payload)
    s.recv(2)
    data = b""
    try:
        data = s.recv(512)
    except OSError:
        pass
    s.close()
    return data


def vless_udp(target, port, payload, wait=1.5):
    """Command=UDP(2) 的 VLESS 请求，返回服务端回的 datagram（无回包返回 None）。"""
    s = socket.create_connection(("127.0.0.1", VLESS_PORT), 1.5)
    s.settimeout(wait)
    hdr = b"\x00" + uuid_bytes(UUID) + b"\x00" + b"\x02"
    hdr += struct.pack(">H", port) + b"\x01" + socket.inet_aton(target)
    s.sendall(hdr + struct.pack(">H", len(payload)) + payload)
    try:
        s.recv(2)  # 响应头
        body = s.recv(4096)
    except OSError:
        body = b""
    s.close()
    if len(body) < 2:
        return None
    return body[2 : 2 + struct.unpack(">H", body[:2])[0]]


def read_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise OSError("eof")
        buf += d
    return buf


def socks_udp(port, target, dport, payload, wait=1.5):
    """经 SOCKS5 UDP associate 发一个包，返回 SOCKS5 封装的回声（无回包返回 None）。"""
    s = socket.create_connection(("127.0.0.1", port), 1.5)
    s.settimeout(wait)
    s.sendall(b"\x05\x01\x00")
    read_exact(s, 2)
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    ver, rep, _, atyp = read_exact(s, 4)
    relay = read_exact(s, 4)[:4].hex()
    rport = struct.unpack(">H", read_exact(s, 2))[0]
    relay = (relay, rport)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(wait)
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton(target) + struct.pack(">H", dport) + payload
    u.sendto(pkt, ("127.0.0.1", relay[1]))
    try:
        data = u.recv(4096)
    except OSError:
        data = b""
    u.close()
    s.close()
    if not data:
        return None
    # SOCKS5 UDP 头：RSV(2) FRAG(1) ATYP(1) + 地址 + 端口
    off = 4
    if data[3] == 1:
        off += 4
    elif data[3] == 4:
        off += 16
    else:
        off += 1 + data[off]
    off += 2
    return data[off:]


def start_vmess_client(bin_path, socks_port, cfg_dir):
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": VMESS_PORT,
                            "users": [{"id": UUID, "security": "auto"}],
                        }
                    ]
                },
            }
        ],
    }
    path = os.path.join(cfg_dir, "client.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    # stderr 落文件而不是 PIPE：全量 e2e 里如果 xray 打得多，未读的 PIPE 会堵住子进程；
    # 失败时还能把原因打出来（端口冲突 / 配置错误都能看见）。
    log_path = os.path.join(cfg_dir, "client.log")
    err = open(log_path, "wb")
    p = subprocess.Popen(
        [bin_path, "-c", path], stdout=subprocess.DEVNULL, stderr=err
    )
    p.rxray_client_log = log_path
    procs.append(p)
    return p


def start_downstream(cfg_dir):
    """下游 vless 服务端（官方二进制），供 Forward 分支的出站指向它。"""
    official = os.path.join(ROOT, "bin", "xray")
    if not os.path.exists(official):
        return False
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": DOWNSTREAM,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": ECHO_ALLOW}],
    }
    path = os.path.join(cfg_dir, "downstream.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen(
        [official, "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    procs.append(p)
    return wait_port(DOWNSTREAM)


def run_case(bin_path, tag, downstream_ok):
    start_procs = len(procs)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": VLESS_PORT,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID}],
                    "decryption": "none",
                },
            },
            {
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "port": VMESS_PORT,
                "protocol": "vmess",
                "settings": {"clients": [{"id": UUID}]},
            },
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": ECHO_ALLOW},
            {"tag": "block", "protocol": "blackhole"},
            {
                "tag": "vl",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": DOWNSTREAM,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "network": "udp",
                    "port": str(UDP_BLOCKED),
                    "outboundTag": "block",
                },
                {
                    "type": "field",
                    "network": "udp",
                    "port": str(UDP_VIA_OUT),
                    "outboundTag": "vl",
                },
            ],
        },
    }
    path = os.path.join(tempfile.mkdtemp(), "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen(
        [bin_path, "-c", path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    procs.append(p)
    if not (wait_port(VLESS_PORT) and wait_port(VMESS_PORT)):
        check(f"{tag}: 入站监听", False)
        return
    check(f"{tag}: 入站监听", True)

    got = vless_udp(TARGET_IP, UDP_BLOCKED, b"hi")
    check(f"{tag}: vless UDP 命中 block 丢包", got is None, f"got={got!r}")

    got = vless_udp(TARGET_IP, UDP_ECHO, b"hi")
    check(f"{tag}: vless UDP 直连回声", got == b"echo:hi", f"got={got!r}")

    got = vless_tcp(TARGET_IP, TCP_ECHO, b"hi")
    check(f"{tag}: vless TCP 不受影响", got == b"echo:hi", f"got={got!r}")

    if downstream_ok:
        got = vless_udp(TARGET_IP, UDP_VIA_OUT, b"hi", wait=3.0)
        check(f"{tag}: vless UDP 判给 vless 出站后回包", got == b"echo:hi", f"got={got!r}")
    else:
        print(f"  SKIP {tag}: 下游服务端起不来，跳过 Forward 断言")

    # vmess 客户端用官方二进制（socks -> vmess），服务端仍是待测二进制。
    client_bin = os.path.join(ROOT, "bin", "xray")
    if os.path.exists(client_bin):
        client = start_vmess_client(client_bin, SOCKS_CLIENT, os.path.dirname(path))
        if wait_port(SOCKS_CLIENT, 15.0):
            got = socks_udp(SOCKS_CLIENT, TARGET_IP, UDP_BLOCKED, b"hi")
            check(f"{tag}: vmess UDP 命中 block 丢包", got is None, f"got={got!r}")
            got = socks_udp(SOCKS_CLIENT, TARGET_IP, UDP_ECHO, b"hi")
            check(f"{tag}: vmess UDP 直连回声", got == b"echo:hi", f"got={got!r}")
            if downstream_ok:
                got = socks_udp(SOCKS_CLIENT, TARGET_IP, UDP_VIA_OUT, b"hi", wait=3.0)
                check(f"{tag}: mux/xudp 判给 vless 出站后回包", got == b"echo:hi", f"got={got!r}")
        else:
            try:
                with open(client.rxray_client_log, "rb") as f:
                    tail = f.read().decode("utf-8", "replace")[-400:]
            except OSError:
                tail = ""
            check(f"{tag}: vmess 客户端监听", False, f"rc={client.poll()} log_tail={tail!r}")
    else:
        print(f"  SKIP {tag}: 无官方客户端，跳过 vmess 断言")

    for q in procs[start_procs:]:
        if q.poll() is None:
            q.terminate()
    for q in procs[start_procs:]:
        try:
            q.wait(5)
        except subprocess.TimeoutExpired:
            q.kill()


def main():
    # 全量 e2e 会顺序跑很多用例，固定端口可能还没从上一个里释放；
    # 先等 TCP 端口空出来，否则 vmess 客户端启动时 bind 失败、等 8 秒后误报 FAIL。
    for port in (VLESS_PORT, VMESS_PORT, SOCKS_CLIENT, DOWNSTREAM):
        wait_free(port)
    socks = [
        udp_echo(UDP_ECHO),
        udp_echo(UDP_BLOCKED),
        udp_echo(UDP_VIA_OUT),
        tcp_echo(TCP_ECHO),
    ]
    downstream_ok = start_downstream(tempfile.mkdtemp())
    try:
        run_case(BIN, "target", downstream_ok)
        official = os.path.join(ROOT, "bin", "xray")
        if os.path.exists(official) and os.environ.get("SKIP_OFFICIAL") != "1":
            run_case(official, "official", downstream_ok)
    finally:
        for s in socks:
            s.close()
        for p in procs:
            if p.poll() is None:
                p.terminate()
        # 等子进程真正退出再返回：全量 e2e 的失败重试在 2 秒后重跑同一脚本，
        # 只 terminate 不 wait 会让固定端口（12669 等）在下一次启动时仍被占用。
        for p in procs:
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
                try:
                    p.wait(1)
                except subprocess.TimeoutExpired:
                    pass
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
