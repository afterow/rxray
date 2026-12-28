#!/usr/bin/env python3
"""服务端路径 UDP → hysteria 出站（台账 #18 剩余，w4）。

官方 Xray 26.11.9 实测：trojan 入站收到的 UDP 目标进 dispatcher，判给 hysteria
出站后经 QUIC datagram（Hysteria-UDP）转发。rxray 之前 `UdpRouter::by_tag` 只认
build_proxies 的五类代理出站，hysteria 落到 `Drop(tag)`，trojan 服务端 UDP 循环
只打 `not supported in server path` 就丢包。

链路（每个对照轮次独立起 官方 hysteria 入站 H + UDP echo + A + B）：
  python socks5-UDP 客户端
    → A(rxray socks 入站 udp:true + trojan 出站，UDP 走 trojan cmd=3)
    → B(trojan 入站，routing 把 tj-in 的 UDP 判给 hysteria 出站)
    → H(官方 xray hysteria 入站，QUIC/H3 + 自签证书 pin)
    → freedom 放行回环 → UDP echo（127.0.0.1:<echo_port> 原样回显）

B 分别用 rxray 与官方 xray（同一份配置）双跑对照：
  - rxray 轮：必须收到回显，B 日志不再出现 `not supported in server path`；
  - 官方轮：必须收到回显，B 日志出现 `taking detour [hy]` / `[tj-in -> hy]`，
    作为「官方运行期确实转发」的对照证据。
"""

import json
import os
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PW = "pa55word"
AUTH = "hysecret"
# h3.crt 的 DER sha256（与 hysteria_outbound.py 一致），客户端用 pin 信任自签证书。
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"
fail = 0


def check(name, ok, detail=""):
    global fail
    if ok:
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def wait_udp_port(port, timeout=15.0):
    """QUIC 走 UDP，TCP 探测永远 refused，只能查 socket 表。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            out = subprocess.run(
                ["ss", "-lun"], capture_output=True, text=True, timeout=2
            ).stdout
            if any(f":{port}" in line for line in out.splitlines()):
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def launch(binpath, cfg, name):
    import tempfile

    fd, path = tempfile.mkstemp(prefix=f"udp-hy-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/udp_server_path_hy-{name}.log", "wb")
    proc = subprocess.Popen(
        [binpath, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, log


def udp_echo_server(port):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind(("127.0.0.1", port))

    def serve():
        while True:
            try:
                d, peer = u.recvfrom(2048)
            except OSError:
                return
            try:
                u.sendto(d, peer)
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    return u


def start_hysteria_server(h_port, echo_port):
    """官方 xray hysteria 入站 H + freedom 放行回环；UDP 目标交给本机 echo。"""
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "hy-in",
                "protocol": "hysteria",
                "listen": "127.0.0.1",
                "port": h_port,
                "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": CERT, "keyFile": KEY}]
                    },
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                },
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
            }
        ],
    }
    proc, path, log = launch(OFFICIAL, cfg, "H")
    if not wait_udp_port(h_port):
        proc.terminate()
        return None
    echo = udp_echo_server(echo_port)
    return proc, path, log, echo


def socks5_udp_probe(socks_port, dst_host, dst_port, payload, timeout=10.0):
    tcp = socket.create_connection(("127.0.0.1", socks_port), 5)
    tcp.sendall(b"\x05\x01\x00")
    if tcp.recv(2) != b"\x05\x00":
        return None
    tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + (0).to_bytes(2, "big"))
    rep = tcp.recv(10)
    if len(rep) < 10 or rep[1] != 0:
        return None
    bnd = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    if bnd[0] == "0.0.0.0":
        bnd = ("127.0.0.1", bnd[1])
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(timeout)
    udp.sendto(
        b"\x00\x00\x00\x01"
        + socket.inet_aton(dst_host)
        + dst_port.to_bytes(2, "big")
        + payload,
        bnd,
    )
    try:
        data, _ = udp.recvfrom(65536)
    except socket.timeout:
        udp.close()
        tcp.close()
        return None
    udp.close()
    tcp.close()
    off = 4
    atyp = data[3]
    off += 4 if atyp == 1 else (16 if atyp == 4 else 1 + data[4])
    off += 2
    return data[off:]


def run_case(label, b_bin, h_port, echo_port):
    """起 A(rxray socks->trojan) 与 B(指定二进制 trojan-in->hysteria-out)，探针往返。"""
    b_port, a_port = free_port(), free_port()
    b_cfg = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": b_port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
            }
        ],
        "outbounds": [
            {
                "tag": "hy",
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": h_port},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": PIN,
                        "alpn": ["h3"],
                    },
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                },
            },
            {"protocol": "freedom", "tag": "direct"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["tj-in"], "outboundTag": "hy"}
            ]
        },
    }
    a_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-a",
                "listen": "127.0.0.1",
                "port": a_port,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [
            {
                "protocol": "trojan",
                "tag": "tj-out",
                "settings": {
                    "address": "127.0.0.1",
                    "port": b_port,
                    "password": PW
                },
            }
        ],
    }
    procs = []
    try:
        pb, pbpath, blog = launch(b_bin, b_cfg, f"{label}-b")
        procs.append((pb, pbpath))
        if not wait_port(b_port):
            return False, f"B({label}) 没起来", ""
        pa, papath, _ = launch(BIN, a_cfg, f"{label}-a")
        procs.append((pa, papath))
        if not wait_port(a_port):
            return False, f"A({label}) 没起来", ""
        time.sleep(1.5)  # 等 QUIC 握手 / 首包建 UDP 会话
        payload = b"udp-through-hysteria-out"
        got = socks5_udp_probe(a_port, "127.0.0.1", echo_port, payload)
        text = open(f"/tmp/udp_server_path_hy-{label}-b.log", "r", errors="replace").read()
        return got == payload, f"got={got!r}", text
    finally:
        for p, path in procs:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
            try:
                os.unlink(path)
            except OSError:
                pass


def main():
    if not os.path.exists(BIN):
        print(f"缺少 {BIN}，先 cargo build")
        return 1
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方对照二进制 {OFFICIAL}")
        return 1
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        print(f"缺少 hysteria 证书 {CERT}")
        return 1

    # ---- rxray 轮（被测）----
    h_port, echo_port = free_port(), free_port()
    h = start_hysteria_server(h_port, echo_port)
    if h is None:
        print("官方 hysteria 入站 H 启动失败")
        return 1
    h_proc, h_path, h_log, echo_sock = h
    try:
        ok, detail, blog = run_case("rxray", BIN, h_port, echo_port)
        check("rxray 服务端 UDP 经 hysteria 出站往返", ok, detail)
        check(
            "rxray B 日志不再报 not supported in server path",
            "not supported in server path" not in blog,
            blog[-400:],
        )
        check(
            "rxray B 日志记录经 hy 出站转发",
            ("via outbound hy" in blog)
            or (f"tunnelling request to udp:127.0.0.1:{echo_port}" in blog),
            blog[-400:],
        )
    finally:
        h_proc.terminate()
        try:
            h_proc.wait(5)
        except subprocess.TimeoutExpired:
            h_proc.kill()
        echo_sock.close()
        h_log.close()
        try:
            os.unlink(h_path)
        except OSError:
            pass

    # ---- 官方对照轮（同配置，证明官方运行期转发）----
    h_port2, echo_port2 = free_port(), free_port()
    h2 = start_hysteria_server(h_port2, echo_port2)
    if h2 is None:
        print("官方 hysteria 入站 H 第二轮启动失败")
        return 1
    h_proc2, h_path2, h_log2, echo_sock2 = h2
    try:
        ok2, detail2, blog2 = run_case("official", OFFICIAL, h_port2, echo_port2)
        check("官方 xray 同配置 UDP 经 hysteria 出站往返（对照）", ok2, detail2)
        check(
            "官方 B 日志 dispatcher 走 hy detour",
            "taking detour [hy]" in blog2 and "[tj-in -> hy]" in blog2,
            blog2[-600:],
        )
    finally:
        h_proc2.terminate()
        try:
            h_proc2.wait(5)
        except subprocess.TimeoutExpired:
            h_proc2.kill()
        echo_sock2.close()
        h_log2.close()
        try:
            os.unlink(h_path2)
        except OSError:
            pass

    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
