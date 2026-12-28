#!/usr/bin/env python3
"""服务端路径 UDP → wireguard 出站（台账 #18 剩余，w4）。

官方 Xray 26.11.9 实测：trojan 入站收到的 UDP 目标进 dispatcher，判给 wireguard
出站后由内置 TCP/IP 栈经 WireGuard 隧道转发（日志逐字见下）。rxray 之前
`UdpRouter::by_tag` 只认 build_proxies 的五类代理出站，wireguard 落到
`Drop(tag)`，trojan 服务端 UDP 循环只打一句 `not supported in server path` 就丢包。

本用例链路（每个对照轮次独立起 wg_go_peer + A + B）：
  python socks5-UDP 客户端
    → A(rxray socks 入站 udp:true + trojan 出站，UDP 走 trojan cmd=3)
    → B(trojan 入站，routing 把 tj-in 的 UDP 判给 wireguard 出站)
    → 官方 wireguard-go 对端（内存假 TUN，10.0.0.1:9999 UDP 原样回显）

B 分别用 rxray 与官方 xray（同一份配置）双跑对照：
  - rxray 轮：必须收到回显，且 B 日志不再出现 `not supported in server path`；
  - 官方轮：必须收到回显，且 B 日志出现 `taking detour [wg]` / `[tj-in -> wg]`，
    作为「官方运行期确实转发」的对照证据。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
GO_PEER = os.environ.get("WG_GO_PEER", os.path.join(ROOT, "bin", "wg_go_peer"))
ASSET = os.path.join(ROOT, "bin")
PW = "pa55word"
WG_DST = "10.0.0.1"
WG_UDP_PORT = 9999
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


def gen_key():
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization

    sk = x25519.X25519PrivateKey.generate()
    raw = bytearray(
        sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    )
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    sk2 = x25519.X25519PrivateKey.from_private_bytes(bytes(raw))
    pub = sk2.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return bytes(raw).hex(), pub.hex()


def wait_line(proc, prefix, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        line = proc.stdout.readline()
        if not line:
            return None
        t = line.strip()
        if t.startswith(prefix):
            return t[len(prefix):].strip()
    return None


def wait_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch(binpath, cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"udp-wg-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/udp_server_path_wg-{name}.log", "wb")
    proc = subprocess.Popen(
        [binpath, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, log


def start_wg_peer(our_pub):
    peer = subprocess.Popen(
        [GO_PEER, f"-peer={our_pub}", "-addr=127.0.0.1:9", "-port=0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )
    go_pub = wait_line(peer, "PUB ")
    go_port = wait_line(peer, "READY ")
    if not go_pub or not go_port:
        peer.kill()
        return None
    threading.Thread(
        target=lambda: [print("[go]", ln.rstrip(), file=sys.stderr, flush=True) for ln in peer.stdout],
        daemon=True,
    ).start()
    return peer, go_pub, int(go_port)


def socks5_udp_probe(socks_port, dst_host, dst_port, payload, timeout=10.0):
    """建 UDP associate，发一包，等回包（去掉 SOCKS5 UDP 头后返回载荷）。"""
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


def run_case(label, b_bin, secret, go_pub, go_port):
    """起 A(rxray socks->trojan) 与 B(指定二进制 trojan-in->wg-out)，探针往返。"""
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
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": secret,
                    "address": ["10.0.0.2/32"],
                    "peers": [
                        {
                            "publicKey": go_pub,
                            "endpoint": f"127.0.0.1:{go_port}",
                            "allowedIPs": ["0.0.0.0/0"],
                        }
                    ],
                    "mtu": 1420,
                },
            },
            {"protocol": "freedom", "tag": "direct"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["tj-in"], "outboundTag": "wg"}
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
        time.sleep(1.5)  # 等 WG 握手 / 首包建隧道
        payload = b"udp-through-wg-out"
        got = socks5_udp_probe(a_port, WG_DST, WG_UDP_PORT, payload)
        text = open(f"/tmp/udp_server_path_wg-{label}-b.log", "r", errors="replace").read()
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
    if not os.path.exists(GO_PEER):
        # 对端是 Go 小程序，缺了现构。不能指望 `wireguard_outbound.py` 先跑完替我们建：
        # 并行跑时谁先谁后不定，早先这里直接 return 1，runner 上就出现过「首轮失败、重试才过」。
        print(f"[0] 构建 wireguard-go 对端 -> {GO_PEER}")
        os.makedirs(os.path.dirname(GO_PEER), exist_ok=True)
        r = subprocess.run(["go", "build", "-o", GO_PEER, "."],
                           cwd=os.path.join(ROOT, "wg_interop"),
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(f"构建 wireguard 对端失败：{r.stderr.strip()}")
            return 1
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方对照二进制 {OFFICIAL}")
        return 1

    # ---- rxray 轮（被测）----
    secret, our_pub = gen_key()
    peer = start_wg_peer(our_pub)
    if peer is None:
        print("wg_go_peer 启动失败")
        return 1
    try:
        peer_proc, go_pub, go_port = peer
        ok, detail, blog = run_case("rxray", BIN, secret, go_pub, go_port)
        check("rxray 服务端 UDP 经 wireguard 出站往返", ok, detail)
        check(
            "rxray B 日志不再报 not supported in server path",
            "not supported in server path" not in blog,
            blog[-400:],
        )
        check(
            "rxray B 日志记录经 wg 出站转发",
            ("via outbound wg" in blog) or ("tunnelling request to udp:10.0.0.1:9999" in blog),
            blog[-400:],
        )
    finally:
        peer_proc.kill()
        peer_proc.wait()

    # ---- 官方对照轮（同配置，证明官方运行期转发）----
    secret2, our_pub2 = gen_key()
    peer2 = start_wg_peer(our_pub2)
    if peer2 is None:
        print("wg_go_peer 第二轮启动失败")
        return 1
    try:
        peer_proc2, go_pub2, go_port2 = peer2
        ok2, detail2, blog2 = run_case("official", OFFICIAL, secret2, go_pub2, go_port2)
        check("官方 xray 同配置 UDP 经 wireguard 出站往返（对照）", ok2, detail2)
        check(
            "官方 B 日志 dispatcher 走 wg  detour",
            "taking detour [wg]" in blog2 and "[tj-in -> wg]" in blog2,
            blog2[-600:],
        )
    finally:
        peer_proc2.kill()
        peer_proc2.wait()

    print(f"{'FAIL' if fail else 'OK'} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
