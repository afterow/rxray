#!/usr/bin/env python3
# E2E_PORTS: 26601-26609
"""wireguard 出站的 IPv6 内层：真 rxray 进程 + 官方 wireguard-go 对端（`-v6`）。

`wireguard_outbound.py` 只跑 IPv4 内层（`10.0.0.2/32` → `10.0.0.1`），而
`src/proto/wireguard_out.rs` 是**独立于 wireguard 入站**的另一份三层栈接线，
它的 v6 分支（`address: fd00::2/128`、`allowedIPs: ::/0`）此前零覆盖。

断言点：
  1. `rxray run -test` 接受 v6 内层地址的 wireguard 出站；
  2. SOCKS5 CONNECT `[fd00::1]:80` 进隧道能收到 `wg-tcp-ok` 并正常读到 EOF；
  3. SOCKS5 UDP ASSOCIATE 打 `[fd00::1]:9999` 能拿到原样回显
     （IPv6 的 UDP 校验和强制，对端算错/留 0 会被 smoltcp 丢掉）；
  4. 同一份配置喂官方 xray，结论与 rxray 一致（parity）。
"""
import base64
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
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
GO_PEER = os.environ.get("WG_GO_PEER", os.path.join(ROOT, "bin", "wg_go_peer"))
SOCKS_PORT = 26601
TCP_TARGET = ("fd00::1", 80)
UDP_TARGET = ("fd00::1", 9999)

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


def gen_key():
    """返回 (私钥 hex, 公钥 hex)：与 `wireguard_outbound.py` 同一套口径。"""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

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


def wait_line(proc, prefix, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            return None
        if line.startswith(prefix):
            return line[len(prefix):].strip()
    return None


def start_peer(our_pub, log_path):
    """起官方 wireguard-go 对端（v6 内层）。返回 (proc, port, peer 公钥)。"""
    peer = subprocess.Popen(
        [GO_PEER, f"-peer={our_pub}", "-addr=127.0.0.1:9", "-port=0", "-v6", "-v"],
        stdout=subprocess.PIPE,
        stderr=open(log_path, "w"),
        text=True,
        bufsize=1,
    )
    go_pub = wait_line(peer, "PUB ")
    go_port = wait_line(peer, "READY ")
    if not go_pub or not go_port:
        peer.kill()
        return None, None, None
    threading.Thread(
        target=lambda: [None for _ in iter(peer.stdout.readline, "")],
        daemon=True,
    ).start()
    return peer, int(go_port), go_pub


def build_cfg(secret, go_pub, go_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        "outbounds": [
            {
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": secret,
                    "address": ["fd00::2/128"],
                    "peers": [
                        {
                            "publicKey": go_pub,
                            "endpoint": f"127.0.0.1:{go_port}",
                            "allowedIPs": ["::/0"],
                        }
                    ],
                    "mtu": 1420,
                },
            }
        ],
    }


def socks_connect_v6(host, port):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=20)
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        s.close()
        return None
    s.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port))
    rep = recv_exact(s, 4)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    # 吃完整条绑定地址，避免后续数据被地址字节污染
    atyp = rep[3]
    if atyp == 1:
        recv_exact(s, 4 + 2)
    elif atyp == 4:
        recv_exact(s, 16 + 2)
    else:
        n = recv_exact(s, 1)
        recv_exact(s, (n[0] if n else 0) + 2)
    return s


def tcp_roundtrip():
    """返回 (收到 wg-tcp-ok, 读到 EOF)。"""
    s = socks_connect_v6(*TCP_TARGET)
    if s is None:
        return False, False
    s.settimeout(20)
    data = b""
    while b"wg-tcp-ok" not in data:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    eof = False
    if b"wg-tcp-ok" in data:
        s.settimeout(5)
        try:
            eof = s.recv(4096) == b""
        except socket.timeout:
            eof = False
    s.close()
    return b"wg-tcp-ok" in data, eof


def udp_roundtrip():
    """SOCKS5 UDP ASSOCIATE，往隧道内 `[fd00::1]:9999` 发一个报文，返回收到的回显。"""
    tcp = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=10)
    tcp.sendall(b"\x05\x01\x00")
    if recv_exact(tcp, 2) != b"\x05\x00":
        tcp.close()
        return b""
    tcp.sendall(b"\x05\x03\x00\x04" + socket.inet_pton(socket.AF_INET6, "::") + struct.pack("!H", 0))
    rep = recv_exact(tcp, 4)
    if len(rep) < 4:
        tcp.close()
        return b""
    host = rep[3]
    if host == 1:
        relay = socket.inet_ntop(socket.AF_INET, recv_exact(tcp, 4))
    elif host == 4:
        relay = socket.inet_ntop(socket.AF_INET6, recv_exact(tcp, 16))
    else:
        n = recv_exact(tcp, 1)[0]
        relay = recv_exact(tcp, n).decode()
    rport = struct.unpack("!H", recv_exact(tcp, 2))[0]
    if relay in ("0.0.0.0", "::"):
        relay = "127.0.0.1"

    fam = socket.AF_INET6 if ":" in relay else socket.AF_INET
    u = socket.socket(fam, socket.SOCK_DGRAM)
    u.settimeout(10)
    framed = (
        b"\x00\x00\x00\x04"
        + socket.inet_pton(socket.AF_INET6, UDP_TARGET[0])
        + struct.pack("!H", UDP_TARGET[1])
        + b"wg-udp-v6-ok"
    )
    u.sendto(framed, (relay, rport))
    got = b""
    try:
        while True:
            resp, _ = u.recvfrom(4096)
            if len(resp) < 4:
                continue
            # 回填头长度按地址族算：v6 是 1+16+2
            hdr = 4 + (16 if resp[3] == 4 else 4) + 2
            body = resp[hdr:]
            got = body
            if b"wg-udp-v6-ok" in body:
                break
    except socket.timeout:
        pass
    u.close()
    tcp.close()
    return got


def run_side(label, binary, cfg_path, log_path):
    """起一个被测进程，跑 TCP + UDP 两条断言。返回 (tcp_ok, eof_ok, udp_ok)。"""
    errlog = open(log_path, "w")
    proc = subprocess.Popen([binary, "run", "-c", cfg_path], stdout=errlog, stderr=errlog, text=True)
    deadline = time.time() + 15
    up = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=1):
                up = True
                break
        except OSError:
            time.sleep(0.2)
    if not up:
        proc.kill()
        proc.wait()
        errlog.close()
        return False, False, False
    tcp_ok, eof_ok = tcp_roundtrip()
    udp_got = udp_roundtrip()
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    errlog.close()
    log = open(log_path, errors="replace").read()
    check(f"{label} 无 panic", "panicked" not in log, log[-200:])
    return tcp_ok, eof_ok, b"wg-udp-v6-ok" in udp_got


def main():
    if not os.path.exists(BIN):
        print(f"缺少 {BIN}，先 cargo build --profile dev")
        return 1
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方参照：{OFFICIAL}（可用 XRAY_OFFICIAL_BIN 指定）")
        return 1
    if not os.path.exists(GO_PEER):
        print(f"[0] 构建 wireguard-go 对端 -> {GO_PEER}")
        os.makedirs(os.path.dirname(GO_PEER), exist_ok=True)
        r = subprocess.run(
            ["go", "build", "-o", GO_PEER, "."],
            cwd=os.path.join(ROOT, "wg_interop"),
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            print(f"go build 失败：{r.stderr.strip()}")
            return 1

    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="wg-out-v6-")

    secret, our_pub = gen_key()
    peer, go_port, go_pub = start_peer(our_pub, os.path.join(ROOT, "logs", "wireguard-outbound-v6-peer.log"))
    if peer is None:
        print("wireguard-go 对端起不来")
        return 1
    cfg = build_cfg(secret, go_pub, go_port)
    cfg_path = os.path.join(workdir, "wg_v6.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f, indent=2)

    print("[1] 结构校验：rxray run -test")
    r = subprocess.run([BIN, "run", "-test", "-c", cfg_path], capture_output=True, text=True)
    check("v6 内层地址的 wireguard 出站被接受", r.returncode == 0, (r.stdout + r.stderr).strip()[-200:])

    print("[2] rxray：v6 内层 TCP + UDP")
    rt_tcp, rt_eof, rt_udp = run_side("rxray", BIN, cfg_path, os.path.join(ROOT, "logs", "wireguard-outbound-v6-rxray.log"))
    check("rxray 隧道内 TCP 收到 wg-tcp-ok", rt_tcp)
    check("rxray 读到 EOF（对端 FIN 收尾）", rt_eof)
    check("rxray 隧道内 UDP 原样回显", rt_udp)

    print("[3] 官方 xray 跑同一份配置做 parity")
    off_tcp, off_eof, off_udp = run_side("official", OFFICIAL, cfg_path, os.path.join(ROOT, "logs", "wireguard-outbound-v6-official.log"))
    # 先钉住参照物本身通（两边同时失败也会「一致」，不能只比相等）
    check("官方隧道内 TCP 收到 wg-tcp-ok", off_tcp)
    check("官方隧道内 UDP 原样回显", off_udp)
    check("官方与 rxray 的 TCP 结论一致", off_tcp == rt_tcp, f"official={off_tcp} rxray={rt_tcp}")
    check("官方与 rxray 的 FIN 收尾一致", off_eof == rt_eof, f"official={off_eof} rxray={rt_eof}")
    check("官方与 rxray 的 UDP 结论一致", off_udp == rt_udp, f"official={off_udp} rxray={rt_udp}")

    peer.kill()
    peer.wait()

    print(f"\n结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
