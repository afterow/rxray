#!/usr/bin/env python3
"""wireguard 出站端到端：真 rxray 进程 + 官方 wireguard-go 对端。

链路：SOCKS5 client -> rxray(socks inbound) -> wireguard outbound(Noise + smoltcp)
      -> 官方 wireguard-go（内存假 TUN）-> 极简 TCP 应答端

断言点：
  1. `rxray run -test` 接受该 wireguard 配置（结构校验）；
  2. SOCKS5 CONNECT 进隧道后能完成 TCP 三次握手，收到 `wg-tcp-ok`;
  3. 隧道内对端主动 FIN 后，rxray 侧读到 EOF 并正常收尾。
"""

import base64
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
GO_PEER = os.environ.get("WG_GO_PEER", os.path.join(ROOT, "bin", "wg_go_peer"))
SOCKS_PORT = 12429
WG_PEER_PORT = 12430  # rxray 侧 UDP 源端口不可控，对端靠报文学 endpoint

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


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def gen_key():
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives import serialization

    sk = x25519.X25519PrivateKey.generate()
    raw = bytearray(sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    sk2 = x25519.X25519PrivateKey.from_private_bytes(bytes(raw))
    pub = sk2.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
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


def main():
    if not os.path.exists(BIN):
        print(f"缺少 {BIN}，先 cargo build")
        return 1
    if not os.path.exists(GO_PEER):
        # 对端是 Go 小程序，缺了就在仓库内的 bin 目录现构，不依赖 /tmp 里的手工产物。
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

    secret, our_pub = gen_key()
    print(f"[1] 本端私钥生成，公钥 {our_pub[:16]}…")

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
        print("go peer 没起来")
        peer.kill()
        return 1
    go_port = int(go_port)
    threading.Thread(
        target=lambda: [print("[go]", ln.rstrip(), file=sys.stderr, flush=True) for ln in peer.stdout],
        daemon=True,
    ).start()
    print(f"[2] 官方 wireguard-go 就绪：pub {go_pub[:16]}… udp {go_port}")

    cfg = {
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
                    "address": ["10.0.0.2/32"],
                    "peers": [
                        {"publicKey": go_pub, "endpoint": f"127.0.0.1:{go_port}", "allowedIPs": ["0.0.0.0/0"]}
                    ],
                    "mtu": 1420,
                },
            }
        ],
    }
    # 配置里含每次随机生成的密钥，写到临时目录，避免把工作区里的样例改脏。
    workdir = tempfile.mkdtemp(prefix="wg-out-")
    path = os.path.join(workdir, "wireguard_outbound.json")
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)

    print("[3] 结构校验：rxray run -test")
    r = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True)
    check("config accepted", r.returncode == 0, r.stderr.strip())

    # 负例：reserved 长度非法要拒绝
    bad = json.loads(json.dumps(cfg))
    bad["outbounds"][0]["settings"]["reserved"] = "AAEC"  # 3 字节 base64 → 解码后 2 字节? 见下
    badpath = os.path.join(workdir, "wireguard_outbound_bad.json")
    bad["outbounds"][0]["settings"]["reserved"] = base64.b64encode(b"ab").decode()
    with open(badpath, "w") as f:
        json.dump(bad, f, indent=2)
    r2 = subprocess.run([BIN, "run", "-test", "-c", badpath], capture_output=True, text=True)
    check("reserved not-3-bytes rejected", r2.returncode != 0 and "reserved" in (r2.stderr + r2.stdout))

    # 正例：WARP 的 3 字节 reserved 只改握手头，结构校验应通过（真连需要 WARP 端点）。
    warp = json.loads(json.dumps(cfg))
    warp["outbounds"][0]["settings"]["reserved"] = base64.b64encode(b"\x23\x4a\xbe").decode()
    warppath = os.path.join(workdir, "wireguard_outbound_warp.json")
    with open(warppath, "w") as f:
        json.dump(warp, f, indent=2)
    r3 = subprocess.run([BIN, "run", "-test", "-c", warppath], capture_output=True, text=True)
    check("3-byte reserved accepted", r3.returncode == 0, r3.stderr.strip())

    print("[4] 启动 rxray")
    errlog = open(os.path.join(ROOT, "logs", "wireguard-outbound-rxray.log"), "w")
    proc = subprocess.Popen(
        [BIN, "run", "-c", path],
        stdout=errlog,
        stderr=errlog,
        text=True,
    )
    deadline = time.time() + 15
    up = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=1):
                up = True
                break
        except OSError:
            time.sleep(0.2)
    check("socks inbound listening", up)
    if not up:
        proc.kill()
        peer.kill()
        return 1

    print("[5] SOCKS5 CONNECT 10.0.0.1:80 走隧道")
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=20)
    s.sendall(b"\x05\x01\x00")
    rep = recv_exact(s, 2)
    check("socks method", rep == b"\x05\x00", repr(rep))
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("10.0.0.1") + struct.pack("!H", 80))
    rep = recv_exact(s, 10)
    code = rep[1] if len(rep) > 1 else 0xFF
    check("socks connect ok", code == 0, f"REP={code:#x}")

    s.settimeout(20)
    data = b""
    while True:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
        if b"wg-tcp-ok" in data:
            break
    check("tunneled TCP payload", b"wg-tcp-ok" in data, repr(data[:80]))

    # 读到 EOF 才算 FIN 收尾正确
    s.settimeout(5)
    tail = b""
    while True:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            tail = b"<timeout>"
            break
        if not chunk:
            break
        tail += chunk
    check("tunnel EOF after FIN", tail == b"", repr(tail[:40]))

    s.close()

    print("[6] SOCKS5 UDP ASSOCIATE -> 隧道内 10.0.0.1:9999 回显")
    tcp = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=10)
    tcp.sendall(b"\x05\x01\x00")
    if recv_exact(tcp, 2) != b"\x05\x00":
        check("udp associate method", False)
    else:
        tcp.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
        rep = recv_exact(tcp, 10)
        print("    associate reply:", rep.hex(), flush=True)
        relay = (rep[4:8], struct.unpack("!H", rep[8:10])[0])
        if relay[0] == b"\x00\x00\x00\x00":
            relay = (socket.inet_aton("127.0.0.1"), relay[1])
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(10)
        framed = b"\x00\x00\x00\x01" + socket.inet_aton("10.0.0.1") + struct.pack("!H", 9999) + b"wg-udp-ok"
        u.sendto(framed, (socket.inet_ntoa(relay[0]), relay[1]))
        got = b""
        try:
            while True:
                resp, _ = u.recvfrom(4096)
                body = resp[4 + 4 + 2 :] if resp[3] == 1 else b""
                got = body
                if b"wg-udp-ok" in body:
                    break
        except socket.timeout:
            pass
        check("tunneled UDP echo", b"wg-udp-ok" in got, repr(got[:40]))
        u.close()
    tcp.close()

    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    errlog.close()
    err = open(os.path.join(ROOT, "logs", "wireguard-outbound-rxray.log")).read()
    peer.kill()

    err = (err or "")
    if os.environ.get("RXRAY_VERBOSE"):
        print("---- rxray stderr ----")
        print(err[-3000:])
    check("no panic in rxray", "panicked" not in err, err[-200:])

    print(f"\n结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
