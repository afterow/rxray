#!/usr/bin/env python3
"""服务端入站 `curvePreferences` 协商（自研 tls13_server 握手）。

客户端出站侧的 `outbound_tls_curve_preferences_e2e.py` 是「裸对端记录 rxray 发出的
ClientHello」；本用例反向：起一个 rxray **vless+tls 入站**，用裸 socket 手写
TLS1.3 ClientHello（ext 10 supported_groups + ext 51 key_share），读回 ServerHello
的 ext 51，核对服务端按 `tlsSettings.curvePreferences` 选出的组：

  1. 服务端 `["curvep256"]`，客户端只给 P-256 份额        → ServerHello 选 0x0017；
  2. 服务端 `["x25519"]`，客户端只给 X25519 份额         → ServerHello 选 0x001d；
  3. 服务端 `["curvep256","x25519"]`，客户端给两份份额    → 服务端偏好 P-256，选 0x0017；
  4. 服务端 `["curvep256"]`，客户端只给 X25519（无交集）  → 服务端不回 ServerHello，直接关连接；
  5. 服务端 `["curvep384"]`，客户端给合法 P-384 份额      → ServerHello 选 0x0018；
  6. 服务端 `["secp256r1mlkem768"]`，客户端给合法混合份额  → ServerHello 选 0x001eb；
  7. 服务端 `["secp384r1mlkem1024"]`，客户端给合法混合份额 → ServerHello 选 0x001ed；
  8. 服务端 `["curvep521"]`，客户端给合法 P-521 份额      → ServerHello 选 0x0019。

只验证到 ServerHello 选组：客户端收到后即关闭，不完成 Finished/应用数据，因此不依赖
官方二进制或 curl，并行稳定。注意服务端在发 ServerHello 前就会对客户端份额做 ECDH
校验（ring agree_ephemeral），非法曲线点会被拒、不回 ServerHello，故 P-256/P-384 份额
必须是合法曲线点（这里用生成元/合法公钥常量，客户端无需持有对应私钥）；真正的 ECDH
运行时互通另由本机对官方 26.11.9 服务端的人工数据通路验证覆盖（见 docs/未完成项.md 第十二节）。

# E2E_PORTS: 20151-20158
"""
import json
import os
import socket
import subprocess
import sys
import tempfile

from _wait import wait_tcp_listen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _ext(etype, body):
    return etype.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def build_client_hello(groups, shares):
    """groups: [int] supported_groups；shares: [(group, bytes)] key_share 项。"""
    # ClientHello body（handshake 头之后）。
    body = b"\x03\x03" + b"\x42" * 32          # client_version + random
    body += bytes([32]) + b"\x00" * 32          # session_id 必须 32 字节（服务端强校验）
    cs = b"\x13\x01\x13\x02\x13\x03"           # TLS1.3 套件
    body += len(cs).to_bytes(2, "big") + cs
    body += b"\x01\x00"                        # compression_methods: null
    # 扩展。
    exts = b""
    # supported_versions(43)：1 字节列表长度 + TLS1.3(0x0304)。
    exts += _ext(43, b"\x02\x03\x04")
    # supported_groups(10)：2 字节列表长度 + 组 ID。
    sg = b"".join(g.to_bytes(2, "big") for g in groups)
    exts += _ext(10, len(sg).to_bytes(2, "big") + sg)
    # key_share(51)：2 字节客户端份额总长度 + 每项（group + len + data）。
    items = b"".join(
        g.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data for g, data in shares
    )
    exts += _ext(51, len(items).to_bytes(2, "big") + items)
    body += len(exts).to_bytes(2, "big") + exts
    # handshake 消息 + TLS record。
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def parse_server_hello_group(data):
    """从首个 TLS record 解 ServerHello 的 selected_group；非 ServerHello/无 ext51 返回 None。"""
    if len(data) < 5 or data[0] != 0x16:
        return None
    rec_len = int.from_bytes(data[3:5], "big")
    hs = data[5:5 + rec_len]
    if len(hs) < 4 or hs[0] != 0x02:  # handshake type = ServerHello
        return None
    p = 4 + 2 + 32                    # handshake 头 + server_version + random
    sid_len = hs[p]
    p += 1 + sid_len
    p += 2                            # cipher_suite
    p += 1                            # compression_method
    ext_total = int.from_bytes(hs[p:p + 2], "big")
    p += 2
    end = p + ext_total
    while p + 4 <= end:
        etype = int.from_bytes(hs[p:p + 2], "big")
        elen = int.from_bytes(hs[p + 2:p + 4], "big")
        body = hs[p + 4:p + 4 + elen]
        p += 4 + elen
        if etype == 51 and len(body) >= 4:
            # 服务端 key_share：selected_group(2) + share_len(2) + share。
            return int.from_bytes(body[0:2], "big")
    return None


def query_server(port, groups, shares, timeout=5.0):
    """发 ClientHello 并读回首个 record；被拒/超时返回 b""。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(build_client_hello(groups, shares))
        data = b""
        while len(data) < 200:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if len(data) >= 5 and data[0] == 0x16:
                rec_len = int.from_bytes(data[3:5], "big")
                if len(data) >= 5 + rec_len:
                    break
        return data
    finally:
        s.close()


def run_case(curves, client_groups, client_shares, want_group, expect_hello):
    port = free_port()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "protocol": "vless", "listen": "127.0.0.1", "port": port,
            "settings": {"clients": [{"id": "11111111-1111-1111-1111-111111111111"}],
                         "decryption": "none"},
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificateFile": CERT, "keyFile": KEY}],
                    "curvePreferences": curves,
                },
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {}}],
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    proc = subprocess.Popen([RXRAY, "run", "-c", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_tcp_listen(port, timeout=20.0):
            check(f"{curves} rxray 入站监听", False, "inbound not listening")
            return
        data = query_server(port, client_groups, client_shares)
        got = parse_server_hello_group(data)
        if expect_hello:
            check(f"{curves} 选中组=0x{want_group:04x}", got == want_group,
                  f"got={None if got is None else hex(got)} raw={data[:16].hex()}")
        else:
            check(f"{curves} 无交集时不回 ServerHello", got is None,
                  f"got={None if got is None else hex(got)} raw={data[:16].hex()}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def main():
    if not os.path.exists(RXRAY):
        print(f"  FAIL 找不到 rxray 二进制: {RXRAY}")
        return 1
    if not (os.path.exists(CERT) and os.path.exists(KEY)):
        print(f"  FAIL 找不到测试证书: {CERT} / {KEY}")
        return 1
    # P-256 生成元 G 的未压缩点（合法曲线点）。服务端在 ServerHello 前就要做 ECDH，
    # 会校验对端点，故不能用任意 65 字节占位；客户端无需持有对应私钥（收到
    # ServerHello 即关闭，不完成 Finished）。
    p256_g = bytes.fromhex(
        "04"
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    p256_share = (0x0017, p256_g)
    x25519_share = (0x001d, b"\x02" * 32)
    # P-384 合法未压缩点（openssl 生成的随机公钥，97 字节，0x04 开头）；服务端 ECDH
    # 只校验点在曲线上，不要求客户端持有对应私钥。
    p384_point = bytes.fromhex(
        "04cc63a5e5e4070bbc6b13cf1050238342ea1b9b51aa7b340a544e3161af227c"
        "4da5e5d3c74f21525a806c4dff49ccb0ddf005ae78a91486b53e73e270272f47"
        "18edcbdba6e49814299bb23b79123089b23d5ae57aae045f1a85c2e812594c4bff"
    )
    p384_share = (0x0018, p384_point)
    # SecP256r1MLKEM768（0x11eb）份额 = ML-KEM768 公钥(1184B) || P-256 未压缩点(65B)。
    # 服务端在发 ServerHello 前要做 ML-KEM 封装 + P-256 ECDH，故必须是合法密钥；
    # 用 cryptography 运行时生成（CI 经 aioquic 传递依赖 cryptography），缺包则该用例 SKIP。
    secp_share = None
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, mlkem
        from cryptography.hazmat.primitives import serialization

        _mlkem_ek = (
            mlkem.MLKEM768PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        _p256_pt = (
            ec.generate_private_key(ec.SECP256R1())
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
        assert len(_mlkem_ek) == 1184 and len(_p256_pt) == 65
        secp_share = (0x11eb, _mlkem_ek + _p256_pt)
    except Exception as exc:  # 缺 cryptography 或生成失败：跳过该用例，不影响其余用例
        print(f"  SKIP secp256r1mlkem768 用例（{type(exc).__name__}: {exc}）")
    # SecP384r1MLKEM1024（0x11ed）份额 = ML-KEM1024 公钥(1568B) || P-384 未压缩点(97B)。
    # 同样必须是合法密钥（服务端发 ServerHello 前做 ML-KEM1024 封装 + P-384 ECDH）。
    secp384_share = None
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, mlkem
        from cryptography.hazmat.primitives import serialization

        _mlkem1024_ek = (
            mlkem.MLKEM1024PrivateKey.generate()
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        _p384_pt = (
            ec.generate_private_key(ec.SECP384R1())
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
        assert len(_mlkem1024_ek) == 1568 and len(_p384_pt) == 97
        secp384_share = (0x11ed, _mlkem1024_ek + _p384_pt)
    except Exception as exc:
        print(f"  SKIP secp384r1mlkem1024 用例（{type(exc).__name__}: {exc}）")
    # P-521（0x0019）纯曲线份额 = 未压缩点 133B（0x04 + X 66B + Y 66B）。
    # 服务端在发 ServerHello 前用 p521 crate 做 ECDH 校验，必须是合法曲线点。
    p521_share = None
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization

        _p521_pt = (
            ec.generate_private_key(ec.SECP521R1())
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
        assert len(_p521_pt) == 133 and _p521_pt[0] == 0x04
        p521_share = (0x0019, _p521_pt)
    except Exception as exc:
        print(f"  SKIP curvep521 用例（{type(exc).__name__}: {exc}）")

    # 1. 服务端仅 P-256，客户端给 P-256。
    run_case(["curvep256"], [0x0017], [p256_share], 0x0017, True)
    # 2. 服务端仅 X25519，客户端给 X25519。
    run_case(["x25519"], [0x001d], [x25519_share], 0x001d, True)
    # 3. 服务端偏好 P-256 在前，客户端两份都给 → 服务端顺序优先选 P-256。
    run_case(["curvep256", "x25519"], [0x0017, 0x001d],
             [p256_share, x25519_share], 0x0017, True)
    # 4. 服务端仅 P-256，客户端只给 X25519 → 无交集，拒绝（无 ServerHello）。
    run_case(["curvep256"], [0x001d], [x25519_share], None, False)
    # 5. 服务端仅 P-384，客户端给合法 P-384 份额 → ServerHello 选 0x0018。
    run_case(["curvep384"], [0x0018], [p384_share], 0x0018, True)
    # 6. 服务端仅 secp256r1mlkem768，客户端给合法 ML-KEM+P-256 混合份额 → 选 0x11eb。
    if secp_share is not None:
        run_case(["secp256r1mlkem768"], [0x11eb], [secp_share], 0x11eb, True)
    # 7. 服务端仅 secp384r1mlkem1024，客户端给合法 ML-KEM1024+P-384 混合份额 → 选 0x11ed。
    if secp384_share is not None:
        run_case(["secp384r1mlkem1024"], [0x11ed], [secp384_share], 0x11ed, True)
    # 8. 服务端仅 curvep521，客户端给合法 P-521 点 → 选 0x0019。
    if p521_share is not None:
        run_case(["curvep521"], [0x0019], [p521_share], 0x0019, True)

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
