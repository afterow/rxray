#!/usr/bin/env python3
"""tlsSettings.certificates[].usage="AUTHORITY_ISSUE"（batch 31）。

官方把标记 AUTHORITY_ISSUE 的证书当 CA：握手时按 ClientHello 的 SNI 用
`Generate(parent, CommonName(domain), DNSNames(domain))` 现场签叶证书并缓存，
`buildChain` 控制是否把 CA 拼进证书链。rxray 此前把 CA 直接当叶证书下发。

断言：
  1. `-test` 接受 usage/buildChain；
  2. SNI 签出的叶证书能被 CA 验证通过，CN/SAN 都是 SNI；
  3. 不同 SNI 得到不同证书；同一 SNI 复用缓存；
  4. buildChain=true 时链里带 CA，false 时只有叶证书；
  5. 无 SNI 时回退配置里的原证书。
"""
# E2E_PORTS: 13541-13546
import asyncio, json, os, re, shutil, ssl, subprocess, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")
PORT_A, PORT_B, PORT_C = 13541, 13542, 13543
PORT_HY, PORT_H3, PORT_MQ = 13544, 13545, 13546

ok = fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def server_cfg(port, ca, key, build_chain):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "t", "protocol": "trojan", "listen": "127.0.0.1", "port": port,
            "settings": {"clients": [{"password": "pw"}]},
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {"certificates": [{
                    "certificateFile": ca, "keyFile": key,
                    "usage": "AUTHORITY_ISSUE", "buildChain": build_chain,
                }]},
            },
        }],
        "outbounds": [{"protocol": "freedom"}],
    }


def quic_server_cfg(port, kind, ca, key):
    cert = [{
        "certificateFile": ca, "keyFile": key,
        "usage": "AUTHORITY_ISSUE", "buildChain": kind != "xhttp",
    }]
    tls = {"alpn": ["h3"], "certificates": cert}
    if kind == "hysteria":
        inb = {
            "tag": "hy", "protocol": "hysteria", "listen": "127.0.0.1", "port": port,
            "settings": {"version": 2, "clients": [{"auth": "pw"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls", "tlsSettings": tls,
                "hysteriaSettings": {"version": 2, "auth": "pw"},
            },
        }
    elif kind == "xhttp":
        inb = {
            "tag": "h3", "protocol": "trojan", "listen": "127.0.0.1", "port": port,
            "settings": {"clients": [{"password": "pw"}]},
            "streamSettings": {
                "network": "xhttp", "security": "tls", "tlsSettings": tls,
                "xhttpSettings": {"path": "/x"},
            },
        }
    else:
        inb = {
            "tag": "mq", "protocol": "masque", "listen": "127.0.0.1", "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls", "tlsSettings": tls,
                "masqueSettings": {},
            },
        }
    return {"log": {"loglevel": "warning"}, "inbounds": [inb],
            "outbounds": [{"protocol": "freedom"}]}


async def quic_peer_certs(port, sni):
    from aioquic.asyncio import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.quic.configuration import QuicConfiguration
    cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                            server_name=sni, verify_mode=ssl.CERT_NONE)
    async with connect("127.0.0.1", port, configuration=cfg,
                       create_protocol=QuicConnectionProtocol) as p:
        await p.wait_connected()
        return p._quic.tls.peer_certificates


def quic_chain(port, sni):
    return asyncio.run(quic_peer_certs(port, sni))


def s_client(port, sni=None):
    cmd = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-showcerts"]
    if sni:
        cmd += ["-servername", sni]
    else:
        cmd += ["-noservername"]
    p = subprocess.run(cmd, input=b"", capture_output=True, timeout=20)
    return p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")


def pem_blocks(out):
    return re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)


def leaf_text(out):
    blocks = pem_blocks(out)
    if not blocks:
        return ""
    return subprocess.run(
        ["openssl", "x509", "-noout", "-text"], input=blocks[0].encode(),
        capture_output=True, timeout=10).stdout.decode()


def fingerprint(out):
    blocks = pem_blocks(out)
    if not blocks:
        return ""
    return subprocess.run(
        ["openssl", "x509", "-noout", "-fingerprint", "-sha256"], input=blocks[0].encode(),
        capture_output=True, timeout=10).stdout.decode().strip()


def verify_ok(out, ca):
    blocks = pem_blocks(out)
    if not blocks:
        return False, "no cert"
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(blocks[0] + "\n")
        leaf = f.name
    p = subprocess.run(["openssl", "verify", "-CAfile", ca, leaf],
                       capture_output=True, timeout=10)
    return p.returncode == 0, p.stdout.decode().strip() + p.stderr.decode().strip()


def main():
    if not shutil.which("openssl"):
        print("  FAIL openssl not found")
        return 1
    d = tempfile.mkdtemp(prefix="tls-issue-")
    ca, ca_key = os.path.join(d, "ca.crt"), os.path.join(d, "ca.key")
    for cmd in (
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", ca_key],
        ["openssl", "req", "-x509", "-new", "-key", ca_key, "-sha256", "-days", "365",
         "-subj", "/CN=rxray test CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", ca],
    ):
        subprocess.run(cmd, check=True, capture_output=True)
    cfg_a = write_cfg(server_cfg(PORT_A, ca, ca_key, True))
    cfg_b = write_cfg(server_cfg(PORT_B, ca, ca_key, False))
    okc = subprocess.run([BIN, "-test", "-config", cfg_a], capture_output=True)
    check("-test 接受 AUTHORITY_ISSUE/buildChain", okc.returncode == 0,
          okc.stdout.decode()[-200:] + okc.stderr.decode()[-200:])
    procs = []
    try:
        for cfg in (cfg_a, cfg_b):
            procs.append(subprocess.Popen([BIN, "-config", cfg],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(2)

        a1 = s_client(PORT_A, "a.example.com")
        good, detail = verify_ok(a1, ca)
        check("SNI 叶证书由 CA 验证通过", good, detail)
        t = leaf_text(a1)
        check("CN 等于 SNI", re.search(r"Subject:\s*CN\s*=\s*a\.example\.com", t) is not None, t[:120])
        check("SAN 含 SNI", "DNS:a.example.com" in t)

        a2 = s_client(PORT_A, "a.example.com")
        check("同一 SNI 复用缓存", fingerprint(a1) != "" and fingerprint(a1) == fingerprint(a2))

        b = s_client(PORT_A, "b.example.com")
        check("不同 SNI 签不同证书", fingerprint(a1) != fingerprint(b))
        good_b, detail_b = verify_ok(b, ca)
        check("第二个 SNI 也验证通过", good_b, detail_b)

        check("buildChain=true 链含 CA", len(pem_blocks(a1)) == 2, f"chain={len(pem_blocks(a1))}")
        nb = s_client(PORT_B, "a.example.com")
        check("buildChain=false 只发叶证书", len(pem_blocks(nb)) == 1, f"chain={len(pem_blocks(nb))}")

        plain = s_client(PORT_A, None)
        tp = leaf_text(plain)
        check("无 SNI 回退原 CA 证书", re.search(r"Subject:\s*CN\s*=\s*rxray test CA", tp) is not None, tp[:120])

        # QUIC 侧（hysteria / xhttp h3 / masque h3）走 rustls resolver，同样按 SNI 签。
        try:
            hy_cfg = write_cfg(quic_server_cfg(PORT_HY, "hysteria", ca, ca_key))
            h3_cfg = write_cfg(quic_server_cfg(PORT_H3, "xhttp", ca, ca_key))
            mq_cfg = write_cfg(quic_server_cfg(PORT_MQ, "masque", ca, ca_key))
            for cfg in (hy_cfg, h3_cfg, mq_cfg):
                procs.append(subprocess.Popen([BIN, "-config", cfg],
                                              stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL))
            time.sleep(2)
            hy = quic_chain(PORT_HY, "a.example.com")
            check("hysteria 按 SNI 签叶证书", len(hy) == 2
                  and hy[0].subject.rfc4514_string() == "CN=a.example.com",
                  f"{len(hy)} {[c.subject.rfc4514_string() for c in hy]}")
            h3 = quic_chain(PORT_H3, "a.example.com")
            check("xhttp h3 按 SNI 签叶证书且 buildChain=false",
                  len(h3) == 1 and h3[0].subject.rfc4514_string() == "CN=a.example.com",
                  f"{len(h3)} {[c.subject.rfc4514_string() for c in h3]}")
            mq = quic_chain(PORT_MQ, "a.example.com")
            check("masque h3 按 SNI 签叶证书", len(mq) == 2
                  and mq[0].subject.rfc4514_string() == "CN=a.example.com",
                  f"{len(mq)} {[c.subject.rfc4514_string() for c in mq]}")
        except ImportError:
            check("aioquic 可用（QUIC 侧验证）", False, "aioquic not installed")
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    print(f"  {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
