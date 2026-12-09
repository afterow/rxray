#!/usr/bin/env python3
"""DoH 的 ClientHello 必须是 Chrome（uTLS `HelloChrome_Auto`）指纹。

官方（26.11.9）`dns.servers: ["https://…"]` 走 uTLS，抓到的 hello 是：
GREASE 套件 + 16 条套件（1301/1302/1303/c02b…0035）、GREASE 扩展两条、
supported_groups 含 `X25519MLKEM768`(0x11ec)、key_share 里 GREASE 占位(1 字节)+混合份额+裸 x25519、
签名算法 12 项（含 0x0904..0x0906 的 ML-DSA 三件）。Chrome 会打乱扩展顺序，所以这里只比对
「套件顺序 / 扩展集合 / 曲线顺序 / key_share 结构」，不比扩展先后。

rxray 以前在 DoH 上发的是自研 TLS 的最小 hello（3 条套件、6 个扩展），一眼就能被识别。

# E2E_PORTS: 23231-23259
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

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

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


def free_udp(start):
    if os.environ.get("E2E_PORT_BASE"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 30):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free udp port")


def parse_hello(b):
    off = 9  # record header(5) + handshake header(4)
    off += 2 + 32  # 版本 + random
    sid_len = b[off]
    off += 1 + sid_len
    cl = struct.unpack("!H", b[off:off + 2])[0]
    off += 2
    ciphers = [struct.unpack("!H", b[off + i:off + i + 2])[0] for i in range(0, cl, 2)]
    off += cl
    off += 1 + b[off]  # 压缩方法
    ext_total = struct.unpack("!H", b[off:off + 2])[0]
    off += 2
    end = off + ext_total
    exts, groups, key_share = [], None, None
    while off < end:
        t, l = struct.unpack("!HH", b[off:off + 4])
        d = b[off + 4:off + 4 + l]
        off += 4 + l
        exts.append(t)
        if t == 10:
            n = struct.unpack("!H", d[:2])[0]
            groups = [struct.unpack("!H", d[2 + i:4 + i])[0] for i in range(0, n, 2)]
        elif t == 51:
            total = struct.unpack("!H", d[:2])[0]
            key_share = []
            o = 2
            while o + 4 <= 2 + total:
                g = struct.unpack("!H", d[o:o + 2])[0]
                kl = struct.unpack("!H", d[o + 2:o + 4])[0]
                key_share.append((g, kl))
                o += 4 + kl
    return {"ciphers": ciphers, "exts": exts, "groups": groups, "key_share": key_share}


def is_grease(v):
    return (v & 0x0f0f) == 0x0a0a and (v >> 8) == (v & 0xff)


def tls_stub(port, out):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    srv.settimeout(20)
    try:
        c, _ = srv.accept()
        c.settimeout(5)
        buf = b""
        while len(buf) < 5 or len(buf) < 5 + struct.unpack("!H", buf[3:5])[0]:
            d = c.recv(65536)
            if not d:
                break
            buf += d
        out.append(buf)
        c.close()
    except (socket.timeout, OSError):
        pass
    finally:
        srv.close()


def dns_query(port):
    q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in "a.test".split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    s.sendto(q, ("127.0.0.1", port))
    try:
        s.recvfrom(4096)
    except OSError:
        pass
    s.close()


def capture(binary, up_port):
    dn_port = free_udp(23231)
    got = []
    th = threading.Thread(target=tls_stub, args=(up_port, got), daemon=True)
    th.start()
    cfg = {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "dns": {"servers": [f"https://127.0.0.1:{up_port}/dns-query"]},
        "inbounds": [{"tag": "dns-in", "listen": "127.0.0.1", "port": dn_port,
                      "protocol": "dokodemo-door",
                      "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "dns-out", "protocol": "dns"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["dns-in"],
                               "outboundTag": "dns-out"}]},
    }
    d = tempfile.mkdtemp(prefix="doh-hello-")
    p = os.path.join(d, "c.json")
    json.dump(cfg, open(p, "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    proc = subprocess.Popen([binary, "run", "-c", p], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.8)
    for _ in range(3):
        dns_query(dn_port)
        th.join(timeout=6)
        if got:
            break
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return parse_hello(got[0]) if got else None


def main():
    ref_up = free_udp(23241)
    ref = capture(OFFICIAL, ref_up)
    mine = capture(RXRAY, free_udp(23246))
    if not ref:
        print("SKIP: 官方没抓到 ClientHello")
        sys.exit(0)
    for label, info in (("官方", ref), ("rxray", mine)):
        if info is None:
            check(f"{label}: 抓到 ClientHello", False, "没抓到")
            continue
        check(f"{label}: 16 条套件且首条是 GREASE",
              len(info["ciphers"]) == 16 and is_grease(info["ciphers"][0]),
              f"{len(info['ciphers'])} {info['ciphers'][:3]}")
        check(f"{label}: 曲线表含 X25519MLKEM768",
              bool(info["groups"]) and 0x11EC in info["groups"],
              f"{info['groups']}")
        check(f"{label}: key_share 三段（GREASE 占位 + 混合 + 裸 x25519）",
              bool(info["key_share"]) and len(info["key_share"]) == 3
              and is_grease(info["key_share"][0][0]) and info["key_share"][0][1] == 1,
              f"{info['key_share']}")
    if ref and mine:
        check("两侧套件顺序一致（去掉 GREASE 值）",
              [c for c in ref["ciphers"] if not is_grease(c)]
              == [c for c in mine["ciphers"] if not is_grease(c)],
              f"{ref['ciphers']} vs {mine['ciphers']}")
        # 桩的地址是 127.0.0.1，utls 对 IP 字面量不发 server_name（extension 0），
        # 真实 DoH 是域名时两侧都有，这里把 0 排除在比对之外。
        keep = lambda info: sorted(
            t for t in info["exts"] if not is_grease(t) and t != 0)
        check("两侧扩展集合一致（去掉 GREASE 值与 IP 场景的 SNI）",
              keep(ref) == keep(mine),
              f"{ref['exts']} vs {mine['exts']}")
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
