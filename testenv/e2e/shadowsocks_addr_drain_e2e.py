#!/usr/bin/env python3
"""批次 410：shadowsocks 首包地址解析失败的 drain 分支。

官方 `proxy/shadowsocks/protocol.go:115-127`：
- 地址截断 → `proxy/shadowsocks: failed to read address > unexpected EOF`
- 未知地址类型 → `proxy/shadowsocks: failed to read address > common/protocol: unknown address type: <n>`
两条都先 drain 剩余字节，connection ends 行带 `failed to create request from: <peer> >` 外层，
rejected 行是纯错误链。

rxray 原来这两类错误只有 stderr 的 `rxray: shadowsocks header: <e>`。

# E2E_PORTS: 20801-20819
"""
import hashlib
import hmac
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
PW = b"test-pass"
METHOD = "aes-256-gcm"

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


def free_port(start):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not ready")


def evp(pw, klen=32):
    out, prev = b"", b""
    while len(out) < klen:
        prev = hashlib.md5(prev + pw).digest()
        out += prev
    return out[:klen]


def subkey(master, salt, klen=32):
    prk = hmac.new(salt, master, hashlib.sha1).digest()
    out, prev, c = b"", b"", 1
    while len(out) < klen:
        prev = hmac.new(prk, prev + b"ss-subkey" + bytes([c]), hashlib.sha1).digest()
        out += prev
        c += 1
    return out[:klen]


def sealed_stream(addr_payload):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(32)
    g = AESGCM(subkey(evp(PW), salt))
    f0 = g.encrypt((0).to_bytes(12, "little"), len(addr_payload).to_bytes(2, "big"), None)
    f1 = g.encrypt((1).to_bytes(12, "little"), addr_payload, None)
    return salt + f0 + f1


def run(binary, payload, tag):
    port = free_port(20801)
    cfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": port,
                         "protocol": "shadowsocks",
                         "settings": {"method": METHOD, "password": PW.decode()}}],
           "outbounds": [{"tag": "f", "protocol": "freedom"}]}
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    held = None
    try:
        wait_port(port)
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
        s.sendall(sealed_stream(payload))
        s.settimeout(1.5)
        t0 = time.time()
        try:
            s.recv(64)
            held = False
        except socket.timeout:
            held = time.time() - t0 >= 1.4
        except OSError:
            held = False
        s.close()
        time.sleep(1.6)
    finally:
        p.terminate()
        try:
            out = p.communicate(timeout=8)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
    lines = [l.strip() for l in out.splitlines()]
    ends = [l for l in lines if "connection ends" in l and "shadowsocks" in l]
    rejected = [l for l in lines if "rejected" in l and "drain" in l]
    print(f"--- {tag}")
    for l in ends + rejected:
        print("   ", l)
    return held, ends, rejected


def norm(line):
    return re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:<port>", line)


CASES = [
    ("trunc", b"\x01\x7f", "proxy/shadowsocks: failed to read address > unexpected EOF"),
    ("badtype", b"\x09\x7f\x00\x00\x01\x00\x50",
     "proxy/shadowsocks: failed to read address > common/protocol: unknown address type: 9"),
]


def main():
    for name, payload, inner in CASES:
        want = ("common/drain: common/drain: unable to drain connection > EOF > " + inner)
        o_held, o_ends, o_rej = run(OFFICIAL, payload, f"official {name}")
        r_held, r_ends, r_rej = run(RXRAY, payload, f"rxray {name}")
        check(f"{name}: 官方 drain 期间保持连接", o_held is True)
        check(f"{name}: rxray drain 期间保持连接", r_held is True)
        check(f"{name}: 官方 rejected 行逐字", any(norm(l).endswith(want) for l in o_rej), o_rej)
        check(f"{name}: rxray rejected 行逐字", any(norm(l).endswith(want) for l in r_rej), r_rej)
        want_end = ("app/proxyman/inbound: connection ends > proxy/shadowsocks: "
                    f"failed to create request from: 127.0.0.1:<port> > {want}")
        check(f"{name}: 官方 ends 行逐字", any(norm(l).endswith(want_end) for l in o_ends), o_ends)
        check(f"{name}: rxray ends 行逐字", any(norm(l).endswith(want_end) for l in r_ends), r_ends)
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
