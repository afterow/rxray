#!/usr/bin/env python3
"""批次 345 验收：routing 规则 `domain` / `domains` 里的 `geosite:` / `ext:` 规则。

官方 `infra/conf/router.go` 把 `domain`/`domains` 交给
`geodata.ParseDomainRules(..., Domain_Substr)`：
- `geosite:<code>[@attr]` 就是 `ext:geosite.dat:<code>[@attr]`，Build 期 `checkFile`
  校验 code，运行期 `loadSite` 按 `@` 属性过滤后逐条转成 matcher；
- 无前缀规则默认是 **Substr（子串）**，不是 `domain:` 后缀匹配；
- `domains` 非空覆盖 `domain`。

这里有嗅探（`sniffing.destOverride=["http"]` + `routeOnly`），目标始终是
127.0.0.1 的 echo，域名只来自 HTTP 首包的 Host，所以任意域名都能测。

用法：python3 testenv/route_geosite_e2e.py [binary]
端口：socks 39975、TCP echo 39976（route_source_proto 用 39971/39972，
route_geoip_e2e 用 39973/39974）。
"""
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
BIN = sys.argv[1] if len(sys.argv) > 1 else (
    os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray"))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

SOCKS = 39975
TCP_ECHO = 39976
TARGET = "127.0.0.1"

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


# ---- 构造自定义 geosite.dat（GeoSiteList → GeoSite → Domain） ----

SUBSTR, REGEX, DOMAIN, FULL = 0, 1, 2, 3


def varint(v):
    out = b""
    while v >= 0x80:
        out += bytes([(v & 0x7F) | 0x80])
        v >>= 7
    return out + bytes([v])


def fbytes(field, body):
    return varint((field << 3) | 2) + varint(len(body)) + body


def fvarint(field, value):
    return varint(field << 3) + varint(value)


def domain_msg(kind, value, attrs=()):
    out = fvarint(1, kind) + fbytes(2, value.encode())
    for a in attrs:
        out += fbytes(3, fbytes(1, a.encode()))
    return out


def site_dat():
    domains = [
        domain_msg(SUBSTR, "site.test"),
        domain_msg(FULL, "full.test", ["ads"]),
        domain_msg(DOMAIN, "domain.test", ["cn"]),
        domain_msg(REGEX, r"^re[0-9]\.test$"),
    ]
    entry = fbytes(1, b"TEST") + b"".join(fbytes(2, d) for d in domains)
    return fbytes(1, entry)


def make_asset_dir():
    """临时资产目录：软链官方两份 dat，再放自定义 `site-test.dat`。"""
    d = tempfile.mkdtemp(prefix="rxray-geosite-")
    for name in ("geosite.dat", "geoip.dat"):
        src = os.path.join(ASSET, name)
        if os.path.exists(src):
            os.symlink(src, os.path.join(d, name))
    with open(os.path.join(d, "site-test.dat"), "wb") as f:
        f.write(site_dat())
    return d


def tcp_echo(port):
    socks = []
    for fam, addr in ((socket.AF_INET, ("127.0.0.1", port)), (socket.AF_INET6, ("::1", port))):
        try:
            s = socket.socket(fam)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(addr)
            s.listen(16)
            socks.append(s)
        except OSError:
            pass

    def serve(s):
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(b"echo:" + d)
        except OSError:
            pass
        finally:
            c.close()

    for s in socks:
        threading.Thread(target=serve, args=(s,), daemon=True).start()
    return socks


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(rules):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
            "settings": {"auth": "noauth"},
            "sniffing": {"enabled": True, "destOverride": ["http"], "routeOnly": True},
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {"rules": rules},
    }


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def tcp_trial(host):
    req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET) + struct.pack("!H", TCP_ECHO))
    rep = s.recv(10)
    data = b""
    try:
        s.sendall(req)
        s.settimeout(6)
        data = s.recv(256)
    except OSError:
        data = b""
    finally:
        s.close()
    return rep[:2], data


def run(bin_path, rules, host, asset):
    p = subprocess.Popen([bin_path, "run", "-c", write_cfg(cfg(rules))],
                         env={**os.environ, "XRAY_LOCATION_ASSET": asset},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    if not wait_port(SOCKS):
        return None
    time.sleep(0.3)
    try:
        return tcp_trial(host)
    finally:
        pass


def build_error(bin_path, rules, asset):
    path = write_cfg(cfg(rules))
    p = subprocess.run([bin_path, "run", "-test", "-c", path],
                       env={**os.environ, "XRAY_LOCATION_ASSET": asset},
                       capture_output=True, text=True, timeout=30)
    out = (p.stdout + p.stderr).strip()
    line = out.splitlines()[-1] if out else ""
    line = re.sub(r"/tmp/tmp[0-9a-z_]+\.json", "<cfg>", line)
    # 自定义 dat 的临时目录名每次都变，先抹平。
    return p.returncode, re.sub(r"/tmp/rxray-geosite-[0-9a-z_]+", "<asset>", line)


# (名字, 规则, 目的域名, 期望命中 block)
CASES = [
    ("geosite-private-substr", [{"type": "field", "domain": ["geosite:PRIVATE"], "outboundTag": "block"}],
     "localhost", True),
    ("geosite-private-substr2", [{"type": "field", "domain": ["geosite:PRIVATE"], "outboundTag": "block"}],
     "x.kis.v2.scr.kaspersky-labs.com", True),
    ("geosite-private-regex", [{"type": "field", "domain": ["geosite:PRIVATE"], "outboundTag": "block"}],
     "abc", True),
    ("geosite-private-miss", [{"type": "field", "domain": ["geosite:PRIVATE"], "outboundTag": "block"}],
     "abcdefgh.com", False),
    ("geosite-cn-miss", [{"type": "field", "domain": ["geosite:cn"], "outboundTag": "block"}],
     "abcdefgh.com", False),
    ("ext-custom-substr", [{"type": "field", "domain": ["ext:site-test.dat:TEST"], "outboundTag": "block"}],
     "a.site.test", True),
    ("ext-custom-regex", [{"type": "field", "domain": ["ext:site-test.dat:TEST"], "outboundTag": "block"}],
     "re7.test", True),
    ("ext-custom-attr-miss", [{"type": "field", "domain": ["ext:site-test.dat:TEST@ads"], "outboundTag": "block"}],
     "a.site.test", False),
    ("ext-custom-attr-hit", [{"type": "field", "domain": ["ext:site-test.dat:TEST@ads"], "outboundTag": "block"}],
     "full.test", True),
    ("ext-site-dat-domain", [{"type": "field", "domain": ["ext-site:site-test.dat:TEST@cn"], "outboundTag": "block"}],
     "x.domain.test", True),
    ("plain-default-is-substr", [{"type": "field", "domain": ["ample.co"], "outboundTag": "block"}],
     "example.com", True),
    ("plain-default-substr-miss", [{"type": "field", "domain": ["ample.co"], "outboundTag": "block"}],
     "nomatch.test", False),
    ("domains-overrides-domain", [{"type": "field", "domain": ["full:nomatch.test"],
                                   "domains": ["geosite:PRIVATE"], "outboundTag": "block"}],
     "localhost", True),
]

REJECTS = [
    ("geosite-bad-code", [{"type": "field", "domain": ["geosite:zz"], "outboundTag": "direct"}],
     "infra/conf: failed to build routing configuration > infra/conf: invalid field rule > "
     "common/geodata: illegal domain rule: geosite:zz > "
     "common/geodata: failed to check code ZZ from geosite.dat > EOF"),
    ("geosite-empty-code", [{"type": "field", "domain": ["geosite:"], "outboundTag": "direct"}],
     "common/geodata: illegal domain rule: geosite: > common/geodata: empty code"),
    ("geosite-empty-attr", [{"type": "field", "domains": ["geosite:cn@"], "outboundTag": "direct"}],
     "common/geodata: illegal domain rule: geosite:cn@ > common/geodata: empty attr"),
    ("geosite-double-attr", [{"type": "field", "domain": ["geosite:cn@@ads"], "outboundTag": "direct"}],
     "common/geodata: illegal domain rule: geosite:cn@@ads > common/geodata: empty attr"),
    ("ext-bad-code", [{"type": "field", "domain": ["ext:site-test.dat:ZZ"], "outboundTag": "direct"}],
     "common/geodata: illegal domain rule: ext:site-test.dat:ZZ > "
     "common/geodata: failed to check code ZZ from site-test.dat > EOF"),
    ("ext-missing-file", [{"type": "field", "domain": ["ext:nosuch.dat:CN"], "outboundTag": "direct"}],
     "common/geodata: illegal domain rule: ext:nosuch.dat:CN > "
     "common/geodata: failed to open nosuch.dat > stat "),
    ("dotless-with-dot", [{"type": "field", "domain": ["dotless:a.b"], "outboundTag": "direct"}],
     "common/geodata: illegal domain rule: dotless:a.b > "
     "common/geodata: substr in dotless rule should not contain a dot"),
]


def main():
    asset = make_asset_dir()
    echo = tcp_echo(TCP_ECHO)
    try:
        print(f"== rxray: {BIN}")
        for name, rules, host, expect_hit in CASES:
            print(f"== {name} ==")
            got = {}
            for bin_path, tag in ((BIN, "rxray"), (OFFICIAL, "official")):
                if tag == "official" and not os.path.exists(OFFICIAL):
                    continue
                r = run(bin_path, rules, host, asset)
                if r is None:
                    got[tag] = None
                    check(f"[{name}] {tag} socks 起监听", False)
                    continue
                rep, data = r
                hit = not data.startswith(b"echo:")
                got[tag] = hit
                check(f"[{name}] {tag} {'命中 block' if expect_hit else '走 direct'}",
                      hit == expect_hit, f"rep={rep.hex()} data={data[:32]!r}")
                killall()
                time.sleep(0.2)
            if len(got) == 2:
                check(f"[{name}] 两端一致", got["rxray"] == got["official"], str(got))

        for name, rules, expect in REJECTS:
            print(f"== {name} ==")
            outs = {}
            for bin_path, tag in ((BIN, "rxray"), (OFFICIAL, "official")):
                if tag == "official" and not os.path.exists(OFFICIAL):
                    continue
                rc, line = build_error(bin_path, rules, asset)
                outs[tag] = (rc, line)
                check(f"[{name}] {tag} rc=23", rc == 23, f"rc={rc}")
                check(f"[{name}] {tag} 文案", expect in line, line[:200])
            if len(outs) == 2:
                check(f"[{name}] 两端逐字一致", outs["rxray"] == outs["official"], str(outs))
    finally:
        killall()
        for s in echo:
            try:
                s.close()
            except OSError:
                pass
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
