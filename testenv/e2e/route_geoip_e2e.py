#!/usr/bin/env python3
"""批次 344 验收：routing 规则 `ip` / `sourceIP` 里的 `geoip:` / `ext:` 规则。

官方 `infra/conf/routing.go` 把 `ip`/`sourceIP` 交给 `geodata.ParseIPRules`：
`geoip:<code>` 就是 `ext:geoip.dat:<code>`，Build 期 `checkFile` 校验 code，
运行期 `IPMatcher.Match` 用 dat 里的 CIDR（`!` 与条目 `reverse_match` 异或反向）。

用法：python3 testenv/route_geoip_e2e.py [binary]
端口：socks 39973、TCP echo 39974（`route_source_proto` 用 39971/39972）。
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
BIN = sys.argv[1] if len(sys.argv) > 1 else (os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray"))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

SOCKS = 39973
TCP_ECHO = 39974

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


def tcp_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)

    def loop():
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

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(rules):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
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


def tcp_trial(port, payload):
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", port))
    rep = s.recv(10)
    data = b""
    try:
        s.sendall(payload)
        s.settimeout(6)
        data = s.recv(256)
    except OSError:
        data = b""
    finally:
        s.close()
    return rep[:2], data


def run(bin_path, rules):
    p = subprocess.Popen([bin_path, "run", "-c", write_cfg(cfg(rules))],
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    if not wait_port(SOCKS):
        return None
    time.sleep(0.3)
    try:
        return tcp_trial(TCP_ECHO, b"ping")
    finally:
        pass


def build_error(bin_path, rules):
    path = write_cfg(cfg(rules))
    p = subprocess.run([bin_path, "run", "-test", "-c", path],
                       env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                       capture_output=True, text=True, timeout=30)
    out = (p.stdout + p.stderr).strip()
    line = out.splitlines()[-1] if out else ""
    # 临时配置文件名每次都不同，比较前把路径抹平。
    return p.returncode, re.sub(r"/tmp/tmp[0-9a-z_]+\.json", "<cfg>", line)


# 每条规则：命中 block（无回声）或命中 direct（有回声）。
CASES = [
    ("geoip-private-block", [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}], True),
    ("geoip-private-reverse", [{"type": "field", "ip": ["!geoip:private"], "outboundTag": "block"}], False),
    ("geoip-cn-miss", [{"type": "field", "ip": ["geoip:cn"], "outboundTag": "block"}], False),
    ("ext-geoip-private", [{"type": "field", "ip": ["ext:geoip.dat:private"], "outboundTag": "block"}], True),
    ("source-geoip-private", [{"type": "field", "sourceIP": ["geoip:private"], "outboundTag": "block"}], True),
    ("source-geoip-reverse", [{"type": "field", "sourceIP": ["!geoip:private"], "outboundTag": "block"}], False),
    ("cidr-reverse", [{"type": "field", "ip": ["!127.0.0.1/32"], "outboundTag": "block"}], False),
    ("cidr-miss-then-geoip", [
        {"type": "field", "ip": ["10.0.0.0/8"], "outboundTag": "block"},
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
    ], True),
]

REJECTS = [
    ("geoip-bad-code", [{"type": "field", "ip": ["geoip:zz"], "outboundTag": "direct"}],
     "infra/conf: failed to build routing configuration > infra/conf: invalid field rule > "
     "common/geodata: illegal ip rule: geoip:zz > common/geodata: failed to check code ZZ from geoip.dat > EOF"),
    ("source-geoip-bad-code", [{"type": "field", "sourceIP": ["geoip:zz"], "outboundTag": "direct"}],
     "common/geodata: illegal ip rule: geoip:zz > common/geodata: failed to check code ZZ from geoip.dat > EOF"),
    ("geoip-empty-code", [{"type": "field", "ip": ["geoip:"], "outboundTag": "direct"}],
     "common/geodata: illegal ip rule: geoip: > common/geodata: empty code"),
    ("ext-bad-code", [{"type": "field", "ip": ["ext:geoip.dat:zz"], "outboundTag": "direct"}],
     "common/geodata: illegal ip rule: ext:geoip.dat:zz > common/geodata: failed to check code ZZ from geoip.dat > EOF"),
    ("cidr-prefix-exceed", [{"type": "field", "ip": ["1.2.3.4/33"], "outboundTag": "direct"}],
     "common/geodata: illegal ip rule: 1.2.3.4/33 > common/geodata: CIDR prefix length 33 exceeds max 32"),
]


def main():
    echo = tcp_echo(TCP_ECHO)
    try:
        print(f"== rxray: {BIN}")
        for name, rules, expect_hit in CASES:
            print(f"== {name} ==")
            got = {}
            for bin_path, tag in ((BIN, "rxray"), (OFFICIAL, "official")):
                if tag == "official" and not os.path.exists(OFFICIAL):
                    continue
                r = run(bin_path, rules)
                if r is None:
                    got[tag] = None
                    check(f"[{name}] {tag} socks 起监听", False)
                    continue
                rep, data = r
                hit = bool(data.startswith(b"echo:"))
                got[tag] = hit
                check(f"[{name}] {tag} {'命中 block' if expect_hit else '走 direct'}", hit == (not expect_hit),
                      f"rep={rep.hex()} data={data[:24]!r}")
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
                rc, line = build_error(bin_path, rules)
                outs[tag] = (rc, line)
                check(f"[{name}] {tag} rc=23", rc == 23, f"rc={rc}")
                check(f"[{name}] {tag} 文案", expect in line, line[:160])
            if len(outs) == 2:
                check(f"[{name}] 两端逐字一致", outs["rxray"] == outs["official"], str(outs))
    finally:
        killall()
        try:
            echo.close()
        except OSError:
            pass
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
