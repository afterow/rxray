#!/usr/bin/env python3
"""批次 346 验收：routing 规则 `localIP` / `localPort`。

官方 `infra/conf/router.go` 把 `localIP` 交给 `geodata.ParseIPRules`、
`localPort` 交给 `PortList.Build()`，运行期按 `routing.Context.GetLocalIPs()` /
`GetLocalPort()`（即入站连接本地侧的地址与端口）匹配。

用法：python3 testenv/route_local_e2e.py [binary]
端口：socks 12687、TCP echo 12688。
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

SOCKS = 12687
TCP_ECHO = 12688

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


def tcp_trial():
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", TCP_ECHO))
    rep = s.recv(10)
    data = b""
    try:
        s.sendall(b"ping")
        s.settimeout(6)
        data = s.recv(64)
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
    return tcp_trial()


def build_error(bin_path, rules):
    path = write_cfg(cfg(rules))
    p = subprocess.run([bin_path, "run", "-test", "-c", path],
                       env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                       capture_output=True, text=True, timeout=30)
    out = (p.stdout + p.stderr).strip()
    line = out.splitlines()[-1] if out else ""
    return p.returncode, re.sub(r"/tmp/tmp[0-9a-z_]+\.json", "<cfg>", line)


# (名字, 规则, 期望命中 block)
CASES = [
    ("localip-loopback", [{"type": "field", "localIP": ["127.0.0.1/32"], "outboundTag": "block"}], True),
    ("localip-miss", [{"type": "field", "localIP": ["10.0.0.0/8"], "outboundTag": "block"}], False),
    ("localip-reverse", [{"type": "field", "localIP": ["!127.0.0.1/32"], "outboundTag": "block"}], False),
    ("localip-geoip", [{"type": "field", "localIP": ["geoip:private"], "outboundTag": "block"}], True),
    ("localport-hit", [{"type": "field", "localPort": SOCKS, "outboundTag": "block"}], True),
    ("localport-range-hit", [{"type": "field", "localPort": f"{SOCKS}-{SOCKS + 5}", "outboundTag": "block"}], True),
    ("localport-miss", [{"type": "field", "localPort": "1-1000", "outboundTag": "block"}], False),
    ("localip-and-localport", [{"type": "field", "localIP": ["127.0.0.1/32"],
                                "localPort": SOCKS, "outboundTag": "block"}], True),
    ("localip-and-localport-miss", [{"type": "field", "localIP": ["127.0.0.1/32"],
                                     "localPort": "1-1000", "outboundTag": "block"}], False),
]

REJECTS = [
    ("localip-bad-cidr", [{"type": "field", "localIP": ["1.2.3.4/33"], "outboundTag": "direct"}],
     "common/geodata: illegal ip rule: 1.2.3.4/33 > common/geodata: CIDR prefix length 33 exceeds max 32"),
    ("localip-bad-code", [{"type": "field", "localIP": ["geoip:zz"], "outboundTag": "direct"}],
     "common/geodata: illegal ip rule: geoip:zz > common/geodata: failed to check code ZZ from geoip.dat > EOF"),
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
                hit = not data.startswith(b"echo:")
                got[tag] = hit
                check(f"[{name}] {tag} {'命中 block' if expect_hit else '走 direct'}",
                      hit == expect_hit, f"rep={rep.hex()} data={data[:24]!r}")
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
                check(f"[{name}] {tag} 文案", expect in line, line[:180])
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
