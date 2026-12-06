#!/usr/bin/env python3
"""9-245 socks 入站 Block 的握手响应口径 + 未知 outboundTag 的运行期语义（批次 228）。

官方 `proxy/socks` 的成功响应是在 `ServerSession.Handshake` 里写出的，早于
`dispatcher.DispatchLink`；被路由拦掉（`block`、或规则指向不存在的 outboundTag）时，
客户端看到的是「用成功响应 + 立即断开」，而不是 `0x02 connection not allowed`。
`app/router` 也不在加载期校验 `rule.outboundTag` 是否存在，缺 tag 只在运行期
`routedDispatch` 里打 `app/dispatcher: non existing outTag: <tag>` 并关闭 link。

断言：
  A. `routing` 规则指向 `block` → socks 回 `0x00` 成功，随后断开、无回声；
  B. 规则指向不存在的 outboundTag → `-test` 通过（官方 `-test` 放行），运行期同上；
  C. UDP associate 被 `block` → associate 回 `0x00`，发出去的数据包收不到回声；
  D. 对照：正常目标 → 回 `0x00` 且有回声。

端口：socks 12670、TCP echo 12671、UDP echo 12672。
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

SOCKS = 12670
TCP_ECHO = 12671
UDP_ECHO = 12672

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
            try:
                d = c.recv(512)
                c.sendall(b"echo:" + d)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))

    def loop():
        while True:
            try:
                d, a = s.recvfrom(65535)
            except OSError:
                return
            s.sendto(b"echo:" + d, a)

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(rules, udp=False):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": udp}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": rules},
    }


def spawn(obj, log_path):
    p = subprocess.Popen([BIN, "run", "-c", write_cfg(obj)],
                         stdout=open(log_path, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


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


def socks_greet():
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    return s


def tcp_trial(target, port):
    """返回 (socks 响应首 2 字节, 目标回声)；`target` 是 IP 时用 ATYP=1，否则按域名。"""
    s = socks_greet()
    try:
        addr = socket.inet_aton(target)
        req = b"\x05\x01\x00\x01" + addr + struct.pack("!H", port)
    except OSError:
        name = target.encode()
        req = b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", port)
    s.sendall(req)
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


def udp_trial():
    """UDP associate → 发一个包到 127.0.0.1:UDP_ECHO，返回回声。"""
    s = socks_greet()
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = s.recv(16)
    bnd = struct.unpack("!H", rep[8:10])[0] if len(rep) >= 10 else 0
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", UDP_ECHO) + b"ping"
    u.sendto(pkt, ("127.0.0.1", bnd if bnd else SOCKS))
    try:
        data, _ = u.recvfrom(1024)
    except OSError:
        data = b""
    u.close()
    s.close()
    return rep[:2], data


def run_case(rules, log_path, udp=False, target="blocked.example.com", port=TCP_ECHO):
    spawn(cfg(rules, udp), log_path)
    up = wait_port(SOCKS)
    time.sleep(0.3)
    out = tcp_trial(target, port) if not udp else udp_trial()
    if not up:
        out = (b"", b"")
    time.sleep(0.2)
    killall()
    return out


BLOCK_RULE = [{"type": "field", "domain": ["blocked.example.com"], "outboundTag": "block"}]
MISSING_TAG_RULE = [{"type": "field", "domain": ["blocked.example.com"], "outboundTag": "ghost"}]
UDP_BLOCK_RULE = [{"type": "field", "ip": ["127.0.0.1"], "outboundTag": "block"}]
ALLOW_ANY = [{"type": "field", "domain": ["never.example.net"], "outboundTag": "block"}]


def test_config(rules, udp=False):
    cfg_path = write_cfg(cfg(rules, udp))
    r = subprocess.run([BIN, "run", "-test", "-c", cfg_path], capture_output=True, text=True, timeout=30)
    return r.returncode, (r.stdout + r.stderr)


def main():
    tcp_echo(TCP_ECHO)
    udp_echo(UDP_ECHO)
    try:
        print("== A. 规则指向 block：先回成功响应再断开 ==")
        rep, data = run_case(BLOCK_RULE, "/tmp/b228-socks-block.log")
        check("[block-success] socks 回 0x00 成功", rep == b"\x05\x00", f"rep={rep!r}")
        check("[block-noecho] 被拦，无回声", b"echo:" not in data, f"data={data[:40]!r}")

        print("== B. 规则指向不存在的 outboundTag：加载期放行、运行期丢弃 ==")
        rc, out = test_config(MISSING_TAG_RULE)
        check("[missing-tag-test] -test 通过", rc == 0, f"rc={rc} out={out[-120:]}")
        rep, data = run_case(MISSING_TAG_RULE, "/tmp/b228-socks-missing.log")
        check("[missing-tag-reply] socks 仍回 0x00", rep == b"\x05\x00", f"rep={rep!r}")
        check("[missing-tag-noecho] 连接被丢弃，无回声", b"echo:" not in data, f"data={data[:40]!r}")
        log = open("/tmp/b228-socks-missing.log").read()
        check("[missing-tag-log] 运行期打 non existing outTag",
              "non existing outTag: ghost" in log, log[-160:])

        print("== C. UDP associate 被 block ==")
        rep, data = run_case(UDP_BLOCK_RULE, "/tmp/b228-udp-block.log", udp=True)
        check("[udp-block-reply] associate 回 0x00", rep == b"\x05\x00", f"rep={rep!r}")
        check("[udp-block-noecho] 数据包被丢弃", b"echo:" not in data, f"data={data[:40]!r}")

        print("== D. 对照：正常目标 ==")
        rep, data = run_case(ALLOW_ANY, "/tmp/b228-socks-allow.log", target="127.0.0.1")
        check("[allow-reply] 回 0x00", rep == b"\x05\x00", f"rep={rep!r}")
        check("[allow-echo] 拿到回声", b"echo:" in data, f"data={data[:40]!r}")
    finally:
        killall()
        print(f"\nALLDONE total={ok + fail} fail={fail}")
        return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
