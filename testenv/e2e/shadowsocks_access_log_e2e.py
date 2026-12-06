#!/usr/bin/env python3
"""批次 411：shadowsocks 正常连接的 `tunnelling request` / access accepted / `connection ends` 三行。

官方 26.11.9 实测（`proxy/shadowsocks/server.go`）：
- `[Info] [<id>] proxy/shadowsocks: tunnelling request to tcp:<host>:<port>`（目标解析完成后）
- access：`from <peer> accepted tcp:<host>:<port> [<inTag> >> <outTag>]`
- 收尾（同 id）：出站失败后 `app/proxyman/inbound: connection ends > proxy/shadowsocks: connection ends > io: read/write on closed pipe`；
  正常 relay 被客户端关闭 `… > connection ends > context canceled`。

rxray 原来三行都没有（只剩出站失败行）。批次 411 补齐，并用出站失败计数区分两套收尾文本。

# E2E_PORTS: 21001-21029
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
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
PW = b"test-pass"
METHOD = "aes-256-gcm"
ECHO_PORT = 21005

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


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(20)
    srv.settimeout(0.3)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            def h(c=c):
                try:
                    while True:
                        b = c.recv(4096)
                        if not b:
                            break
                        c.sendall(b)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return stop, srv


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


def sealed(addr_payload, data=b""):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(32)
    g = AESGCM(subkey(evp(PW), salt))
    out, n = salt, 0
    for plain in (addr_payload, data):
        out += g.encrypt(n.to_bytes(12, "little"), len(plain).to_bytes(2, "big"), None)
        n += 1
        out += g.encrypt(n.to_bytes(12, "little"), plain, None)
        n += 1
    return out


def run(binary, target_port, data, tag):
    port = free_port(21001)
    cfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": port,
                         "protocol": "shadowsocks",
                         "settings": {"method": METHOD, "password": PW.decode()}}],
           "outbounds": [{"tag": "f", "protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                       "ip": ["127.0.0.0/8"]}]}}]}
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    try:
        wait_port(port)
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
        addr = b"\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big")
        s.sendall(sealed(addr, data))
        s.settimeout(4)
        if data:
            try:
                got = s.recv(4096)
                check(f"{tag}: 回包非空", len(got) > 0, got)
            except OSError as e:
                check(f"{tag}: 回包非空", False, e)
        time.sleep(0.5)
        s.close()
        # 官方 relay 的收尾行要等客户端关闭后 1~5s 才落盘
        time.sleep(6.5)
    finally:
        p.terminate()
        try:
            out = p.communicate(timeout=8)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
    lines = [l.strip() for l in out.splitlines()]
    print(f"--- {tag}")
    for l in lines:
        if "shadowsocks" in l.lower() or "accepted" in l:
            print("   ", l)
    return lines


def norm(line):
    return re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:<port>", line)


def ids(lines, needle):
    out = []
    for l in lines:
        if needle in l and "failed to create request" not in l:
            m = re.search(r"\[(\d+)\]", l)
            if m:
                out.append(m.group(1))
    return out


def main():
    stop_echo, srv = tcp_echo(ECHO_PORT)
    refused = free_port(21100)
    try:
        for label, target, data, tail in (
            ("refused", refused, b"", "connection ends > io: read/write on closed pipe"),
            ("relay", ECHO_PORT, b"PING-411", "connection ends > context canceled"),
        ):
            o = run(OFFICIAL, target, data, f"official {label}")
            r = run(RXRAY, target, data, f"rxray {label}")
            want = f"proxy/shadowsocks: tunnelling request to tcp:127.0.0.1:{target}"
            want_acc = (f"accepted tcp:127.0.0.1:{target} [ss-in >> f]")
            want_end = ("app/proxyman/inbound: connection ends > proxy/shadowsocks: " + tail)
            check(f"{label}: 官方 tunnelling request", any(want in l for l in o), o)
            check(f"{label}: rxray tunnelling request", any(want in l for l in r), r)
            check(f"{label}: 官方 accepted 行", any(norm(l).endswith(norm(want_acc)) for l in o), o)
            check(f"{label}: rxray accepted 行", any(norm(l).endswith(norm(want_acc)) for l in r), r)
            # 官方的收尾文本取决于竞态：出站先失败是 `io: read/write on closed pipe`，
            # 客户端先断是 `context canceled`（同一场景两次探针可分别看到两者）。
            allowed = ("connection ends > io: read/write on closed pipe", "connection ends > context canceled")
            o_end = [l for l in o if "connection ends > proxy/shadowsocks: connection ends" in l]
            r_end = [l for l in r if "connection ends > proxy/shadowsocks: connection ends" in l]
            # 官方 relay 正常结束时收尾行可能根本不落（6.5s 内多次复跑时有时无），
            # 只在出站失败的 refused 场景断言官方有收尾行。
            if label == "refused":
                check(f"{label}: 官方 ends 行存在且在两种文本内",
                      bool(o_end) and all(any(a in l for a in allowed) for l in o_end), o_end)
            check(f"{label}: rxray ends 文本", any(want_end in l for l in r), r_end)
            endneedle = "connection ends > proxy/shadowsocks: connection ends"
            if label == "refused":
                check(f"{label}: 官方 tunnelling 与 ends 同 id",
                      bool(ids(o, "tunnelling request")) and ids(o, "tunnelling request") == ids(o, endneedle), o)
            check(f"{label}: rxray tunnelling 与 ends 同 id",
                  bool(ids(r, "tunnelling request")) and ids(r, "tunnelling request") == ids(r, endneedle), r)
            if label == "refused":
                ob = "app/proxyman/outbound: failed to process outbound traffic"
                check(f"{label}: 官方出站失败行与 tunnelling 同 id",
                      bool(ids(o, ob)) and ids(o, ob) == ids(o, "tunnelling request"), o)
                check(f"{label}: rxray 出站失败行与 tunnelling 同 id",
                      bool(ids(r, ob)) and ids(r, ob) == ids(r, "tunnelling request"), r)
    finally:
        stop_echo.set()
        srv.close()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
