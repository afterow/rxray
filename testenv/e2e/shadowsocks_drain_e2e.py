#!/usr/bin/env python3
"""批次 409：shadowsocks 明文入站首包失败时的 `common/drain` 与正常路径。

官方 `proxy/shadowsocks/protocol.go:59-120` 的 `ReadTCPSession`：先读满 50 字节
（`failed to read 50 bytes > EOF/unexpected EOF`），再用前 `ivLen` 字节做 salt 校验用户
（`failed to match an user > proxy/shadowsocks: Not Found`）；两条失败分支都先 `drain.WithError`
读掉剩余字节，再由 `proxy/shadowsocks: failed to create request from: <peer> > …` 包成
`connection ends` 行，并写同文本的 rejected 行。

rxray 原来只有 `rxray: shadowsocks header: …`（stderr，无 drain、无 connection ends）。
批次 409 在 ss 入站加 50 字节预读 + 用户校验 + drain，并用 `Prefixed` 把首包塞回 `SsIo`。

# E2E_PORTS: 20701-20729
"""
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
PW = "test-pass"
METHOD = "aes-256-gcm"
ECHO_PORT = 20705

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
            threading.Thread(target=lambda: echo(c), daemon=True).start()

    def echo(c):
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

    threading.Thread(target=loop, daemon=True).start()
    return stop, srv


def start_server(binary, ss_port, outbound=None):
    cfg = {"log": {"loglevel": "debug", "access": "", "error": ""},
           "inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": ss_port,
                         "protocol": "shadowsocks",
                         "settings": {"method": METHOD, "password": PW}}],
           "outbounds": [outbound or {"tag": "f", "protocol": "freedom"}]}
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    wait_port(ss_port)
    return p


def stop(p):
    p.terminate()
    try:
        return p.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        return p.communicate()[0]


def probe(binary, mode, tag):
    port = free_port(20701)
    p = start_server(binary, port)
    held = None
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
        s.sendall(bytes([3] * 20) if mode == "short" else bytes([7] * 60))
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
        out = stop(p)
    lines = [l.strip() for l in out.splitlines()]
    ends = [l for l in lines if "connection ends" in l and "shadowsocks" in l]
    rejected = [l for l in lines if "rejected" in l and "drain" in l]
    print(f"--- {tag} {mode}")
    for l in ends + rejected:
        print("   ", l)
    return held, ends, rejected


def norm(line):
    return re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:<port>", line)


SHORT = ("common/drain: common/drain: unable to drain connection > EOF > "
         "proxy/shadowsocks: failed to read 50 bytes > unexpected EOF")
JUNK = ("common/drain: common/drain: unable to drain connection > EOF > "
        "proxy/shadowsocks: failed to match an user > proxy/shadowsocks: Not Found")


def main():
    stop_echo, srv = tcp_echo(ECHO_PORT)
    # A/B：两条失败分支的文本与 drain 保持连接。
    for mode, want in (("short", SHORT), ("junk", JUNK)):
        o_held, o_ends, o_rej = probe(OFFICIAL, mode, "official")
        r_held, r_ends, r_rej = probe(RXRAY, mode, "rxray")
        check(f"{mode}: 官方 drain 期间保持连接", o_held is True)
        check(f"{mode}: rxray drain 期间保持连接", r_held is True)
        check(f"{mode}: 官方 rejected 行文本逐字", any(norm(l).endswith(want) for l in o_rej), o_rej)
        check(f"{mode}: rxray rejected 行文本逐字", any(norm(l).endswith(want) for l in r_rej), r_rej)
        want_end = f"app/proxyman/inbound: connection ends > proxy/shadowsocks: failed to create request from: 127.0.0.1:<port> > {want}"
        check(f"{mode}: 官方 ends 行文本逐字", any(norm(l).endswith(want_end) for l in o_ends), o_ends)
        check(f"{mode}: rxray ends 行文本逐字", any(norm(l).endswith(want_end) for l in r_ends), r_ends)

    # C：正常路径不被 50 字节预读破坏（socks → ss 出站 → ss 入站 → echo）。
    ss_port = free_port(20720)
    socks_port = free_port(20730)
    srv_p = start_server(RXRAY, ss_port, {"tag": "f", "protocol": "freedom",
                                          "settings": {"finalRules": [
                                              {"action": "allow", "network": "tcp",
                                               "ip": ["127.0.0.0/8"]}]}})
    ccfg = {"log": {"loglevel": "warning", "access": "", "error": ""},
            "inbounds": [{"tag": "s5", "listen": "127.0.0.1", "port": socks_port,
                          "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [{"tag": "ss-out", "protocol": "shadowsocks",
                           "settings": {"servers": [{"address": "127.0.0.1", "port": ss_port,
                                                     "method": METHOD, "password": PW}]}}]}
    d = tempfile.mkdtemp()
    cp = os.path.join(d, "c.json")
    with open(cp, "w") as f:
        json.dump(ccfg, f)
    cli = subprocess.Popen([RXRAY, "run", "-c", cp], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True,
                           env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    try:
        wait_port(socks_port)
        s = socket.create_connection(("127.0.0.1", socks_port), timeout=5)
        s.sendall(b"\x05\x01\x00")
        check("C: socks5 选中 noauth", s.recv(2) == b"\x05\x00")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO_PORT.to_bytes(2, "big"))
        rep = s.recv(10)
        check("C: socks5 CONNECT 成功", rep[:2] == b"\x05\x00", rep)
        s.sendall(b"PING-409")
        got = s.recv(16)
        check("C: 经 ss 入站回声一致", got == b"PING-409", got)
        s.close()
    finally:
        cli.terminate()
        try:
            cli.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            cli.kill()
        stop(srv_p)
        stop_echo.set()
        srv.close()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
