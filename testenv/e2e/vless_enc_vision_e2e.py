#!/usr/bin/env python3
"""VLESS Encryption + `flow=xtls-rprx-vision` 组合端到端（批次 311）。

官方 `xray vlessenc` 生成的 `{decryption, encryption}` 一对：
- 服务端 vless inbound：`settings.decryption = dec`
- 客户端 vless outbound user：`{id, encryption: enc}`

四组交叉验证：
A. rxray 服务端 + rxray 客户端
B. 官方 xray 服务端 + rxray 客户端
C. rxray 服务端 + 官方 xray 客户端
D. 官方 + 官方（密钥对基准）

端口：vless 39930、socks 39931、TCP echo 39932。
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
VLESS_PORT, SOCKS_PORT, ECHO_PORT = 39930, 39931, 39932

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


def local_ip():
    out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "eth0"]).decode()
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1)


IP = local_ip()


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(20)

    def loop():
        while True:
            c, _ = srv.accept()

            def h(c=c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(b"echo:" + d)
                except OSError:
                    pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def srv_cfg(dec):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "vless", "port": VLESS_PORT, "listen": "0.0.0.0", "tag": "vin",
                      "settings": {"clients": [{"id": UUID, "email": "a@b",
                                                "flow": "xtls-rprx-vision"}],
                                   "decryption": dec}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def cli_cfg(enc):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": VLESS_PORT,
             "users": [{"id": UUID, "encryption": enc, "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": {"network": "tcp"}}],
    }


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def trial(timeout=10, size=2):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks auth"
        s.sendall(b"\x05\x01\x00\x01" + bytes(map(int, IP.split("."))) + bytes([ECHO_PORT >> 8, ECHO_PORT & 255]))
        h = s.recv(4)
        ln = 4 if h[3] == 1 else (16 if h[3] == 4 else 0)
        if ln:
            s.recv(ln + 2)
        if h[1] != 0:
            return b"", f"rep={h!r}"
        payload = b"h" * size
        s.sendall(payload)
        s.settimeout(timeout)
        try:
            return s.recv(64), ""
        except OSError as e:
            return b"", f"recv {e}"
    finally:
        s.close()


BULK = 32768


def trial_bulk(timeout=12):
    """大载荷：vision 首块 padding 之后必须回到 raw 透传，32KB 不能截断。"""
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks auth"
        s.sendall(b"\x05\x01\x00\x01" + bytes(map(int, IP.split("."))) + bytes([ECHO_PORT >> 8, ECHO_PORT & 255]))
        h = s.recv(4)
        ln = 4 if h[3] == 1 else (16 if h[3] == 4 else 0)
        if ln:
            s.recv(ln + 2)
        if h[1] != 0:
            return b"", f"rep={h!r}"
        payload = bytes(range(256)) * (BULK // 256)
        s.sendall(payload)
        s.settimeout(timeout)
        got = bytearray()
        try:
            while len(got) < BULK:
                d = s.recv(65536)
                if not d:
                    break
                got += d
        except OSError as e:
            return bytes(got), f"recv {e}"
        return bytes(got), ""
    finally:
        s.close()


def vlessenc_pair():
    """官方 `xray vlessenc` 输出两组（X25519 / ML-KEM-768），取后者。"""
    out = subprocess.check_output([OFFICIAL, "vlessenc"], env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    text = out.decode()
    decs = re.findall(r'"decryption":\s*"([^"]+)"', text)
    encs = re.findall(r'"encryption":\s*"([^"]+)"', text)
    assert len(decs) == 2 and len(encs) == 2, text[:200]
    return decs[-1], encs[-1]


ONLY = os.environ.get("ONLY", "")


def _once(dec, enc, srv_bin, cli_bin, rounds, tag, bulk=False):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    srv_log = open(f"/tmp/e2e-{tag}-srv.log", "w")
    cli_log = open(f"/tmp/e2e-{tag}-cli.log", "w")
    procs.append(subprocess.Popen([srv_bin, "run", "-c", write_cfg(srv_cfg(dec))],
                                  env=env, stdout=srv_log, stderr=srv_log))
    procs.append(subprocess.Popen([cli_bin, "run", "-c", write_cfg(cli_cfg(enc))],
                                  env=env, stdout=cli_log, stderr=cli_log))
    time.sleep(0.4)
    alive = all(p.poll() is None for p in procs)
    up = alive and wait_port(SOCKS_PORT) and wait_port(VLESS_PORT)
    data, err = b"", ""
    for _ in range(rounds):
        if bulk:
            data, err = trial_bulk() if up else (b"", "port not up")
            okk = data.replace(b"echo:", b"") == bytes(range(256)) * (BULK // 256)
        else:
            data, err = trial() if up else (b"", "port not up")
            okk = b"echo:" in data
        if not okk:
            break
        time.sleep(0.3)
    killall()
    return okk, f"len={len(data)} data={data[:40]!r} {err}"


def run_case(name, dec, enc, srv_bin, cli_bin, rounds=1, bulk=False):
    if ONLY and ONLY not in name:
        return
    tag = name.split("]")[0].strip("[")
    cond, detail = _once(dec, enc, srv_bin, cli_bin, rounds, tag, bulk)
    for i in range(2):  # 端口/进程竞态兜底：整组重启，最多再试两次
        if cond:
            break
        time.sleep(0.8)
        cond, detail = _once(dec, enc, srv_bin, cli_bin, rounds, tag + f"-retry{i}", bulk)
        detail = "[retry] " + detail
    check(name, cond, detail)


def main():
    echo = threading.Thread(target=tcp_echo, args=(ECHO_PORT,), daemon=True)
    echo.start()
    dec, enc = vlessenc_pair()
    print(f"decryption={dec[:40]}... encryption={enc[:40]}...")
    try:
        print("== A. rxray 服务端 + rxray 客户端 ==")
        run_case("[encvis-rxray-rxray] 有回声", dec, enc, BIN, BIN)
        print("== B. 官方服务端 + rxray 客户端 ==")
        run_case("[encvis-official-rxray] 有回声", dec, enc, OFFICIAL, BIN)
        print("== C. rxray 服务端 + 官方客户端 ==")
        run_case("[encvis-rxray-official] 有回声", dec, enc, BIN, OFFICIAL)
        print("== D. 官方 + 官方（基准）==")
        run_case("[encvis-official-official] 有回声", dec, enc, OFFICIAL, OFFICIAL)
        print("== E. 0-RTT：同一出站连两次（rxray↔rxray）==")
        run_case("[encvis-0rtt-rxray-rxray] 两轮有回声", dec, enc, BIN, BIN, rounds=2)
        print("== F. 0-RTT：rxray 客户端 → 官方服务端，连两次 ==")
        run_case("[encvis-0rtt-official-srv] 两轮有回声", dec, enc, OFFICIAL, BIN, rounds=2)
        print("== M. 大载荷 32KB：rxray↔rxray ==")
        run_case("[encvis-bulk-rxray-rxray] 32KB 完整回声", dec, enc, BIN, BIN, bulk=True)
        print("== N. 大载荷 32KB：官方服务端 + rxray 客户端 ==")
        run_case("[encvis-bulk-official-rxray] 32KB 完整回声", dec, enc, OFFICIAL, BIN, bulk=True)
        rand_dec, rand_enc = dec.replace(".native.", ".random."), enc.replace(".native.", ".random.")
        print("== G. xorMode=random：rxray↔rxray ==")
        run_case("[encvis-random-rxray-rxray] 有回声", rand_dec, rand_enc, BIN, BIN)
        rand_expr = rand_enc.replace(".0rtt.", ".1rtt.")
        print("== K. random+1rtt：官方服务端 + rxray 客户端 ==")
        run_case("[encvis-random1-official-srv] 有回声", rand_dec, rand_expr, OFFICIAL, BIN)
        print("== L. random+1rtt：rxray 服务端 + 官方客户端 ==")
        run_case("[encvis-random1-rxray-srv] 有回声", rand_dec, rand_expr, BIN, OFFICIAL)
        print("== J. xorMode=random：官方 + 官方（基准）==")
        run_case("[encvis-random-official-official] 有回声", rand_dec, rand_enc, OFFICIAL, OFFICIAL)
        print("== H. xorMode=random：官方服务端 + rxray 客户端 ==")
        run_case("[encvis-random-official-srv] 有回声", rand_dec, rand_enc, OFFICIAL, BIN)
        print("== I. xorMode=random：rxray 服务端 + 官方客户端 ==")
        run_case("[encvis-random-rxray-srv] 有回声", rand_dec, rand_enc, BIN, OFFICIAL)
    finally:
        killall()
        print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
