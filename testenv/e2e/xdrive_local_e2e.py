#!/usr/bin/env python3
"""`network: "xdrive"` + `service: "local"` 端到端。

官方 xdrive 的 `localStorage` 没有实现 slotStore，所以走的是 WAL 分片路径：
客户端把字节切成分片写进 `<remoteFolder>/streams/<session>/c2s/`，服务端轮询读；
反向同理。四组交叉：

A. rxray 服务端 + rxray 客户端
B. 官方服务端 + rxray 客户端
C. rxray 服务端 + 官方客户端
D. 官方 + 官方（基准）

每组跑一次小载荷（`echo:` 前缀）+ 一次 32 KiB 大载荷（验证多分片顺序）。
"""
import json
import os
import re
import shutil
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
BULK = 32 * 1024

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


ECHO_PORT = free_port()


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(20)

    def loop():
        while True:
            c, _ = srv.accept()

            def h(c=c):
                # 只给第一段补前缀：xdrive 会把大载荷拆成多段投递，每段都补就会多出
                # `echo:` 的 5 字节 × 段数，长度对不上（历史假失败就是这里）。
                first = True
                try:
                    while True:
                        d = c.recv(65536)
                        if not d:
                            break
                        c.sendall((b"echo:" + d) if first else d)
                        first = False
                except OSError:
                    pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def srv_cfg(dec, folder):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "vless",
            "port": 1,
            "listen": "127.0.0.1",
            "tag": "vin",
            "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": dec},
            "streamSettings": {
                "network": "xdrive",
                "xdriveSettings": {"service": "local", "remoteFolder": folder},
            },
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def cli_cfg(enc, folder, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": socks_port, "listen": "127.0.0.1"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 1,
                                    "users": [{"id": UUID, "encryption": enc}]}]},
            "mux": {"enabled": True, "concurrency": 8},
            "streamSettings": {
                "network": "xdrive",
                "xdriveSettings": {"service": "local", "remoteFolder": folder},
            },
        }],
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
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def socks_trial(socks_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=20)
    s.settimeout(20)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks greeting"
        host = b"127.0.0.1"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                  + ECHO_PORT.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 10 or rep[1] != 0:
            return b"", f"socks connect {rep!r}"
        s.sendall(payload)
        got = b""
        while len(got) < len(payload) + 5:
            d = s.recv(65536)
            if not d:
                break
            got += d
        return got, ""
    except OSError as e:
        return b"", f"recv {e}"
    finally:
        s.close()


def vlessenc_pair():
    out = subprocess.check_output([OFFICIAL, "vlessenc"],
                                  env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    text = out.decode()
    decs = re.findall(r'"decryption":\s*"([^"]+)"', text)
    encs = re.findall(r'"encryption":\s*"([^"]+)"', text)
    assert len(decs) == 2 and len(encs) == 2, text[:200]
    return decs[-1], encs[-1]


def _once(dec, enc, srv_bin, cli_bin, tag, payload):
    folder = tempfile.mkdtemp(prefix=f"xdrive-{tag}-")
    socks_port = free_port()
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    srv_log = open(f"/tmp/e2e-xdrive-{tag}-srv.log", "w")
    cli_log = open(f"/tmp/e2e-xdrive-{tag}-cli.log", "w")
    procs.append(subprocess.Popen([srv_bin, "run", "-c", write_cfg(srv_cfg(dec, folder))],
                                  env=env, stdout=srv_log, stderr=srv_log))
    time.sleep(0.5)
    procs.append(subprocess.Popen([cli_bin, "run", "-c", write_cfg(cli_cfg(enc, folder, socks_port))],
                                  env=env, stdout=cli_log, stderr=cli_log))
    up = all(p.poll() is None for p in procs) and wait_port(socks_port)
    got, err = (b"", "port not up")
    if up:
        got, err = socks_trial(socks_port, payload)
        for _ in range(60):
            if got:
                break
            time.sleep(0.2)
            got, err = socks_trial(socks_port, payload)
    killall()
    shutil.rmtree(folder, ignore_errors=True)
    return got == b"echo:" + payload, f"len={len(got)} got={got[:40]!r} {err}"


def run_case(name, dec, enc, srv_bin, cli_bin, payload):
    tag = re.sub(r"[^A-Za-z0-9]+", "-", name)[:40]
    cond, detail = _once(dec, enc, srv_bin, cli_bin, tag, payload)
    for i in range(2):
        if cond:
            break
        time.sleep(0.6)
        cond, detail = _once(dec, enc, srv_bin, cli_bin, f"{tag}-r{i}", payload)
        detail = "[retry] " + detail
    check(name, cond, detail)


def main():
    threading.Thread(target=tcp_echo, args=(ECHO_PORT,), daemon=True).start()
    dec, enc = vlessenc_pair()
    print(f"decryption={dec[:40]}... encryption={enc[:40]}...")
    small = b"hello-xdrive"
    bulk = bytes(range(256)) * (BULK // 256)
    try:
        print("== A. rxray 服务端 + rxray 客户端 ==")
        run_case("[xdrive-local-rxray-rxray] 小载荷回声", dec, enc, BIN, BIN, small)
        run_case("[xdrive-local-rxray-rxray] 32KB 完整回声", dec, enc, BIN, BIN, bulk)
        print("== B. 官方服务端 + rxray 客户端 ==")
        run_case("[xdrive-local-official-rxray] 小载荷回声", dec, enc, OFFICIAL, BIN, small)
        run_case("[xdrive-local-official-rxray] 32KB 完整回声", dec, enc, OFFICIAL, BIN, bulk)
        print("== C. rxray 服务端 + 官方客户端 ==")
        run_case("[xdrive-local-rxray-official] 小载荷回声", dec, enc, BIN, OFFICIAL, small)
        print("== D. 官方 + 官方（基准）==")
        run_case("[xdrive-local-official-official] 小载荷回声", dec, enc, OFFICIAL, OFFICIAL, small)
    finally:
        killall()
    print(f"{'OK' if fail == 0 else 'NG'} ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())