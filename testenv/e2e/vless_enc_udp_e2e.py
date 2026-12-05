#!/usr/bin/env python3
"""VLESS Encryption 下的 UDP 关联端到端（批次 310）。

官方 `proxy/vless/outbound/outbound.go` 里 `encryption.Handshake` 在
`RequestCommand` 判定**之前**统一执行，所以 `Command.UDP` 与 TCP 一样被加密
记录层包住。rxray 原先只有 TCP 路径接了加密握手，`handle_udp` 的
`write_udp_request` 仍直写裸流。

链路：python SOCKS5 UDP associate -> 客户端进程(vless udp) -> 服务端进程(vless 入站)
     -> freedom -> UDP echo。断言回包 `echo:<payload>`。

用例：A rxray↔rxray（0-RTT 连两次）、B 官方服务端 + rxray 客户端（连两次）、
     C rxray 服务端 + 官方客户端、D 官方↔官方（基准）、
     E/F/G `xorMode=random` 三组交叉。

端口：vless 39940、socks 39941、UDP echo 39942。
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
VLESS_PORT, SOCKS_PORT, ECHO_PORT = 39940, 39941, 39942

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


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))

    def loop():
        while True:
            try:
                d, a = s.recvfrom(4096)
            except OSError:
                return
            try:
                s.sendto(b"echo:" + d, a)
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return s


def srv_cfg(dec):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "vless", "port": VLESS_PORT, "listen": "0.0.0.0", "tag": "vin",
                      "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": dec}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def cli_cfg(enc):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": VLESS_PORT,
             "users": [{"id": UUID, "encryption": enc}]}]},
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


def socks_udp_associate(port, timeout=5):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(16)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"UDP associate 被拒: {rep.hex()}")
    atyp = rep[3]
    if atyp == 1:
        host, port2 = socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, rep[4:20])
        port2 = int.from_bytes(rep[20:22], "big")
    else:
        s.close()
        raise RuntimeError(f"未知 ATYP {atyp}")
    return s, (host, port2)


def trial(timeout=8):
    ctl, relay = socks_udp_associate(SOCKS_PORT, timeout)
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        payload = b"udp-enc-ok"
        pkt = (b"\x00\x00\x00\x01" + socket.inet_aton(IP)
               + ECHO_PORT.to_bytes(2, "big") + payload)
        u.sendto(pkt, relay)
        try:
            data, _ = u.recvfrom(4096)
        except OSError as e:
            return b"", f"recv {e}"
        off = 4 + (4 if data[3] == 1 else 16 if data[3] == 4 else 0) + 2
        return data[off:], ""
    finally:
        ctl.close()


def vlessenc_pair():
    out = subprocess.check_output([OFFICIAL, "vlessenc"], env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    text = out.decode()
    decs = re.findall(r'"decryption":\s*"([^"]+)"', text)
    encs = re.findall(r'"encryption":\s*"([^"]+)"', text)
    assert len(decs) == 2 and len(encs) == 2, text[:200]
    return decs[-1], encs[-1]


ONLY = os.environ.get("ONLY", "")


def _once(dec, enc, srv_bin, cli_bin, rounds, tag):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    srv_log = open(f"/tmp/encudp-{tag}-srv.log", "w")
    cli_log = open(f"/tmp/encudp-{tag}-cli.log", "w")
    procs.append(subprocess.Popen([srv_bin, "run", "-c", write_cfg(srv_cfg(dec))],
                                  env=env, stdout=srv_log, stderr=srv_log))
    procs.append(subprocess.Popen([cli_bin, "run", "-c", write_cfg(cli_cfg(enc))],
                                  env=env, stdout=cli_log, stderr=cli_log))
    time.sleep(0.4)
    alive = all(p.poll() is None for p in procs)
    up = alive and wait_port(SOCKS_PORT) and wait_port(VLESS_PORT)
    data, err = b"", ""
    for _ in range(rounds):
        data, err = trial() if up else (b"", "port not up")
        if b"echo:" not in data:
            break
        time.sleep(0.3)
    killall()
    return b"echo:" in data, f"data={data[:40]!r} {err}"


def run_case(name, dec, enc, srv_bin, cli_bin, rounds=1):
    if ONLY and ONLY not in name:
        return
    tag = name.split("]")[0].strip("[")
    cond, detail = _once(dec, enc, srv_bin, cli_bin, rounds, tag)
    cond, detail = _once(dec, enc, srv_bin, cli_bin, rounds, tag)
    for i in range(2):  # 端口/进程竞态兜底：整组重启，最多再试两次
        if cond:
            break
        time.sleep(0.8)
        cond, detail = _once(dec, enc, srv_bin, cli_bin, rounds, tag + f"-retry{i}")
        detail = "[retry] " + detail
    check(name, cond, detail)


def main():
    echo = threading.Thread(target=udp_echo, args=(ECHO_PORT,), daemon=True)
    echo.start()
    dec, enc = vlessenc_pair()
    print(f"decryption={dec[:40]}... encryption={enc[:40]}...")
    try:
        print("== A. rxray 服务端 + rxray 客户端（0-RTT 连两次）==")
        run_case("[encudp-rxray-rxray] 两轮有回声", dec, enc, BIN, BIN, rounds=2)
        print("== B. 官方服务端 + rxray 客户端（连两次）==")
        run_case("[encudp-official-rxray] 两轮有回声", dec, enc, OFFICIAL, BIN, rounds=2)
        print("== C. rxray 服务端 + 官方客户端 ==")
        run_case("[encudp-rxray-official] 有回声", dec, enc, BIN, OFFICIAL)
        print("== D. 官方 + 官方（基准）==")
        run_case("[encudp-official-official] 有回声", dec, enc, OFFICIAL, OFFICIAL)
        rdec, renc = dec.replace(".native.", ".random."), enc.replace(".native.", ".random.")
        print("== E. xorMode=random：rxray↔rxray ==")
        run_case("[encudp-random-rxray-rxray] 有回声", rdec, renc, BIN, BIN)
        print("== F. xorMode=random：官方服务端 + rxray 客户端 ==")
        run_case("[encudp-random-official-rxray] 有回声", rdec, renc, OFFICIAL, BIN)
        print("== G. xorMode=random：rxray 服务端 + 官方客户端 ==")
        run_case("[encudp-random-rxray-official] 有回声", rdec, renc, BIN, OFFICIAL)
    finally:
        killall()
        print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
