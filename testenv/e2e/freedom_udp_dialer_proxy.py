#!/usr/bin/env python3
"""9-241 freedom 出站 UDP 方向的 `sockopt.dialerProxy`（批次 224）。

官方 `transport/internet/dialer.go` 的 `DialSystem` 对 UDP 与 TCP 一视同仁：
`dialerProxy` 非空时 UDP 也交给被代理的出站（`ConnectionOutputMultiUDP`），
socks 出站用 **UDP ASSOCIATE** 做中继，http 出站没有 UDP 能力（建链直接失败）。
rxray 之前对 UDP 直接报 `dialerProxy is not supported for UDP yet` 并丢包。

A. `dialerProxy:"hop"`（hop 是 socks 出站，指向本进程另一个 socks 入站）→ 收到 UDP echo；
B. hop 不在时同配置必须不通（证明包真的走了 hop，没有静默直拨）；
C. `dialerProxy:"httphop"`（http 出站）→ 不通，日志有 `UDP is not supported by HTTP outbound`；
D. 不配 dialerProxy → 直拨 echo（对照）。

端口：SOCKS 39985、HOP 39986、ECHO 39987。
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

SOCKS = 39985
HOP = 39986
ECHO = 39987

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


def udp_echo_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))

    def loop():
        while True:
            try:
                data, peer = s.recvfrom(65535)
            except OSError:
                return
            s.sendto(b"echo:" + data, peer)

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def hop_cfg(port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "h", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def client_cfg(socks_port, dialer_proxy, hop_proto="socks"):
    out = {"tag": "f", "protocol": "freedom",
           "settings": {"finalRules": [{"action": "allow"}]}}
    if dialer_proxy:
        out["streamSettings"] = {"sockopt": {"dialerProxy": dialer_proxy}}
    outs = [out]
    if dialer_proxy == "hop":
        outs.append({"tag": "hop", "protocol": "socks",
                     "settings": {"address": "127.0.0.1", "port": HOP}})
    if dialer_proxy == "httphop":
        outs.append({"tag": "httphop", "protocol": "http",
                     "settings": {"address": "127.0.0.1", "port": HOP}})
    return {
        "log": {"loglevel": "info"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": outs,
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


def udp_associate(socks_port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks udp associate reply {rep}")
    return s, (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])


def udp_header(host, port):
    try:
        return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    except OSError:
        return b"\x00\x00\x00\x03" + len(host).to_bytes(1, "big") + host.encode() + struct.pack("!H", port)


def udp_roundtrip(socks_port, host, port, payload=b"ping", timeout=4):
    ctrl, relay = udp_associate(socks_port)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    body = b""
    try:
        u.sendto(udp_header(host, port) + payload, relay)
        data, _ = u.recvfrom(65535)
        atyp = data[3]
        off = 4 + 4 if atyp == 1 else (4 + 16 if atyp == 4 else 4 + data[4])
        body = data[off + 2:]
    except OSError:
        pass
    finally:
        u.close()
        ctrl.close()
    return body


def spawn(cfg, log_path):
    p = subprocess.Popen([BIN, "run", "-c", write_cfg(cfg)],
                         stdout=open(log_path, "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def run_case(dialer_proxy, start_hop=True):
    log = tempfile.NamedTemporaryFile("w", delete=False).name
    hop_log = tempfile.NamedTemporaryFile("w", delete=False).name
    if start_hop:
        spawn(hop_cfg(HOP), hop_log)
        wait_port(HOP)
    spawn(client_cfg(SOCKS, dialer_proxy), log)
    up = wait_port(SOCKS)
    time.sleep(0.4)
    data = udp_roundtrip(SOCKS, "127.0.0.1", ECHO) if up else b""
    time.sleep(0.4)
    killall()
    return data, log


def main():
    echo = udp_echo_server(ECHO)
    try:
        print('== A. dialerProxy:"hop"（socks 出站 UDP ASSOCIATE 中继） ==')
        data, log = run_case("hop")
        check("[udp-dp-hop] 经 hop 收到 echo", b"echo:ping" in data, f"data={data[:80]!r}")

        print("== B. hop 不在（反向证明） ==")
        data2, _ = run_case("hop", start_hop=False)
        check("[udp-dp-hop] hop 不在时不通", b"echo:ping" not in data2, f"data={data2[:80]!r}")

        print('== C. dialerProxy:"httphop"（http 无 UDP 能力） ==')
        data3, log3 = run_case("httphop")
        check("[udp-dp-http] 不通", b"echo:ping" not in data3, f"data={data3[:80]!r}")
        text = open(log3).read()
        check("[udp-dp-http] 日志有 no UDP support", "UDP is not supported by HTTP outbound" in text, text[-200:])

        print("== D. 不配 dialerProxy（直拨对照） ==")
        data4, _ = run_case(None)
        check("[udp-dp-none] 直拨 echo", b"echo:ping" in data4, f"data={data4[:80]!r}")
    finally:
        killall()
        echo.close()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
