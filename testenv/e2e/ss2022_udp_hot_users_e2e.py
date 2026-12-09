#!/usr/bin/env python3
"""shadowsocks-2022 多用户 UDP 的控制面热加/热删。

`ss2022_udp::serve_multi_dynamic` 每个数据包现取一次运行期用户表，所以：
- `api adu` 加人之后，新用户的**下一个 UDP 包**就该通（不用重启进程）；
- `api rmu` 删人之后，该用户的下一个包应被静默丢弃；
- 老用户不受影响。
会话身份按首次命中的 PSK 记着（官方 `sessionItem.UserPSK`），删人不会打断老会话。

# E2E_PORTS: 23201-23229
"""
import base64
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

MASTER = base64.b64encode(bytes(range(32))).decode()
U1 = base64.b64encode(bytes(range(32, 64))).decode()
U2 = base64.b64encode(bytes(range(64, 96))).decode()
METHOD = "2022-blake3-aes-256-gcm"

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
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 30):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(4096)
            s.sendto(b"ECHO:" + d, a)
        except (OSError, TimeoutError):
            continue
    s.close()


def srv_cfg(ss_port, api_port):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "api": {"tag": "api", "services": ["HandlerService"]},
        "inbounds": [
            {"tag": "ss-in", "listen": "127.0.0.1", "port": ss_port,
             "protocol": "shadowsocks",
             "settings": {"method": METHOD, "password": MASTER, "network": "udp",
                          "clients": [{"password": U1, "email": "u1@example.com"}]}},
            {"tag": "api-in", "listen": "127.0.0.1", "port": api_port,
             "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
        ],
        "outbounds": [
            {"tag": "f", "protocol": "freedom",
             "settings": {"finalRules": [{"action": "allow", "network": "udp",
                                          "ip": ["127.0.0.0/8"]}]}},
            {"tag": "api", "protocol": "blackhole"},
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"],
                               "outboundTag": "api"}]},
    }


def cli_cfg(sport, ss_port, key):
    return {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport,
                          "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"tag": "ss", "protocol": "shadowsocks",
                           "settings": {"servers": [{"address": "127.0.0.1", "port": ss_port,
                                                     "method": METHOD, "password": key}]}}]}


def socks_udp_once(sport, echo):
    try:
        s = socket.create_connection(("127.0.0.1", sport), timeout=5)
        s.settimeout(5)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = s.recv(10)
        if len(rep) < 10:
            s.close()
            return b""
        relay = (socket.inet_ntoa(rep[4:8]), struct.unpack("!H", rep[8:10])[0])
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(3)
        hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo)
        u.sendto(hdr + b"ping", relay)
        try:
            data, _ = u.recvfrom(65535)
        except OSError:
            data = b""
        u.close()
        s.close()
        return data[10:] if len(data) >= 10 else data
    except OSError:
        return b""


def probe(ss_port, key, echo, env):
    """起一个官方客户端，打一发 UDP，返回载荷（无回包就是空）。"""
    sport = free_port(23221)
    d = tempfile.mkdtemp()
    p = os.path.join(d, "c.json")
    json.dump(cli_cfg(sport, ss_port, key), open(p, "w"))
    c = subprocess.Popen([OFFICIAL, "run", "-c", p], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env)
    try:
        time.sleep(1.0)
        for _ in range(3):
            got = socks_udp_once(sport, echo)
            if got:
                return got
        return b""
    finally:
        c.terminate()
        try:
            c.wait(timeout=5)
        except subprocess.TimeoutExpired:
            c.kill()


def main():
    stop = threading.Event()
    echo = free_port(23201)
    threading.Thread(target=udp_echo, args=(echo, stop), daemon=True).start()
    ss_port, api_port = free_port(23211), free_port(23216)
    d = tempfile.mkdtemp(prefix="ss-udp-hot-")
    json.dump(srv_cfg(ss_port, api_port), open(os.path.join(d, "s.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    log = open(os.path.join(d, "srv.log"), "wb")
    srv = subprocess.Popen([RXRAY, "run", "-c", os.path.join(d, "s.json")],
                           stdout=log, stderr=log, env=env)
    time.sleep(1.6)
    try:
        check("加人前 u1 通", probe(ss_port, MASTER + ":" + U1, echo, env) == b"ECHO:ping")
        check("加人前 u2 静默丢包", probe(ss_port, MASTER + ":" + U2, echo, env) == b"")

        add = os.path.join(d, "add.json")
        json.dump({"inbounds": [{"tag": "ss-in", "listen": "127.0.0.1", "port": ss_port,
                                 "protocol": "shadowsocks",
                                 "settings": {"method": METHOD, "password": MASTER,
                                              "network": "udp",
                                              "clients": [{"password": U2,
                                                           "email": "u2@example.com"}]}}]},
                  open(add, "w"))
        r = subprocess.run([RXRAY, "api", "adu", "-s", f"127.0.0.1:{api_port}", add],
                           capture_output=True, text=True, env=env)
        check("adu 成功", r.returncode == 0 and "Added 1 user(s) in total." in r.stdout,
              (r.stdout + r.stderr)[-160:])
        check("adu 之后 u2 立即通", probe(ss_port, MASTER + ":" + U2, echo, env) == b"ECHO:ping")

        lst = subprocess.run([RXRAY, "api", "inbounduser", "-s", f"127.0.0.1:{api_port}",
                              "-tag", "ss-in"], capture_output=True, text=True, env=env)
        check("inbounduser 能看到两个人",
              "u1@example.com" in lst.stdout and "u2@example.com" in lst.stdout,
              lst.stdout[-160:])

        r = subprocess.run([RXRAY, "api", "rmu", "-s", f"127.0.0.1:{api_port}",
                            "-tag", "ss-in", "u2@example.com"],
                           capture_output=True, text=True, env=env)
        check("rmu 成功", r.returncode == 0 and "Removed 1 user(s) in total." in r.stdout,
              (r.stdout + r.stderr)[-160:])
        check("rmu 之后 u2 静默丢包", probe(ss_port, MASTER + ":" + U2, echo, env) == b"")
        check("rmu 之后 u1 仍通", probe(ss_port, MASTER + ":" + U1, echo, env) == b"ECHO:ping")
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
        stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
