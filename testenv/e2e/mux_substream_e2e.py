#!/usr/bin/env python3
"""批次 405：mux 子流（v1.mux.cool）的服务端日志与子流关闭语义。

官方 26.11.9 实测（mux 出站 → vless 入站 → freedom）：

| 时机 | 官方 server 行 |
| --- | --- |
| 收到子流 New | `[Info] [<id>] proxy/vless/multiplex: received request for tcp:<host>:<port>` |
| 拨通 | `[Info] [<id>] proxy/freedom: connection opened to tcp:<host>:<port>, local endpoint …, remote endpoint …` |
| 目标拒绝 | `[Info] [<id>] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/freedom: failed to open connection to tcp:<host>:<port> > common/retry: [transport/internet/raw: failed to dial to dest > dial tcp <host>:<port>: connect: connection refused] > common/retry: all retry attempts failed` |
| 同上之后 | （无） |

26.12.22 重写 multiplex 后，旧客户端那条 `session 2 ends. > io: read/write on closed pipe`
日志点被删掉了：子流因拨号失败收尾时，官方只有「出站失败」一行，不再有会话级结束日志
（26.12.22 实测逐行确认）。上面这些行全部复用同一 session id。

客户端在子流失败时必须立刻收到 EOF（官方 `data: b''`），
rxray 原来既没有这些行，也会把客户端连接挂住（mux session 的 tx 被自己持有，END 帧关不掉）。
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
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 20301-20319
ECHO = 20304
REFUSED = 20303
SRV = {"official": 20301, "rxray": 20302}
CLI = {"official": 20311, "rxray": 20312}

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


def echo_srv(port, stop):
    sk = socket.socket()
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("127.0.0.1", port))
    sk.listen(8)
    sk.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = sk.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(3)
        try:
            d = c.recv(4096)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        c.close()
    sk.close()


def cfg(which):
    sport, cport = SRV[which], CLI[which]
    s = {"log": {"loglevel": "debug", "access": "none", "error": ""},
         "inbounds": [{"tag": "vl-in", "listen": "127.0.0.1", "port": sport, "protocol": "vless",
                       "settings": {"clients": [{"id": UU}], "decryption": "none"}}],
         "outbounds": [{"tag": "f", "protocol": "freedom",
                        "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                     "ip": ["127.0.0.0/8"]}]}}]}
    c = {"log": {"loglevel": "debug", "access": "none", "error": ""},
         "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                       "settings": {"udp": False}}],
         "outbounds": [{"tag": "vl", "protocol": "vless",
                        "settings": {
    "address": "127.0.0.1",
    "port": sport,
    "id": UU,
    "encryption": "none",
    "multiplex": {"maxInnerConns": 8}
},
                        "streamSettings": {"network": "tcp"}}]}
    return s, c


TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"^.*?\[Info\] \[(\d+)\] ")


def id_of(line):
    m = SID.search(line)
    return m.group(1) if m else None


def body(line):
    return re.sub(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ \[Info\] \[\d+\] ", "", line)


def run_case(which):
    sport, cport = SRV[which], CLI[which]
    s_cfg, c_cfg = cfg(which)
    d = tempfile.mkdtemp()
    json.dump(s_cfg, open(f"{d}/s.json", "w"))
    json.dump(c_cfg, open(f"{d}/c.json", "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    binp = OFFICIAL if which == "official" else RXRAY
    p1 = subprocess.Popen([binp, "run", "-c", f"{d}/s.json"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    p2 = subprocess.Popen([binp, "run", "-c", f"{d}/c.json"], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)

    def one(port, payload):
        out = {"reply": b"", "data": b"", "closed": False}
        try:
            s = socket.create_connection(("127.0.0.1", cport), timeout=4)
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + port.to_bytes(2, "big"))
            s.settimeout(4)
            out["reply"] = s.recv(64)
            s.sendall(payload)
            time.sleep(0.3)
            try:
                b = s.recv(64)
                out["data"] = b
                out["closed"] = (b == b"")
            except socket.timeout:
                out["closed"] = False
            s.close()
        except OSError as e:
            out["err"] = str(e)
        return out

    warm = one(ECHO, b"PING")
    time.sleep(0.5)
    refused = one(REFUSED, b"X")
    time.sleep(1.5)
    p2.terminate()
    p1.terminate()
    outs = []
    for p in (p2, p1):
        try:
            outs.append(p.communicate(timeout=8)[0])
        except subprocess.TimeoutExpired:
            p.kill()
            outs.append(p.communicate()[0])
    srv_lines = [l for l in outs[1].splitlines() if "[Info]" in l]
    return warm, refused, srv_lines


def main():
    stop = threading.Event()
    threading.Thread(target=echo_srv, args=(ECHO, stop), daemon=True).start()
    time.sleep(0.2)
    for which in ("official", "rxray"):
        warm, refused, lines = run_case(which)
        check(f"{which}: warm 子流回声", warm["data"] == b"ECHO:PING", f"got={warm}")
        check(f"{which}: refused 子流立即 EOF", refused["closed"] and refused["data"] == b"",
              f"got={refused}")

        want_req = "proxy/vless/multiplex: received request for tcp:127.0.0.1:20304"
        req = [l for l in lines if want_req in l]
        check(f"{which}: received request(warm)", len(req) == 1, f"got={req}")

        opened = [l for l in lines if l.split("] ", 3)[-1].startswith(
            "proxy/freedom: connection opened to tcp:127.0.0.1:20304, local endpoint 127.0.0.1:")]
        check(f"{which}: freedom connection opened(warm)",
              len(opened) == 1 and ", remote endpoint 127.0.0.1:20304" in opened[0], f"got={opened}")

        req2 = [l for l in lines if "proxy/vless/multiplex: received request for tcp:127.0.0.1:20303" in l]
        check(f"{which}: received request(refused)", len(req2) == 1, f"got={req2}")

        bad = [l for l in lines if "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/freedom: "
               "failed to open connection to tcp:127.0.0.1:20303 > common/retry: [transport/internet/raw: failed to dial to dest > "
               "dial tcp 127.0.0.1:20303: connect: connection refused] > common/retry: all retry attempts failed" in l]
        check(f"{which}: 出站失败行", len(bad) == 1, f"got={[body(x) for x in lines]}")

        # 26.12.22 删掉了会话级结束日志（`session N ends. > io: read/write on closed pipe`）。
        ends = [l for l in lines if "session " in l and " ends." in l]
        check(f"{which}: 无 session ends 行", ends == [], f"got={[body(x) for x in ends]}")

        if req2 and bad:
            check(f"{which}: 同一 session id", id_of(req2[0]) == id_of(bad[0]),
                  f"{id_of(req2[0])} vs {id_of(bad[0])}")
        else:
            check(f"{which}: 同一 session id", False, "缺少行")
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
