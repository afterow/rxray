#!/usr/bin/env python3
"""批次 403：freedom 的默认 finalRule（代理入站不得访问私网）与成功拨号日志。

官方（26.11.9 实测）：

| 场景 | 官方输出 |
| --- | --- |
| vless 入站 → freedom → `127.0.0.1` | `[Warning] [<id>] proxy/freedom: target blocked by a finalrule: tcp:127.0.0.1:20121, blackholing connection for 1m8s`（无回包） |
| 同上但 `finalRules: [{action:"allow", ip:["127.0.0.0/8"]}]` | `[Info] [<id>] proxy/freedom: connection opened to tcp:127.0.0.1:20121, local endpoint 127.0.0.1:41842, remote endpoint 127.0.0.1:20121` + 正常回声 |

rxray 原来两行都是 `eprintln!("rxray: freedom … (default private-ip policy)")`（stderr、无级别、无
`proxy/freedom` 包名、延迟固定 60s），且成功拨号完全没有 `connection opened to` 行。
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

# E2E_PORTS: 20101-20129
ECHO = 20121
SRV = {"official": 20101, "rxray": 20102}
SOCKS = {"official": 20111, "rxray": 20112}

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
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(3)
        try:
            d = c.recv(4096)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        c.close()
    s.close()


def freedom(allow_private):
    f = {"tag": "f", "protocol": "freedom"}
    if allow_private:
        f["settings"] = {"finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.0/8"]}]}
    return f


def srv_cfg(sport, allow_private):
    return {"log": {"loglevel": "debug", "access": "none", "error": ""},
            "inbounds": [{"tag": "vless-in", "listen": "127.0.0.1", "port": sport, "protocol": "vless",
                          "settings": {"clients": [{"id": UU}], "decryption": "none"}}],
            "outbounds": [freedom(allow_private)]}


def cli_cfg(sport, cport):
    return {"log": {"loglevel": "debug", "access": "none", "error": ""},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": cport, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [{"tag": "vl", "protocol": "vless",
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": sport,
                                                   "users": [{"id": UU, "encryption": "none"}]}]},
                           "streamSettings": {"network": "tcp"}}]}


TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d{6,}\]")
BLOCK = re.compile(r"^\[Notification\]?|^proxy/freedom: target blocked by a finalrule: "
                   r"tcp:127\.0\.0\.1:20121, blackholing connection for (\d+s|\d+m\d+s)$")
OPENED = re.compile(r"^proxy/freedom: connection opened to tcp:127\.0\.0\.1:20121, "
                    r"local endpoint 127\.0\.0\.1:\d+, remote endpoint 127\.0\.0\.1:20121$")


def norm(line):
    s = SID.sub("[<id>]", TS.sub("<ts>", line))
    s = s.replace("[Warning] ", "", 1).replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def run_case(which, allow_private):
    sport, cport = SRV[which], SOCKS[which]
    d = tempfile.mkdtemp()
    json.dump(srv_cfg(sport, allow_private), open(f"{d}/s.json", "w"))
    json.dump(cli_cfg(sport, cport), open(f"{d}/c.json", "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p1 = subprocess.Popen([OFFICIAL if which == "official" else RXRAY, "run", "-c", f"{d}/s.json"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", f"{d}/c.json"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    echo = b""
    try:
        s = socket.create_connection(("127.0.0.1", cport), timeout=5)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"PING")
        s.settimeout(4)
        try:
            echo = s.recv(100)
        except OSError:
            pass
        s.close()
    except OSError:
        pass
    time.sleep(1.5)
    p2.terminate()
    p1.terminate()
    try:
        out = p1.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        p1.kill()
        out = p1.communicate()[0]
    try:
        p2.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        p2.kill()
        p2.communicate()
    lines = [l for l in out.splitlines() if "proxy/freedom" in l]
    return lines, echo, out


def main():
    stop = threading.Event()
    threading.Thread(target=echo_srv, args=(ECHO, stop), daemon=True).start()
    time.sleep(0.2)
    for allow in (False, True):
        tag = "allow-private" if allow else "block-private"
        for which in ("official", "rxray"):
            lines, echo, raw = run_case(which, allow)
            n = [norm(x) for x in lines]
            if not allow:
                check(f"{which}: {tag} 一行 Warning", len(n) == 1 and BLOCK.match(n[0]) is not None,
                      f"got={n}")
                check(f"{which}: {tag} 无回包", echo == b"", f"got={echo!r}")
            else:
                check(f"{which}: {tag} connection opened 行",
                      len(n) == 1 and OPENED.match(n[0]) is not None, f"got={n}")
                check(f"{which}: {tag} 回声正常", echo == b"ECHO:PING", f"got={echo!r}")
            if which == "rxray":
                # 旧的 stderr 形式（`rxray: freedom finalRules block …` / `(default private-ip policy)`）必须消失。
                check(f"rxray: {tag} 无旧 stderr 文案",
                      "rxray: freedom" not in raw and "private-ip policy" not in raw, f"raw={raw[-200:]}")
    stop.set()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
