#!/usr/bin/env python3
# E2E_PORTS: 26621-26629
"""IPv6 目标的日志文本：官方一律 `tcp:[::1]:<port>`，本仓曾写成 `tcp:::1:<port>`。

官方 `common/net/address.go:165` 的 `ipv6Address.String()` 返回 `"[" + ip + "]"`，
`Destination.NetAddr()/String()` 只是 `Address.String()+":"+Port.String()`，所以所有
`tcp:`/`udp:` 目标串对 v6 都带方括号（域名与 IPv4 原样）。

本用例走最常见的链路 `socks 入站 + freedom 出站`，目标 `[::1]:<echo>`，把两侧日志里
这 5 类行剥掉时间戳与 session id 后逐行比对：
  1. `proxy/socks: TCP Connect request to tcp:<dest>`
  2. `app/dispatcher: default route for tcp:<dest>`
  3. `transport/internet/raw: dialing TCP to tcp:<dest>`
  4. `from tcp:<src> accepted tcp:<dest>`（access 行）
  5. `proxy/freedom: connection opened to tcp:<dest>, local endpoint …, remote endpoint …`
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
SOCKS_PORT = 26621
ECHO6_PORT = 26623

MARKERS = (
    "proxy/socks: TCP Connect request to",
    "app/dispatcher: default route for",
    "transport/internet/raw: dialing TCP to",
    "accepted tcp:",
    "proxy/freedom: connection opened to",
)

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def start_echo6():
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("::1", ECHO6_PORT))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                # 直接回显：客户端不会先写，等 recv 会卡死。
                c.sendall(b"hi")
                c.close()
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return srv


def build_cfg():
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


def connect_v6_target():
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + ECHO6_PORT.to_bytes(2, "big"))
    rep = s.recv(22)
    data = b""
    s.settimeout(5)
    try:
        data = s.recv(16)
    except socket.timeout:
        pass
    s.close()
    return rep[1] if len(rep) >= 2 else None, data


def normalize(line):
    line = re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+", "", line)
    # session id、临时端口、时间戳都是每次跑都不一样，抹成占位符后才能逐字比
    line = re.sub(r"^(\[(?:Info|Warning|Debug|Error)\]) \[\d+\]", r"\1 [ID]", line)
    line = re.sub(r"\[::1\]:\d+", "[::1]:PORT", line)
    line = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", line)
    return line


def collect(label, binary):
    log_path = os.path.join(ROOT, "logs", f"ipv6-log-{label}.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    log = open(log_path, "w")
    proc = subprocess.Popen([binary, "run", "-c", CFG_PATH], stdout=log, stderr=log, text=True)
    try:
        deadline = time.time() + 15
        up = False
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=1):
                    up = True
                    break
            except OSError:
                time.sleep(0.2)
        if not up:
            return None, None, "起不来"
        code, data = connect_v6_target()
        time.sleep(0.6)
        return code, data, None
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def pick(label):
    text = open(os.path.join(ROOT, "logs", f"ipv6-log-{label}.log"), errors="replace").read()
    out = []
    for raw in text.splitlines():
        norm = normalize(raw)
        if any(m in norm for m in MARKERS):
            out.append(norm)
    return out


def main():
    global CFG_PATH
    if not os.path.exists(BIN):
        print(f"缺少 {BIN}，先 cargo build --profile dev")
        return 1
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方参照：{OFFICIAL}（可用 XRAY_OFFICIAL_BIN 指定）")
        return 1

    srv = start_echo6()
    workdir = tempfile.mkdtemp(prefix="ipv6-log-")
    CFG_PATH = os.path.join(workdir, "socks-freedom.json")
    with open(CFG_PATH, "w") as f:
        json.dump(build_cfg(), f, indent=2)

    results = {}
    for label, binary in (("rxray", BIN), ("official", OFFICIAL)):
        print(f"[{label}] sockets+ 目标 [::1]:{ECHO6_PORT}")
        code, data, err = collect(label, binary)
        check(f"{label} 连接成功（REP=0）", code == 0, f"REP={code} {err or ''}")
        check(f"{label} 收到回显", data == b"hi", f"data={data!r}")
        results[label] = pick(label)

    srv.close()

    lines_off = results["official"]
    lines_rx = results["rxray"]
    check("官方日志里追加了方括号（参照物本身对）", any("[::1]" in l for l in lines_off), f"{lines_off}")
    check(
        "rxray 日志里没有裸 v6（`tcp:::1:`）",
        not any("tcp:::1" in l or "udp:::1" in l for l in lines_rx),
        f"{[l for l in lines_rx if 'tcp:::1' in l]}",
    )
    # 只比文本本身：两侧 access 行与 freedom 行的先后顺序本仓与官方不同（另有专测），
    # 这里按多重集比较，聚焦「方括号」这一件事。
    check(
        "两侧这 5 类行文本一致（忽略行序）",
        sorted(lines_rx) == sorted(lines_off),
        f"\n    rxray={sorted(lines_rx)}\n    official={sorted(lines_off)}",
    )

    print(f"\n结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
