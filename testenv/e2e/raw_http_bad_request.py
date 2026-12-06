#!/usr/bin/env python3
"""9-314 RAW `header.type: http` 的 400 伪装响应（批次 298）。

官方 `tcpHeaderReader`：剥掉一个完整 HTTP 请求头后，vless 的首字节必须是 0x00；
否则回一固定 400 序列再关连接。其中 `Date` 用**本地时区的年月日时分秒但字面写 GMT**
（Go `time.Now().Format(http.TimeFormat)`），批次 298 修正了 rxray 的 UTC 换算与星期错位。

A. 首字节 0x01（非 vless version）→ 400 序列；
B. 首字节 0x00 后接垃圾（uuid 不匹配）→ 无任何响应；
C/D 同 A/B，用官方二进制对照。

端口：vless 12700。
"""
import json
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
PORT = 12700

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


CFG = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "vless", "port": PORT, "listen": "127.0.0.1", "tag": "in",
                  "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                  "streamSettings": {"network": "tcp", "tcpSettings": {"header": {"type": "http"}}}}],
    "outbounds": [{"protocol": "freedom", "tag": "direct"}],
}

HDR = b"GET / HTTP/1.1\r\nHost: www.baidu.com\r\nUser-Agent: x\r\nAccept: */*\r\n\r\n"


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
    time.sleep(1.5)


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


def probe(payload):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    try:
        s.sendall(HDR + payload)
        s.settimeout(3)
        out = b""
        try:
            while len(out) < 400:
                d = s.recv(4096)
                if not d:
                    break
                out += d
        except OSError:
            pass
        return out
    finally:
        s.close()


def run_case(name_bad, name_silent, binary):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    procs.append(subprocess.Popen([binary, "run", "-c", write_cfg(CFG)], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    up = wait_port(PORT)
    if not up:
        killall()
        check(name_bad, False, "port not up")
        check(name_silent, False, "port not up")
        return
    bad = probe(b"\x01garbage")
    silent = probe(b"\x00garbage")
    killall()
    expect = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: private\r\nContent-Length: 0\r\nDate: "
    check(name_bad, bad.startswith(expect) and bad.endswith(b"GMT\r\n\r\n"), f"data={bad[:80]!r}")
    check(name_silent, silent == b"", f"data={silent[:80]!r}")


def main():
    try:
        print("== A/B. rxray ==")
        run_case("[rxray-nonzero] 回 400 序列", "[rxray-zero] 无响应", BIN)
        print("== C/D. 官方对照 ==")
        run_case("[official-nonzero] 回 400 序列", "[official-zero] 无响应", OFFICIAL)
    finally:
        killall()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
