#!/usr/bin/env python3
"""socks4 / 4a 入站（批次 385），官方 `proxy/socks/protocol.go::handshake4`。

断言：
  1. SOCKS4 CONNECT → 回 `00 5a 00 00 00 00 00 00`，access `accepted tcp:<dst>`；
  2. SOCKS4a（ip=0.0.0.x + 域名）→ access 的 To 用域名；
  3. 非 CONNECT 命令 → 回 `00 5b ...`，access `rejected  proxy/socks: unsupported command: 2`；
  4. userid 没有 NUL 就断开 → access `rejected  EOF`（裸 EOF，不带包名前缀）；
  5. 只发 3 字节头 → `rejected  proxy/socks: insufficient header > unexpected EOF`；
  6. `mixed` 入站首字节 0x04 也走 socks4（官方 `firstbyte != 5 && != 4` 才转 http）。
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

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


def scenario(proto, port, backport, payload, read_resp=True):
    tmp = tempfile.mkdtemp()
    acc = os.path.join(tmp, "acc.log")
    tgt = socket.socket()
    tgt.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tgt.bind(("127.0.0.1", backport))
    tgt.listen(4)

    def echo():
        while True:
            try:
                c, _ = tgt.accept()
            except OSError:
                return
            try:
                c.sendall(c.recv(100))
            except Exception:
                pass
            finally:
                c.close()

    threading.Thread(target=echo, daemon=True).start()
    cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [{
            "tag": f"{proto}-in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": proto,
            "settings": {"auth": "noauth"},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([BIN, "run", "-c", path], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1.6)
    resp = b""
    try:
        s = socket.create_connection(("127.0.0.1", port), 3)
        s.settimeout(2)
        s.sendall(payload)
        if read_resp:
            try:
                resp = s.recv(8)
            except Exception:
                pass
        else:
            s.shutdown(socket.SHUT_WR)
        s.close()
    except Exception:
        pass
    time.sleep(1.2)
    proc.terminate()
    try:
        proc.communicate(timeout=5)
    except Exception:
        proc.kill()
    tgt.close()
    text = open(acc).read() if os.path.exists(acc) else ""
    return resp, [l.split(" ", 2)[2] for l in text.splitlines() if l]


def v4(cmd, port, ip=b"\x7f\x00\x00\x01", user=b"user\x00", dom=None):
    b = b"\x04" + bytes([cmd]) + port.to_bytes(2, "big") + ip + user
    if dom is not None:
        b += dom + b"\x00"
    return b


def main():
    resp, l = scenario("socks", 18881, 18882, v4(1, 18882), read_resp=True)
    check("v4-connect", resp[:2] == b"\x00\x5a" and len(resp) == 8
          and any("accepted tcp:127.0.0.1:18882 [socks-in >> direct]" in x for x in l),
          f"{resp.hex()} {l}")

    resp, l = scenario("socks", 18883, 18884,
                       v4(1, 18884, ip=b"\x00\x00\x00\x01", dom=b"localhost"), read_resp=True)
    check("v4a-domain", resp[:2] == b"\x00\x5a"
          and any("accepted tcp:localhost:18884 [socks-in >> direct]" in x for x in l),
          f"{resp.hex()} {l}")

    resp, l = scenario("socks", 18885, 18886, v4(2, 18886), read_resp=True)
    check("v4-bind-rejected", resp[:2] == b"\x00\x5b"
          and any("rejected  proxy/socks: unsupported command: 2" in x for x in l),
          f"{resp.hex()} {l}")

    resp, l = scenario("socks", 18887, 18888,
                       b"\x04\x01" + (18888).to_bytes(2, "big") + b"\x7f\x00\x00\x01",
                       read_resp=False)
    check("v4-userid-eof", any(x.endswith("rejected  EOF") for x in l), l)

    resp, l = scenario("socks", 18889, 18890, b"\x04\x01\x00", read_resp=False)
    check("v4-half-header", any(
        "rejected  proxy/socks: insufficient header > unexpected EOF" in x for x in l), l)

    # mixed 的 socks 部分（含 SOCKS4）：b469b D2 对齐官方——from/to 均带 `tcp:` 前缀、
    # to 为 `tcp:host:port`，detour 保留 `>> direct`。依据 b469 取证 A7
    # （artifacts/logs/b469-fore-mixed-xray-min.log:84：
    # `from tcp:127.0.0.1:59922 accepted tcp:127.0.0.1:24601 [mixed-in-min >> direct]`）。
    # 注意 mixed 的 HTTP 分支（CONNECT 用 `//host:port`、绝对 URI GET 用 `http://host:port/`）
    # 仍保持各自形态，不在此断言内。
    resp, l = scenario("mixed", 18891, 18892, v4(1, 18892), read_resp=True)
    check("mixed-v4", resp[:2] == b"\x00\x5a"
          and any("accepted tcp:127.0.0.1:18892 [mixed-in >> direct]" in x for x in l),
          f"{resp.hex()} {l}")

    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
