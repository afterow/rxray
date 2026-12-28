#!/usr/bin/env python3
"""socks 入站的 access 行 + 握手错误文本（批次 384）。

官方 `proxy/socks/server.go`：
  - 握手失败且 source 有效 → `from tcp:<peer> rejected  proxy/socks: <err>`（To 空 → 两空格）；
  - TCP CONNECT → `from tcp:<peer> accepted tcp:<dst> [<in >> out>]`（在 `DispatchLink` 之前挂）；
  - 未知 Socks 版本不写行（版本 switch 先于记录点）。

断言（逐字文本）：
  accepted / 认证成功；认证错密码；认证方法不匹配；半包头；
  未知版本无行；BIND；未知命令；UDP 未启用；非法 ATYP。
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


def scenario(case, port, backport):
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
    auth = case.startswith("auth")
    inb = {
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": ({"auth": "password", "accounts": [{"user": "u1", "pass": "p1"}]}
                     if auth else {"auth": "noauth"}),
    }
    cfg = {"log": {"loglevel": "warning", "access": acc},
           "inbounds": [inb],
           "outbounds": [{"tag": "direct", "protocol": "freedom"}]}
    path = os.path.join(tmp, "cfg.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([BIN, "run", "-c", path], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1.6)
    try:
        s = socket.create_connection(("127.0.0.1", port), 3)
        s.settimeout(2)
        req = b"\x05\x01\x00\x01\x7f\x00\x00\x01" + backport.to_bytes(2, "big")
        if case in ("authok", "authbad"):
            s.sendall(b"\x05\x01\x02")
            s.recv(2)
            pw = b"p1" if case == "authok" else b"xx"
            s.sendall(b"\x01\x02u1\x02" + pw)
            s.recv(2)
            if case == "authok":
                s.sendall(req)
                s.recv(10)
                s.sendall(b"hi")
                s.recv(10)
        elif case == "authnomatch":
            s.sendall(b"\x05\x01\x00")
            s.recv(4)
        elif case == "halfhdr":
            s.sendall(b"\x05")
        elif case == "badver":
            s.sendall(b"\x06\x01\x00")
        elif case == "bind":
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(b"\x05\x02\x00\x01\x7f\x00\x00\x01" + backport.to_bytes(2, "big"))
        elif case == "badcmd":
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(b"\x05\x09\x00\x01\x7f\x00\x00\x01" + backport.to_bytes(2, "big"))
        elif case == "udpdisable":
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(b"\x05\x03\x00\x01\x7f\x00\x00\x01" + backport.to_bytes(2, "big"))
        elif case == "badatyp":
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(b"\x05\x01\x00\x09\x7f\x00\x00\x01" + backport.to_bytes(2, "big"))
        elif case == "ok":
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(req)
            s.recv(10)
            s.sendall(b"hi")
            s.recv(10)
        try:
            s.recv(10)
        except Exception:
            pass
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
    return [l.split(" ", 2)[2] for l in text.splitlines() if l]


def has_line(lines, suffix, status="accepted"):
    return any(l.startswith("from tcp:") and suffix in l and f" {status} " in l for l in lines)


def main():
    l = scenario("ok", 18831, 18832)
    check("accepted-line", has_line(l, "accepted tcp:127.0.0.1:18832 [socks-in >> direct]"), l)

    l = scenario("authok", 18833, 18834)
    # 26.12.22 起账密认证成功的 access 行尾追加 `email: <user>`（noauth 场景不带）。
    check("auth-ok-line", has_line(l, "accepted tcp:127.0.0.1:18834 [socks-in >> direct] "
                                      "email: u1"
                                    ) and not any("email:" in x for x in l
                                                  if "accepted tcp:127.0.0.1:18834" not in x), l)

    l = scenario("authbad", 18835, 18836)
    check("auth-bad-line", any("rejected  proxy/socks: invalid username or password" in x for x in l), l)

    l = scenario("authnomatch", 18837, 18838)
    check("auth-method-mismatch", any("rejected  proxy/socks: no matching auth method" in x for x in l), l)

    l = scenario("halfhdr", 18839, 18840)
    check("half-header", any(
        "rejected  proxy/socks: insufficient header > unexpected EOF" in x for x in l), l)

    l = scenario("badver", 18841, 18842)
    check("unknown-version-silent", l == [], l)

    l = scenario("bind", 18843, 18844)
    check("bind-refused", any("rejected  proxy/socks: TCP bind is not supported." in x for x in l), l)

    l = scenario("badcmd", 18845, 18846)
    check("unknown-command", any("rejected  proxy/socks: unknown command 9" in x for x in l), l)

    l = scenario("udpdisable", 18847, 18848)
    check("udp-disabled", any("rejected  proxy/socks: UDP is not enabled." in x for x in l), l)

    l = scenario("badatyp", 18849, 18850)
    check("bad-atyp", any(
        "rejected  proxy/socks: failed to read address > common/protocol: unknown address type: 9" in x
        for x in l), l)

    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
