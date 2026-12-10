#!/usr/bin/env python3
"""同一个 sessionId 上重复 GET 的处理（官方 #7579 / `eb69714`）。

官方 master 的修法是给 `httpSession` 加一个 `atomic.Bool` 的 `isGETBound`，同一个
sessionId 上的第二个 GET 直接回错（patch 里写的是 `http.StatusForbidden`，即 403），
否则会重复 `Close()` 掉 `uploadQueue` 里那个 reader 触发 panic（issue #7578）。

`v26.11.9` 这个基线还没有这条。rxray 早先用另一种方式达到了同样效果：下行通道是
`Option`，`open_down` 里 `take()` 一次，第二个 GET 拿不到就回 `409 Conflict`。

本用例把两边都钉住，避免以后哪边悄悄改了：
  official（26.11.9）：同一 session 的 GET 一律 200（基线还没这条）
  rxray：第一次 200，之后 409

不需要真客户端：只发裸 HTTP/1.1 GET，看状态行。配置给 `xPaddingBytes` 一个非空范围，
否则请求会被 padding 校验挡在 method 分流之前（两边都回 400）。

# E2E_PORTS: 25320-25329
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PORT = 25320
SESSION = "dup-get-session"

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


def config():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "v",
                "listen": "127.0.0.1",
                "port": PORT,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": {
                        "path": "/up",
                        "mode": "packet-up",
                        "xPaddingBytes": "1-10",
                    },
                },
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


def get_status(timeout=5.0):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=timeout)
    try:
        req = f"GET /up/{SESSION}?x_padding=abcd HTTP/1.1\r\nHost: a\r\n\r\n"
        s.sendall(req.encode())
        s.settimeout(timeout)
        head = s.recv(200)
    except socket.timeout:
        return "<timeout>"
    finally:
        s.close()
    return head.split(b"\r\n")[0].decode(errors="replace")


def scenario(binary, tag, expect_dup_status):
    if not os.path.exists(binary):
        check(f"{tag}: 二进制存在", False, binary)
        return
    cfg = config()
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    log = open(f"/tmp/xhttp-dup-get-{tag}.log", "w")
    proc = subprocess.Popen([binary, "run", "-c", f.name], stdout=log, stderr=log)
    try:
        deadline = time.time() + 10
        up = False
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.5).close()
                up = True
                break
            except OSError:
                time.sleep(0.2)
        check(f"{tag}: 服务端起来了", up, f"{PORT} 连不上")

        first = get_status()
        check(f"{tag}: 第一个 GET 正常", first.startswith("HTTP/1.1 200"), first)

        second = get_status()
        if expect_dup_status is None:
            check(
                f"{tag}: 26.11.9 基线还没这条 —— 重复 GET 仍然 200",
                second.startswith("HTTP/1.1 200"),
                second,
            )
        else:
            check(
                f"{tag}: 同一 session 的重复 GET 被拒",
                expect_dup_status in second,
                f"拿到 {second!r}，期望含 {expect_dup_status}",
            )
            third = get_status()
            check(f"{tag}: 第三次 GET 同样被拒", expect_dup_status in third, third)

        check(f"{tag}: 没被重复 GET 打死", proc.poll() is None, f"进程退出 rc={proc.poll()}")
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        os.unlink(f.name)


def main():
    if not os.path.exists(RXRAY):
        print(f"缺 rxray 二进制：{RXRAY}")
        return 1
    scenario(OFFICIAL, "official", expect_dup_status=None)
    scenario(RXRAY, "rxray", expect_dup_status="409")
    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())