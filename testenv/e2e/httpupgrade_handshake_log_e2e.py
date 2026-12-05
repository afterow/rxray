#!/usr/bin/env python3
"""批次 396：httpupgrade 入站握手失败的日志行与 path 校验。

官方 `transport/internet/httpupgrade` 的三类文本（26.11.9 实测）：

| 场景 | 官方文本 |
| --- | --- |
| path 不匹配 | `transport/internet/httpupgrade: failed to handle request > transport/internet/httpupgrade: bad path: /bad` |
| 缺 `Upgrade: websocket` | `transport/internet/httpupgrade: failed to handle request > transport/internet/httpupgrade: unrecognized request` |
| 连头都没发完就断 | `transport/internet/httpupgrade: failed to handle request > EOF` |

与 ws 的两点不同：httpupgrade 不需要 `Sec-WebSocket-Key`（只发 Upgrade/Connection 就能握手成功），
而且半开连接的 EOF **要打印**，内层就是裸 `EOF`（ws 那条是静默）。

rxray 原来**没有 path 校验**（`/bad` 会被当成正常连接交给 vless），且错误一律往 stderr 打
`rxray: httpupgrade error from <peer>: …`。本批补上 path 校验、把错误改走 logsink，并去掉
`[<id>]` 前缀（官方这条是 transport 层日志，没有 session id）。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 19601-19604
PORTS = {"badpath": 19601, "noupgrade": 19602, "nokey": 19603, "empty": 19604}

REQUEST = {
    "badpath": "GET /bad HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    "noupgrade": "GET /hu HTTP/1.1\r\nHost: h\r\n\r\n",
    "nokey": "GET /hu HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    "empty": "",
}

CFG = {
    "log": {"loglevel": "debug", "access": "none", "error": ""},
    "inbounds": [{"tag": "in-" + n, "listen": "127.0.0.1", "port": p, "protocol": "vless",
                  "settings": {"clients": [{"id": UU}], "decryption": "none"},
                  "streamSettings": {"network": "httpupgrade",
                                     "httpupgradeSettings": {"path": "/hu"}}}
                 for n, p in PORTS.items()],
    "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
}

TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d{6,}\]")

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


def norm(line):
    s = SID.sub("[<id>]", TS.sub("<ts>", line))
    s = s.replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def run(bin_path):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(CFG, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    lines = []
    ends = []
    try:
        time.sleep(1.6)
        for n, port in PORTS.items():
            s = socket.create_connection(("127.0.0.1", port), timeout=4)
            if REQUEST[n]:
                s.sendall(REQUEST[n].encode())
                s.settimeout(2)
                try:
                    s.recv(200)
                except OSError:
                    pass
                # nokey 这一例对方握手成功会回 101 并转进 vless：多等一会再关，否则
                # 服务端写响应对上已关的连接会得到 `write: broken pipe`（官方同样如此，
                # 但那属于竞态，不该被断言固定下来）。
                if n == "nokey":
                    # 读干净 101 再半关写端：直接 close 会因未读数据触发 RST，服务端读到的是
                    # `read: connection reset by peer` 而不是 `EOF`（官方也一样，属于竞态）。
                    s.settimeout(0.8)
                    try:
                        while s.recv(4096):
                            pass
                    except OSError:
                        pass
                    try:
                        s.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    time.sleep(0.5)
            else:
                time.sleep(0.3)
            s.close()
        time.sleep(1.0)
    finally:
        p.terminate()
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        os.unlink(f.name)
    for l in out.decode(errors="replace").splitlines():
        if "transport/internet/httpupgrade:" in l and "listening" not in l:
            lines.append(norm(l))
        elif "app/proxyman/inbound: connection ends" in l:
            ends.append(norm(l))
    return sorted(lines), sorted(ends), err.decode(errors="replace")


WANT = {
    "badpath": "transport/internet/httpupgrade: failed to handle request > "
               "transport/internet/httpupgrade: bad path: /bad",
    "noupgrade": "transport/internet/httpupgrade: failed to handle request > "
                 "transport/internet/httpupgrade: unrecognized request",
    "empty": "transport/internet/httpupgrade: failed to handle request > EOF",
}


def main():
    a_lines, a_ends, a_err = run(OFFICIAL)
    b_lines, b_ends, b_err = run(RXRAY)
    check("官方: 3 行 httpupgrade 日志", len(a_lines) == 3, f"got={a_lines}")
    check("rxray: 3 行 httpupgrade 日志", len(b_lines) == 3, f"got={b_lines}")
    for n, want in WANT.items():
        check(f"官方: {n} 行文本", want in a_lines, f"\nwant={want}\ngot={a_lines}")
        check(f"rxray: {n} 行文本", want in b_lines, f"\nwant={want}\ngot={b_lines}")
    check("两侧 httpupgrade 行集合相同", a_lines == b_lines, f"\noff={a_lines}\nrx={b_lines}")
    check("无 [<id>] 前缀（transport 层日志）",
          not any(l.startswith("[<id>]") for l in b_lines), f"got={b_lines}")
    # nokey：两侧都握手成功，之后各打一条 connection ends
    check("官方: nokey 走到 vless 后 EOF",
          any("connection ends > EOF" in l for l in a_ends), f"got={a_ends}")
    check("rxray: nokey 走到 vless 后 EOF",
          any("connection ends > EOF" in l for l in b_ends), f"got={b_ends}")
    check("connection ends 条数两侧一致", len(a_ends) == len(b_ends),
          f"off={a_ends}\nrx={b_ends}")
    check("官方 stderr 空", a_err.strip() == "", f"stderr={a_err[-200:]}")
    check("rxray stderr 无 httpupgrade error", "httpupgrade error" not in b_err,
          f"stderr={b_err[-200:]}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
