#!/usr/bin/env python3
"""批次 399：vless+tls 出站 TLS 层失败的三类文案。

官方（26.11.9 实测，loglevel=debug）：

| 场景 | 官方文本（`> proxy/vless/outbound: …` 之后） |
| --- | --- |
| 对端回明文（`HTTP/1.1 400 …`） | `common/retry: [tls: first record does not look like a TLS handshake] > common/retry: all retry attempts failed` |
| 对端连上就关 | `common/retry: [EOF] > common/retry: all retry attempts failed`（官方偶尔给 `[read tcp …: read: connection reset by peer EOF]`，两种都认） |
| 对端证书不受信（自签） | `common/retry: [transport/internet/tls: peer cert is invalid (against root CAs and verifyPeerCertByName)] > common/retry: all retry attempts failed` |

rxray 原来三处都不同：明文报 `tls: record too large`（先算长度再判 type）、
连上就关**完全静默**（retry 把底层 UnexpectedEof kind 传上来，被「EOF 静默」误吞）、
自签多一层 `unexpected error: ` 且缺 `transport/internet/tls: ` 前缀。
"""
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from _wait import wait_log_contains, wait_tcp_listen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 19941-19944
CASES = {"plain": 19941, "close": 19942, "selfsigned": 19943}
BASE_IN = 19951


def serve(kind, port, stop):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    ctx = None
    if kind == "selfsigned":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except OSError:
            break
        try:
            if kind == "plain":
                c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                time.sleep(0.1)
            elif kind == "selfsigned":
                c = ctx.wrap_socket(c, server_side=True)
                c.recv(64)
        except OSError:
            pass
        c.close()
    srv.close()


def cfg(port, inport):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": inport, "protocol": "http",
                      "settings": {}}],
        "outbounds": [{"tag": "vl", "protocol": "vless",
                       "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                               "users": [{"id": UU, "encryption": "none"}]}]},
                       "streamSettings": {"network": "tcp", "security": "tls",
                                          "tlsSettings": {"serverName": "example.com",
                                                          "verifyPeerCertByName": "example.com"}}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"],
                               "outboundTag": "vl"}]},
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


def run_case(bin_path, kind, port, inport):
    stop = threading.Event()
    threading.Thread(target=serve, args=(kind, port, stop), daemon=True).start()
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg(port, inport), f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    # 日志落文件而不是管道：并行（2 核抢）时官方进程起来得慢，固定 sleep 会在
    # 「还没进 accept」时就去连，随后断言拿到空列表 —— 并行 FAIL、串行过。
    out_f = tempfile.NamedTemporaryFile("w+", suffix=".out", delete=False)
    err_f = tempfile.NamedTemporaryFile("w+", suffix=".err", delete=False)
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=out_f,
                         stderr=err_f, env=env)
    wait_tcp_listen(inport, timeout=20.0)
    try:
        s = socket.create_connection(("127.0.0.1", inport), timeout=4)
        s.sendall(b"GET http://t.example/ HTTP/1.1\r\nHost: t.example\r\n\r\n")
        s.settimeout(3)
        try:
            s.recv(200)
        except OSError:
            pass
        s.close()
    except OSError:
        pass
    # 等这行真的出现再收尾，而不是「睡够固定秒数就认为写完了」。
    wait_log_contains([out_f.name], ["failed to process outbound traffic"], timeout=10.0)
    p.terminate()
    try:
        p.wait(timeout=8)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    out_f.flush()
    err_f.flush()
    out_f.seek(0)
    err_f.seek(0)
    out = out_f.read()
    err = err_f.read()
    out_f.close()
    err_f.close()
    os.unlink(out_f.name)
    os.unlink(err_f.name)
    os.unlink(f.name)
    stop.set()
    time.sleep(0.2)
    lines = [norm(l) for l in out.splitlines()
             if "failed to process outbound traffic" in l]
    return lines, err


OUT = "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination > "
WANT = {
    "plain": OUT + "common/retry: [tls: first record does not look like a TLS handshake] > common/retry: all retry attempts failed",
    "close": OUT + "common/retry: [EOF] > common/retry: all retry attempts failed",
    "selfsigned": OUT + "common/retry: [transport/internet/tls: peer cert is invalid (against root CAs and verifyPeerCertByName)] > common/retry: all retry attempts failed",
}


def official_close_ok(line):
    """官方「对端连上就关」这一格的写法取决于时序，不能逐字比。

    实测至少四种（内层错误的拼接顺序/次数取决于对端关得多快，纯时序）：
    - `[EOF]`（干净 FIN）
    - `[EOF read tcp a->b: read: connection reset by peer EOF]`（末次读被 RST）
    - `[EOF read tcp a->b: … EOF read tcp c->d: …]`（retry 窗口里试了两次，
      两次的底层错误被拼在一起）
    - `[read tcp a->b: read: connection reset by peer read tcp c->d: … EOF]`
      （前两次读先撞 RST，最后一次才拿到 EOF，括号内容不以 EOF 开头）

    结构是 `common/retry: [` + 若干 wrapped 读错误（EOF / reset by peer）+ `]`，
    所以按「前缀 + 后缀 + 内层属于关闭族」判定，不要求以 EOF 开头。rxray 自己固定
    收敛成 `[EOF]`，只对官方放宽。
    """
    prefix = OUT + "common/retry: ["
    tail = "] > common/retry: all retry attempts failed"
    if not (line.startswith(prefix) and line.endswith(tail)):
        return False
    inner = line[len(prefix):-len(tail)]
    return "EOF" in inner or "connection reset by peer" in inner


def main():
    for i, (kind, port) in enumerate(CASES.items()):
        inport = BASE_IN + i
        a, _ = run_case(OFFICIAL, kind, port, inport)
        b, b_err = run_case(RXRAY, kind, port + 100, inport + 100)
        check(f"官方: {kind} 只打 1 行", len(a) == 1, f"got={a}")
        check(f"rxray: {kind} 只打 1 行", len(b) == 1, f"got={b}")
        official_ok = official_close_ok(a[0]) if kind == "close" else a == [WANT[kind]]
        check(f"官方: {kind} 文本", len(a) == 1 and official_ok,
              f"\nwant={WANT[kind]}\ngot={a}")
        check(f"rxray: {kind} 文本", b == [WANT[kind]], f"\nwant={WANT[kind]}\ngot={b}")
        check(f"rxray: {kind} 无 stderr", "rxray:" not in b_err, f"stderr={b_err[-200:]}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
