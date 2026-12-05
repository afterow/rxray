#!/usr/bin/env python3
"""批次 392：出站失败的日志行（`app/proxyman/outbound: ... failed to process outbound traffic`）。

官方在 `app/proxyman/outbound/handler.go` 里
`errors.New("failed to process outbound traffic").Base(err)` + `errors.LogInfo`，
`errors` 包会自动补调用者路径，所以前缀**重复两次**；包名是 Go 包路径而不是协议名
（`proxy/vless/outbound`、`proxy/shadowsocks_2022`）。rxray 早先只往 stderr 打
`rxray: proxy error: …`，官方 stderr 是空的。

这个脚本对 8 种出站（freedom / shadowsocks / shadowsocks-2022 / trojan / vless / vmess /
socks / http）各打一个死端口，比较两侧的 Info 行（时间戳与 session id 归一化），
并断言：503 报文一致、stderr 不再有 `proxy error`、成功转发的正常路径不产生该行。
"""
import json
import os
import re
import socket
import subprocess
import threading
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "27848739-7e62-4138-9fd3-098a63964b6b"

# 入站端口 19201+，死端口 19291+（避开 testenv 其它脚本的 18xxx/19xxx 段）。
IN_PORTS = {"free": 19201, "ss": 19202, "ss22": 19203, "tj": 19204,
            "vl": 19205, "vm": 19206, "sk": 19207, "ht": 19208}
OK_PORT = 19209  # 成功路径：freedom -> 本地 echo，验证正常转发不产生失败行
DEAD = 19294
ALIVE = 19299
SERVERS = {"ss": 19291, "ss22": 19292, "tj": 19293, "vl": 19295, "vm": 19296,
           "sk": 19297, "ht": 19298}

CFG = {
    "log": {"loglevel": "info"},
    "inbounds": [{"tag": "http-" + n, "listen": "127.0.0.1", "port": p, "protocol": "http"}
                 for n, p in IN_PORTS.items()]
    + [{"tag": "http-ok", "listen": "127.0.0.1", "port": OK_PORT, "protocol": "http"}],
    "outbounds": [
        {"tag": "free", "protocol": "freedom", "settings": {}},
        {"tag": "ok", "protocol": "freedom", "settings": {}},
        {"tag": "ss", "protocol": "shadowsocks", "settings": {"servers": [
            {"address": "127.0.0.1", "port": SERVERS["ss"], "method": "aes-128-gcm", "password": "p"}]}},
        {"tag": "ss22", "protocol": "shadowsocks", "settings": {"servers": [
            {"address": "127.0.0.1", "port": SERVERS["ss22"], "method": "2022-blake3-aes-128-gcm",
             "password": "AAAAAAAAAAAAAAAAAAAAAA=="}]}},
        {"tag": "tj", "protocol": "trojan", "settings": {"servers": [
            {"address": "127.0.0.1", "port": SERVERS["tj"], "password": "p"}]}},
        {"tag": "vl", "protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": SERVERS["vl"], "users": [{"id": UU, "encryption": "none"}]}]}},
        {"tag": "vm", "protocol": "vmess", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": SERVERS["vm"], "users": [{"id": UU, "security": "aes-128-gcm"}]}]}},
        {"tag": "sk", "protocol": "socks", "settings": {"servers": [
            {"address": "127.0.0.1", "port": SERVERS["sk"]}]}},
        {"tag": "ht", "protocol": "http", "settings": {"servers": [
            {"address": "127.0.0.1", "port": SERVERS["ht"]}]}},
    ],
    "routing": {"rules": [
        {"type": "field", "inboundTag": ["http-free"], "outboundTag": "free"},
        {"type": "field", "inboundTag": ["http-ss"], "outboundTag": "ss"},
        {"type": "field", "inboundTag": ["http-ss22"], "outboundTag": "ss22"},
        {"type": "field", "inboundTag": ["http-tj"], "outboundTag": "tj"},
        {"type": "field", "inboundTag": ["http-vl"], "outboundTag": "vl"},
        {"type": "field", "inboundTag": ["http-vm"], "outboundTag": "vm"},
        {"type": "field", "inboundTag": ["http-sk"], "outboundTag": "sk"},
        {"type": "field", "inboundTag": ["http-ht"], "outboundTag": "ht"},
        {"type": "field", "inboundTag": ["http-ok"], "outboundTag": "ok"}]},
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
    return SID.sub("[<id>]", TS.sub("<ts>", line))


def run(bin_path):
    """起一个进程（官方或 rxray），打完 8 个死端口 + 1 条成功路径，回收日志。"""
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(CFG, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    try:
        return _drive(p)
    finally:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
        os.unlink(f.name)


def _drive(p):
    time.sleep(1.5)
    echo = socket.socket()
    echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo.bind(("127.0.0.1", ALIVE))
    echo.listen(8)
    echo.settimeout(0.2)
    stop = threading.Event()

    def serve_echo():
        while not stop.is_set():
            try:
                c, _ = echo.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                c.recv(4096)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except OSError:
                pass
            finally:
                c.close()

    t = threading.Thread(target=serve_echo, daemon=True)
    t.start()
    res = {}
    try:
        for n, port in IN_PORTS.items():
            s = socket.create_connection(("127.0.0.1", port), timeout=20)
            s.settimeout(20)
            s.sendall(b"GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: h\r\n\r\n" % DEAD)
            t0 = time.time()
            try:
                first = s.recv(60)
            except OSError:
                first = b"<timeout>"
            res[n] = (time.time() - t0, first)
            s.close()
        s = socket.create_connection(("127.0.0.1", OK_PORT), timeout=10)
        s.settimeout(10)
        s.sendall(b"GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: h\r\n\r\n" % ALIVE)
        try:
            ok_resp = s.recv(60)
        except OSError:
            ok_resp = b"<timeout>"
        s.close()
    finally:
        stop.set()
        t.join(2)
        echo.close()
    p.terminate()
    out, err = p.communicate(timeout=10)
    lines = [norm(l.split(" ", 2)[-1]) for l in out.decode(errors="replace").splitlines()
             if "failed to process outbound traffic" in l]
    return res, lines, err.decode(errors="replace"), ok_resp


def main():
    a_res, a_lines, a_err, a_ok = run(OFFICIAL)
    b_res, b_lines, b_err, b_ok = run(RXRAY)

    want = {
        "free": "proxy/freedom: failed to open connection to tcp:127.0.0.1:%d" % DEAD,
        "ss": "proxy/shadowsocks: failed to find an available destination",
        "ss22": "proxy/shadowsocks_2022: failed to find an available destination",
        "tj": "proxy/trojan: failed to find an available destination",
        "vl": "proxy/vless/outbound: failed to find an available destination",
        "vm": "proxy/vmess/outbound: failed to find an available destination",
        "sk": "proxy/socks: failed to find an available destination",
        "ht": "proxy/http: failed to find an available destination",
    }
    prefix = "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > "
    check("official: 8 行日志", len(a_lines) == 8, f"got={len(a_lines)}")
    check("rxray: 8 行日志", len(b_lines) == 8, f"got={len(b_lines)}")
    for n in IN_PORTS:
        hit = [l for l in b_lines if prefix + want[n] in l]
        check(f"rxray: {n} 行文本", len(hit) == 1, f"hit={hit}")
    check("两侧失败行集合相同", sorted(a_lines) == sorted(b_lines),
          f"\noff={a_lines}\nrx={b_lines}")
    check("官方 stderr 空", a_err.strip() == "", f"stderr={a_err[-200:]}")
    check("rxray stderr 无 proxy error", "proxy error" not in b_err, f"stderr={b_err[-200:]}")
    for n in IN_PORTS:
        at, ar = a_res[n]
        bt, br = b_res[n]
        check(f"{n}: 503 报文一致",
              ar.startswith(b"HTTP/1.1 503") and br.startswith(b"HTTP/1.1 503"),
              f"{ar[:30]!r}/{br[:30]!r}")
        slow = 2.0 if n in ("vl", "vm") else 1.0
        check(f"{n}: 耗时 ~{slow}s", abs(bt - at) < 0.35 and abs(bt - slow) < 0.35,
              f"off={at:.2f} rx={bt:.2f}")
    check("成功路径 200", a_ok.startswith(b"HTTP/1.1 200") and b_ok.startswith(b"HTTP/1.1 200"),
          f"{a_ok[:30]!r}/{b_ok[:30]!r}")
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
