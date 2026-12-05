#!/usr/bin/env python3
"""出站拨号 5 次指数退避 + socks/http 出站 `servers` 写法（批次 389）。

官方 `common/retry.ExponentialBackoff(5, 100)` 分布在每个出站的 dial 处
（freedom / http / socks / shadowsocks / trojan），退避序列 0/100/200/300/400ms，
失败错误为 `common/retry: [<err>] > common/retry: all retry attempts failed`。
同时官方 socks/http 出站配置认 `servers:[{address,port,users}]`，必须恰好一个成员。
"""
import json, os, socket, subprocess, sys, tempfile, time

BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")
P_HTTP = 19041
P_HTTP2 = 19042
P_HTTP_SS = 19044
P_HTTP_TJ = 19045
P_HTTP_VL = 19046
P_HTTP_VM = 19047
DEAD_SS = 19094
DEAD_TJ = 19095
DEAD_VL = 19096
DEAD_VM = 19097
UU = "27848739-7e62-4138-9fd3-098a63964b6b"
P_SOCKS_IN = 19043
DEAD = 19099
LIVE = 19098


def start(cfg, err_path):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.abspath("testenv/bin"))
    with open(err_path, "wb") as err:
        p = subprocess.Popen([BIN, "run", "-c", f.name], stdout=subprocess.DEVNULL,
                             stderr=err, env=env)
    time.sleep(1.3)
    return p, f.name


def http_get(port, host_port):
    s = socket.create_connection(("127.0.0.1", port), timeout=9)
    s.settimeout(9)
    s.sendall(("GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n"
               % (host_port, host_port)).encode())
    t0 = time.time()
    buf = b""
    try:
        while True:
            b = s.recv(4096)
            if not b:
                break
            buf += b
    except OSError:
        buf += b"<timeout>"
    el = time.time() - t0
    s.close()
    return el, buf


def socks_connect(port, dst):
    s = socket.create_connection(("127.0.0.1", port), timeout=9)
    s.settimeout(9)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    t0 = time.time()
    s.sendall(b"\x05\x01\x00\x01" + dst + b"\x00\x50")
    reply = s.recv(64)
    handshake = time.time() - t0
    t1 = time.time()
    try:
        rest = s.recv(64)
    except OSError:
        rest = b"<err>"
    closed = time.time() - t1
    s.close()
    return handshake, reply, closed, rest


def main():
    fails = [0]
    total = [0]

    def check(name, ok, detail=""):
        total[0] += 1
        print(("ok   " if ok else "FAIL ") + name + ("  " + str(detail) if not ok else ""))
        if not ok:
            fails[0] += 1

    base = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "http-in", "listen": "127.0.0.1", "port": P_HTTP, "protocol": "http"},
            {"tag": "http-in2", "listen": "127.0.0.1", "port": P_HTTP2, "protocol": "http"},
            {"tag": "socks-in", "listen": "127.0.0.1", "port": P_SOCKS_IN, "protocol": "socks",
             "settings": {"udp": False}},
            {"tag": "http-ss", "listen": "127.0.0.1", "port": P_HTTP_SS, "protocol": "http"},
            {"tag": "http-tj", "listen": "127.0.0.1", "port": P_HTTP_TJ, "protocol": "http"},
            {"tag": "http-vl", "listen": "127.0.0.1", "port": P_HTTP_VL, "protocol": "http"},
            {"tag": "http-vm", "listen": "127.0.0.1", "port": P_HTTP_VM, "protocol": "http"},
        ],
        "outbounds": [
            {"tag": "out-socks", "protocol": "socks",
             "settings": {"servers": [{"address": "127.0.0.1", "port": DEAD}]}},
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "ss", "protocol": "shadowsocks", "settings": {"servers": [
                {"address": "127.0.0.1", "port": DEAD_SS, "method": "aes-128-gcm", "password": "p"}]}},
            {"tag": "tj", "protocol": "trojan", "settings": {"servers": [
                {"address": "127.0.0.1", "port": DEAD_TJ, "password": "p"}]}},
            {"tag": "vl", "protocol": "vless", "settings": {"vnext": [
                {"address": "127.0.0.1", "port": DEAD_VL, "users": [{"id": UU, "encryption": "none"}]}]}},
            {"tag": "vm", "protocol": "vmess", "settings": {"vnext": [
                {"address": "127.0.0.1", "port": DEAD_VM, "users": [{"id": UU, "security": "aes-128-gcm"}]}]}},
        ],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["http-in"], "outboundTag": "direct"},
            {"type": "field", "inboundTag": ["http-ss"], "outboundTag": "ss"},
            {"type": "field", "inboundTag": ["http-tj"], "outboundTag": "tj"},
            {"type": "field", "inboundTag": ["http-vl"], "outboundTag": "vl"},
            {"type": "field", "inboundTag": ["http-vm"], "outboundTag": "vm"},
        ]},
    }
    err = tempfile.mktemp(suffix=".log")
    srv = subprocess.Popen(["python3", "-c", "import socket,sys\n"
                            "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                            "s.bind(('127.0.0.1',%d));s.listen(8)\n"
                            "sys.stdout.write('up');sys.stdout.flush()\n"
                            "import time\nwhile True:\n c,_=s.accept();c.close()" % LIVE],
                           stdout=subprocess.PIPE)
    srv.stdout.read(2)
    procs = []
    try:
        p, cf = start(base, err)
        procs.append((p, cf))

        # 1) freedom 死端口：5 次退避后 503，总耗时约 1s。
        el, body = http_get(P_HTTP, DEAD)
        check("freedom-retry-time", 0.85 <= el <= 1.8, el)
        check("freedom-503", body == (
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
            b"Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n"), body)

        # 2) 默认出站是 socks（`servers` 写法）：说明该出站被注册，同样退避。
        el2, body2 = http_get(P_HTTP2, DEAD)
        check("socks-out-registered", b"503 Service Unavailable" in body2, body2[:60])
        check("socks-out-retry-time", 0.85 <= el2 <= 1.8, el2)

        # 3) 正常 freedom 不重试：连本地存活端口应 < 0.5s。
        el3, _ = http_get(P_HTTP, LIVE)
        check("freedom-fast-ok", el3 < 0.5, el3)

        # 3b) shadowsocks / trojan 出站同样是 5 次退避（官方各 client.go 的
        # `retry.ExponentialBackoff(5, 100)`），失败后由 http 入站回 503。
        el_ss, body_ss = http_get(P_HTTP_SS, 19090)
        check("ss-out-retry-time", 0.85 <= el_ss <= 1.8, el_ss)
        check("ss-out-503", b"503 Service Unavailable" in body_ss, body_ss[:60])
        el_tj, body_tj = http_get(P_HTTP_TJ, 19090)
        check("trojan-out-retry-time", 0.85 <= el_tj <= 1.8, el_tj)
        check("trojan-out-503", b"503 Service Unavailable" in body_tj, body_tj[:60])

        # 3c) vless / vmess 出站的步长是 200ms（`ExponentialBackoff(5, 200)`，约 2.0s）。
        el_vl, body_vl = http_get(P_HTTP_VL, 19090)
        check("vless-out-retry-time", 1.8 <= el_vl <= 3.0, el_vl)
        check("vless-out-503", b"503 Service Unavailable" in body_vl, body_vl[:60])
        el_vm, body_vm = http_get(P_HTTP_VM, 19090)
        check("vmess-out-retry-time", 1.8 <= el_vm <= 3.0, el_vm)
        check("vmess-out-503", b"503 Service Unavailable" in body_vm, body_vm[:60])

        # 4) socks 入站先回 success（不等出站），出站退避结束后才关连接。
        hs, reply, closed, rest = socks_connect(P_SOCKS_IN, b"\x7f\x00\x00\x01")
        check("socks-in-fast-success", hs < 0.3, hs)
        check("socks-in-reply", reply[:2] == b"\x05\x00", reply)
        check("socks-out-close-after-retry", 0.85 <= closed <= 1.8, closed)
        check("socks-in-no-payload", rest == b"", rest)

        # 5) 没有 `non existing outTag` 警告（`servers` 写法被识别）。
        warn = open(err, "rb").read().decode(errors="replace")
        check("no-missing-outbound", "non existing outTag" not in warn, warn[-200:])
    finally:
        srv.terminate()
        for p, cf in procs:
            p.terminate()
            p.wait(timeout=5)
            os.unlink(cf)

    # 6) `servers` 两个成员：Build 期报官方文案，进程直接退出。
    bad = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": P_HTTP, "protocol": "http"}],
        "outbounds": [{"tag": "out-socks", "protocol": "socks", "settings": {"servers": [
            {"address": "127.0.0.1", "port": 1080},
            {"address": "127.0.0.1", "port": 1081},
        ]}}],
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(bad, f)
    f.close()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.abspath("testenv/bin"))
    r = subprocess.run([BIN, "run", "-c", f.name], capture_output=True, timeout=20, env=env)
    os.unlink(f.name)
    out = (r.stdout + r.stderr).decode(errors="replace")
    check("servers-two-members-exit", r.returncode != 0, r.returncode)
    check("servers-two-members-text",
          'SOCKS settings: "servers" should have one and only one member. Multiple endpoints in '
          '"servers" should use multiple SOCKS outbounds and routing balancer instead' in out,
          out[-300:])
    # 7) http 出站同样的 `servers` 校验（错误文案用 HTTP 标签）。
    bad["outbounds"][0]["protocol"] = "http"
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(bad, f)
    f.close()
    r = subprocess.run([BIN, "run", "-c", f.name], capture_output=True, timeout=20, env=env)
    os.unlink(f.name)
    out = (r.stdout + r.stderr).decode(errors="replace")
    check("http-servers-two-members-text",
          'HTTP settings: "servers" should have one and only one member. Multiple endpoints in '
          '"servers" should use multiple HTTP outbounds and routing balancer instead' in out,
          out[-300:])
    try:
        os.unlink(err)
    except OSError:
        pass
    print("RESULT ok=%d fail=%d" % (total[0] - fails[0], fails[0]))
    return 1 if fails[0] else 0


if __name__ == "__main__":
    sys.exit(main())
