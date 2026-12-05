#!/usr/bin/env python3
"""批次 436 hysteria 双端日志端到端：官方 pair 与 rxray pair 各跑一遍，逐条对照。

断言点（服务端，协议 `hysteria` 入站）：
  1. 有 `app/proxyman/inbound: creating stream worker on <addr>`（官方 hub.go 返回 net.Listener）；
  2. 无 `transport/internet/udp: listening UDP on`（hysteria 自己建 quic.Transport，不打 UDP 监听行）；
  3. 无 `hysteria: cc plan ...` / `hysteria: incoming quic connection` /
     `hysteria: auth ok` / `hysteria: tcp stream from`（这些是 rxray 早先的自造行）；
  4. 恰好一行 `[<id>] proxy/hysteria: tunnelling request to tcp:<echo>`（注意双 l 的 tunnelling）；
  5. 该行与 `[<同 id>] app/dispatcher: default route for tcp:<echo>` 同 id；
  6. access 行：`from <peer> accepted tcp:<echo> [hy-in >> direct] email: u1`
     （官方写到 `log.access` 指定的**文件**，且出站无 tag 时 Detour 整段消失）；
  7. TCP 回显仍正常。

断言点（客户端，`protocol: hysteria` 出站）：
  8. `[<id>] transport/internet: dialing to udp:<server>`（Debug，只在真拨号时一行）；
  9. `transport/internet/hysteria: ECHAccepted false`（Debug，逐字含空格）；
 10. `[<id>] proxy/hysteria: tunneling request to tcp:<echo> via TCP:<server>`（这里是单 l）；
 11. 无 `hysteria: cc plan`；
 12. 第二次请求复用 QUIC，不再打 `dialing to udp:` / `ECHAccepted`（连接复用语义）。
"""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
XRAY = os.path.join(ROOT, "bin", "xray")
BIN = os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"
AUTH = "hysecret"

BASE = 23681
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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, acc_path):
    return {
        "log": {"loglevel": "debug", "access": acc_path},
        "inbounds": [{
            "tag": "hy-in", "protocol": "hysteria", "listen": "127.0.0.1", "port": port,
            "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "hysteriaSettings": {"version": 2, "auth": AUTH},
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(socks_port, hy_port, acc_path):
    return {
        "log": {"loglevel": "debug", "access": acc_path},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": socks_port, "settings": {"udp": True}}],
        "outbounds": [{
            "tag": "hy-out", "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": hy_port},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": AUTH},
            },
        }],
    }


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(10)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def wait_port(p, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", p), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def socks_echo(socks_port, echo_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    s.sendall(payload)
    got = s.recv(64)
    s.close()
    return got == payload


def run_pair(label, srv_bin, cli_bin, hy_port, socks_port, echo_port):
    print(f"[{label}] hysteria={hy_port}")
    ready = threading.Event()
    echo = echo_server(echo_port, ready)
    ready.wait(3)
    srv_log_path = os.path.join(ROOT, "logs", f"b436-{label}-srv.log")
    cli_log_path = os.path.join(ROOT, "logs", f"b436-{label}-cli.log")
    srv_acc_path = os.path.join(ROOT, "logs", f"b436-{label}-srv-acc.log")
    cli_acc_path = os.path.join(ROOT, "logs", f"b436-{label}-cli-acc.log")
    for f in (srv_acc_path, cli_acc_path):
        if os.path.exists(f):
            os.unlink(f)
    os.makedirs(os.path.dirname(srv_log_path), exist_ok=True)
    srv = subprocess.Popen([srv_bin, "run", "-c", write_cfg(server_cfg(hy_port, srv_acc_path))],
                           stdout=open(srv_log_path, "w"), stderr=subprocess.STDOUT,
                           start_new_session=True)
    cli = None
    try:
        check(f"[{label}] 服务端启动", wait_udp(hy_port))
        cli = subprocess.Popen([cli_bin, "run", "-c", write_cfg(client_cfg(socks_port, hy_port, cli_acc_path))],
                               stdout=open(cli_log_path, "w"), stderr=subprocess.STDOUT,
                               start_new_session=True)
        check(f"[{label}] socks 监听", wait_port(socks_port))
        check(f"[{label}] 首请求回显", socks_echo(socks_port, echo_port, b"hello-hy"))
        time.sleep(0.8)
        check(f"[{label}] 次请求回显（连接复用）", socks_echo(socks_port, echo_port, b"hello-again"))
        time.sleep(0.8)
    finally:
        for p in (cli, srv):
            if p is not None and p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for p in (cli, srv):
            if p is None:
                continue
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        echo.close()
    time.sleep(0.3)

    srv_text = open(srv_log_path).read() if os.path.exists(srv_log_path) else ""
    cli_text = open(cli_log_path).read() if os.path.exists(cli_log_path) else ""
    srv_acc = open(srv_acc_path).read() if os.path.exists(srv_acc_path) else ""
    cli_acc = open(cli_acc_path).read() if os.path.exists(cli_acc_path) else ""
    verify_server(label, srv_text, srv_acc, hy_port, echo_port)
    verify_client(label, cli_text, cli_acc, hy_port, echo_port)


def wait_udp(port, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b"", ("127.0.0.1", port))
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def verify_server(label, text, acc, hy_port, echo_port):
    check(f"[{label}] 服务端有 stream worker 行",
          f"app/proxyman/inbound: creating stream worker on 127.0.0.1:{hy_port}" in text,
          text[-500:])
    check("[%s] 服务端无 UDP listening 行" % label,
          "transport/internet/udp: listening UDP" not in text)
    for absent in ("hysteria: cc plan", "hysteria: incoming quic connection",
                   "hysteria: auth ok", "hysteria: tcp stream from"):
        check(f"[{label}] 服务端无 `{absent}`", absent not in text, text[-600:])
    m = re.search(r"\[\d+\] proxy/hysteria: tunnelling request to tcp:127\.0\.0\.1:%d" % echo_port, text)
    check(f"[{label}] 服务端 tunnelling request 行（双 l）", m is not None, text[-600:])
    check(f"[{label}] 服务端不能出现单 l 的 tunneling",
          "proxy/hysteria: tunneling request" not in text)
    if m:
        sid = m.group(0).split("]")[0][1:]
        check(f"[{label}] dispatcher 行同 id",
              f"[{sid}] app/dispatcher: default route for tcp:127.0.0.1:{echo_port}" in text,
              text[-600:])
    pat = re.compile(
        r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} from 127\.0\.0\.1:\d+ "
        r"accepted tcp:127\.0\.0\.1:%d \[hy-in >> direct\] email: u1$" % echo_port
    )
    check(f"[{label}] 服务端 access 行（带 detour + email）",
          any(pat.match(l) for l in acc.splitlines()), acc)
    check(f"[{label}] 服务端 access 不落 stdout", "accepted tcp:" not in text, text[-400:])


def verify_client(label, text, acc, hy_port, echo_port):
    check(f"[{label}] 客户端有 dialing to udp:<server>",
          f"transport/internet: dialing to udp:127.0.0.1:{hy_port}" in text, text[-600:])
    check(f"[{label}] 客户端有 ECHAccepted false",
          "transport/internet/hysteria: ECHAccepted false" in text, text[-600:])
    check(f"[{label}] 客户端 tunneling request 行（单 l + via TCP）",
          re.search(r"\[\d+\] proxy/hysteria: tunneling request to tcp:127\.0\.0\.1:%d via TCP:127\.0\.0\.1:%d"
                    % (echo_port, hy_port), text) is not None, text[-600:])
    check(f"[{label}] 客户端无 cc plan 行", "hysteria: cc plan" not in text, text[-600:])
    pat = re.compile(
        r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} from tcp:127\.0\.0\.1:\d+ "
        r"accepted tcp:127\.0\.0\.1:%d \[socks-in >> hy-out\]$" % echo_port
    )
    check(f"[{label}] 客户端 socks access 行（带 detour）",
          any(pat.match(l) for l in acc.splitlines()), acc)
    # 第二条连接复用同一 QUIC：官方只在真拨号时打这两行。
    check(f"[{label}] 连接复用不再拨号",
          text.count("transport/internet/hysteria: ECHAccepted") == 1, text[-600:])
    check(f"[{label}] 连接复用不再打 dialing to udp:",
          text.count(f"transport/internet: dialing to udp:127.0.0.1:{hy_port}") == 1, text[-600:])


def main():
    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    run_pair("official", XRAY, XRAY, BASE, BASE + 1, BASE + 2)
    run_pair("rxray", BIN, BIN, BASE + 10, BASE + 11, BASE + 12)
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
