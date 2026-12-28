#!/usr/bin/env python3
"""header-custom TCP 侧 `local_*` / `remote_*` 元数据跨实现端到端。

官方 `tcpCustomServerConn.Read` / `tcpCustomClientConn.Wrap` 都用
`newEvalContextWithAddrs(LocalAddr(), RemoteAddr())` 建求值上下文；因此序列里可以
直接引用 `remote_port` / `local_port`。rxray 之前客户端只填 remote（且靠解析出站地址
得到，域名地址会解析失败），服务端完全没填。

本脚本用「客户端写 be16(remote_port)、服务端读 be16(local_port)」这一对齐关系做双向
互测：只有两侧都按真实 socket 地址填元数据，2 字节握手才可能对上。

  A. rxray 出站 → 官方入站（出站地址写 `localhost`，逼客户端走 peer_addr 而不是字符串解析）
  B. 官方出站 → rxray 入站（验证入站侧 LocalAddr/RemoteAddr 注入）
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
CERT = os.path.join(TESTENV, "certs", "h3.crt")
KEY = os.path.join(TESTENV, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"
UUID = "b2c3d4e5-6789-4abc-8def-0123456789ab"

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("  PASS " if cond else "  FAIL ") + name + (f" {detail}" if detail else ""))


def hc_cfg(port_name):
    expr = {"op": "be16", "args": [{"metadata": port_name}]}
    return {
        "type": "header-custom",
        "settings": {
            "clients": [[{"transform": expr}]],
            "servers": [[{"transform": expr}]],
            "errors": [],
        },
    }


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def socks_connect(host, port, socks_port, timeout=8):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def vless_in(cfg_port, masks, tag="vless-in"):
    return {
        "tag": tag,
        "listen": "127.0.0.1",
        "port": cfg_port,
        "protocol": "vless",
        "settings": {"clients": [{"id": UUID}], "decryption": "none"},
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
            **({"finalmask": {"tcp": masks}} if masks else {}),
        },
    }


def vless_out(addr, port, masks, tag="vless-out"):
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
    "address": addr,
    "port": port,
    "id": UUID,
    "encryption": "none"
},
        "streamSettings": {
            "network": "tcp",
            # 服务端只监听 127.0.0.1；保留 localhost 域名拨号，同时避开 Runner 优先返回 ::1。
            "sockopt": {"domainStrategy": "UseIPv4"},
            "security": "tls",
            "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h2"]},
            **({"finalmask": {"tcp": masks}} if masks else {}),
        },
    }


def socks_in(port):
    return {"tag": "socks-in", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": True}}


def run_side(label, server_bin, server_cfg, client_bin, client_cfg, socks_port, echo_port, log_tag):
    tdir = tempfile.mkdtemp(prefix="hcmeta-")
    srv_path = os.path.join(tdir, "srv.json")
    cli_path = os.path.join(tdir, "cli.json")
    open(srv_path, "w").write(json.dumps(server_cfg, indent=2))
    open(cli_path, "w").write(json.dumps(client_cfg, indent=2))
    env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.join(ROOT, "testenv/bin"))
    srv_log = open(os.path.join(ROOT, "testenv/logs", f"hcmeta-{log_tag}-srv.log"), "w")
    cli_log = open(os.path.join(ROOT, "testenv/logs", f"hcmeta-{log_tag}-cli.log"), "w")
    srv = subprocess.Popen([server_bin, "-c", srv_path], stdout=srv_log, stderr=subprocess.STDOUT, env=env)
    time.sleep(0.5)
    cli = subprocess.Popen([client_bin, "-c", cli_path], stdout=cli_log, stderr=subprocess.STDOUT, env=env)
    try:
        ok = wait_port(socks_port, 15)
        check(f"[{label}] socks 已监听", ok)
        if not ok:
            return
        s = socks_connect("127.0.0.1", echo_port, socks_port)
        s.sendall(b"meta-ok")
        s.settimeout(10)
        got = s.recv(64)
        s.close()
        check(f"[{label}] 元数据握手后回显正确", got == b"meta-ok", repr(got))
    finally:
        for p in (cli, srv):
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                p.kill()
        srv_log.close()
        cli_log.close()


def main():
    os.makedirs(os.path.join(ROOT, "testenv/logs"), exist_ok=True)
    ready = threading.Event()
    threading.Thread(target=echo_server, args=(12497, ready), daemon=True).start()
    ready.wait(5)

    # A. rxray 出站（地址用域名 localhost）→ 官方入站
    srv_cfg = {
        "log": {"loglevel": os.environ.get("HCLOG", "warning")},
        "inbounds": [vless_in(12495, [hc_cfg("local_port")])],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}],
    }
    cli_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [socks_in(12496)],
        "outbounds": [vless_out("localhost", 12495, [hc_cfg("remote_port")])],
    }
    run_side("rxray出站→官方入站", OFFICIAL, srv_cfg, RXRAY, cli_cfg, 12496, 12497, "rx2go")

    # B. 官方出站 → rxray 入站
    srv_cfg2 = {
        "log": {"loglevel": os.environ.get("HCLOG", "warning")},
        "inbounds": [vless_in(12498, [hc_cfg("local_port")])],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}],
    }
    cli_cfg2 = {
        "log": {"loglevel": "warning"},
        "inbounds": [socks_in(12499)],
        "outbounds": [vless_out("localhost", 12498, [hc_cfg("remote_port")])],
    }
    run_side("官方出站→rxray入站", RXRAY, srv_cfg2, OFFICIAL, cli_cfg2, 12499, 12497, "go2rx")

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n结果: {passed} passed, {len(results) - passed} failed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
