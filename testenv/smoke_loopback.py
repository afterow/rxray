#!/usr/bin/env python3
"""本机回环冒烟：socks→freedom / vless / vmess / trojan / socks-udp / vless+tls 各跑一次真实取回。

不依赖官方 xray 二进制和 testenv 里那套固定端口，纯本地自环，适合改完内核后先跑一遍：
    python3 testenv/smoke_loopback.py [--bin target/debug/rxray] [--only vless,tls]

做法：起一个 python http.server 当目标站点、一个 UDP echo 当 UDP 目标，再为每条协议起一对
rxray（服务端 + 客户端），用 curl 或自实现的 socks5 UDP ASSOCIATE 取回并比对内容。
"""
import argparse
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

UUID = "11111111-1111-1111-1111-111111111111"
PASSWORD = "pass123"
BODY = "rxray-smoke-ok"

# 服务端 relay 默认阻断私有/保留地址（与官方 `getDefaultFinalRule` 一致），
# 自环测试必须在 freedom 出站显式放行 loopback 与内网段，否则 127.0.0.1 目标会被
# blackhole。注意：`--noproxy ""` 必须保留，`--noproxy "*"` 会让 curl 直接绕过 -x。
# 已知未支持：xhttp 的默认模式 stream-one 需要 H2 双工复用，本仓目前只有
# packet-up / stream-up 两条 H1 子通路（见 README「已知限制」）。
KNOWN_UNSUPPORTED = {"vless+xhttp"}

SELF_LOOP_ALLOW = {"finalRules": [{"action": "allow",
                                   "ip": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "fd00::/8"]}]}
UDP_BODY = b"rxray-udp-ok"

# 明文传输层：同一份 streamSettings 同时用于服务端入站与客户端出站。
# 不测 h2（network: h2）：上游已移除 HTTP 传输，改用 XHTTP 的 stream-one H2/H3。
TRANSPORTS = {
    "ws": {"network": "ws", "wsSettings": {"path": "/ws"}},
    "grpc": {"network": "grpc", "grpcSettings": {"serviceName": "gsvc"}},
    "httpupgrade": {"network": "httpupgrade",
                    "httpupgradeSettings": {"host": "localhost", "path": "/hu"}},
    # 特性级变体：xhttp 的包模式与流模式、ws 的 early data
    "xhttp-packetup": {"network": "xhttp",
                       "xhttpSettings": {"path": "/xhp", "mode": "packet-up"}},
    "xhttp-streamup": {"network": "xhttp",
                       "xhttpSettings": {"path": "/xhs", "mode": "stream-up"}},
    "ws-early": {"network": "ws", "wsSettings": {"path": "/wse", "maxEarlyData": 2048}},
}

HERE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(HERE, "certs", "h3.crt")
KEY = os.path.join(HERE, "certs", "h3.key")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def write_cfg(path: str, obj: dict) -> str:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    return path


def cert_pin(path: str) -> str:
    """证书 DER 的 sha256，供 pinnedPeerCertSha256 使用（allowInsecure 已被上游移除）。"""
    der = ssl.PEM_cert_to_DER_cert(open(path, encoding="ascii").read())
    return hashlib.sha256(der).hexdigest()


def tls_settings(server: bool) -> dict:
    if server:
        return {"network": "tcp", "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]}}
    return {"network": "tcp", "security": "tls",
            "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": cert_pin(CERT)}}


def server_cfg(proto: str, port: int, tls: bool = False, stream: dict = None,
               flow: str = "") -> dict:
    if proto == "vless":
        client = {"id": UUID}
        if flow:
            client["flow"] = flow
        settings = {"clients": [client], "decryption": "none"}
    elif proto == "vmess":
        settings = {"clients": [{"id": UUID, "alterId": 0}]}
    elif proto == "trojan":
        settings = {"clients": [{"password": PASSWORD}]}
    else:
        raise ValueError(proto)
    inbound = {"tag": f"{proto}-in", "listen": "127.0.0.1", "port": port,
               "protocol": proto, "settings": settings}
    if stream is not None:
        inbound["streamSettings"] = stream
    elif tls:
        inbound["streamSettings"] = tls_settings(True)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [inbound],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": SELF_LOOP_ALLOW}],
    }


def client_cfg(proto: str, in_port: int, out_port: int, tls: bool = False,
               udp: bool = False, stream: dict = None, flow: str = "") -> dict:
    if proto == "vless":
        user = {"id": UUID, "encryption": "none"}
        if flow:
            user["flow"] = flow
        outbound = {"protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": out_port, "users": [user]}]}}
    elif proto == "vmess":
        outbound = {"protocol": "vmess", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": out_port,
             "users": [{"id": UUID, "security": "auto", "alterId": 0}]}]}}
    elif proto == "trojan":
        outbound = {"protocol": "trojan", "settings": {"servers": [
            {"address": "127.0.0.1", "port": out_port, "password": PASSWORD}]}}
    else:
        raise ValueError(proto)
    outbound["tag"] = f"{proto}-out"
    if stream is not None:
        outbound["streamSettings"] = stream
    elif tls:
        outbound["streamSettings"] = tls_settings(False)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": in_port,
             "protocol": "socks", "settings": {"auth": "noauth", "udp": udp}}
        ],
        "outbounds": [outbound],
    }


def hysteria_server_cfg(port: int) -> dict:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "hy-in", "listen": "127.0.0.1", "port": port, "protocol": "hysteria",
            "settings": {"version": 2, "users": [{"email": "u1", "auth": PASSWORD}]},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"alpn": ["h3"],
                                "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "hysteriaSettings": {"version": 2},
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": SELF_LOOP_ALLOW}],
    }


def hysteria_client_cfg(in_port: int, out_port: int) -> dict:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": in_port,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{
            "tag": "hy-out", "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": out_port},
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {"serverName": "localhost", "alpn": ["h3"],
                                "pinnedPeerCertSha256": cert_pin(CERT)},
                "hysteriaSettings": {"version": 2, "auth": PASSWORD},
            },
        }],
    }


def direct_cfg(socks_port: int, udp: bool = False) -> dict:
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": udp}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": SELF_LOOP_ALLOW}],
    }


def start_udp_echo() -> tuple:
    """起一个 UDP echo：收到什么就回 UDP_BODY + 原样内容。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    def loop() -> None:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                return
            if not data:
                return
            sock.sendto(UDP_BODY + data, addr)

    threading.Thread(target=loop, daemon=True).start()
    return port, sock


def socks5_udp_roundtrip(socks_port: int, target_port: int, payload: bytes) -> bytes:
    """走一遍 socks5 UDP ASSOCIATE，把 payload 发给 127.0.0.1:target_port，返回响应负载。"""
    tcp = socket.create_connection(("127.0.0.1", socks_port), 5)
    tcp.settimeout(5)
    tcp.sendall(b"\x05\x01\x00")
    if tcp.recv(2) != b"\x05\x00":
        tcp.close()
        return b""
    tcp.sendall(b"\x05\x03\x00\x01" + b"\x00" * 6)
    resp = tcp.recv(10)
    if len(resp) < 10 or resp[1] != 0 or resp[3] != 1:
        tcp.close()
        return b""
    relay_ip = socket.inet_ntoa(resp[4:8])
    relay_port = int.from_bytes(resp[8:10], "big")
    if relay_ip in ("0.0.0.0", "::"):
        relay_ip = "127.0.0.1"
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(6)
    header = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big")
    u.sendto(header + payload, (relay_ip, relay_port))
    try:
        data, _ = u.recvfrom(4096)
    except socket.timeout:
        data = b""
    u.close()
    tcp.close()
    if len(data) < 4 or data[3] != 1:
        return data
    return data[10:]


def http_via_socks(socks_port: int, web_port: int) -> str:
    try:
        out = subprocess.run(
            ["curl", "-s", "--noproxy", "", "--max-time", "8",
             "-x", f"socks5h://127.0.0.1:{socks_port}",
             f"http://127.0.0.1:{web_port}/index.txt"],
            capture_output=True, text=True, timeout=15)
        return out.stdout
    except subprocess.TimeoutExpired:
        return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join("target", "debug", "rxray"))
    ap.add_argument("--only", default="", help="只跑指定用例，逗号分隔，如 vless,tls")
    ap.add_argument("--keep-known", action="store_true",
                    help="连已知未支持的用例一起跑（默认 SKIP）")
    args = ap.parse_args()
    binary = os.path.abspath(args.bin)
    if not os.path.exists(binary):
        print(f"找不到可执行文件：{binary}（先 cargo build）", file=sys.stderr)
        return 2
    only = {s.strip() for s in args.only.split(",") if s.strip()}

    work = tempfile.mkdtemp(prefix="rxray-smoke-")
    procs = []
    try:
        www = os.path.join(work, "www")
        os.makedirs(www)
        with open(os.path.join(www, "index.txt"), "w", encoding="utf-8") as f:
            f.write(BODY)
        web_port = free_port()
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "http.server", str(web_port), "--bind", "127.0.0.1"],
            cwd=www, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if not wait_port(web_port):
            print("目标 http 服务没起来", file=sys.stderr)
            return 1

        udp_port, udp_sock = start_udp_echo()
        cases = []

        def add_http(name: str, cfgs: list, port: int, expect_ok: bool = True) -> None:
            def verify() -> bool:
                got = http_via_socks(port, web_port).strip()
                ok = (got == BODY) == expect_ok
                if not ok:
                    print(f"    got={got[:60]!r} expect_ok={expect_ok}", file=sys.stderr)
                return ok
            cases.append((name, cfgs, port, verify))

        socks_port = free_port()
        add_http("socks→freedom", [write_cfg(os.path.join(work, "direct.json"), direct_cfg(socks_port))], socks_port)

        for proto in ("vless", "vmess", "trojan"):
            srv_port, cli_port = free_port(), free_port()
            srv = write_cfg(os.path.join(work, f"{proto}-srv.json"), server_cfg(proto, srv_port))
            cli = write_cfg(os.path.join(work, f"{proto}-cli.json"), client_cfg(proto, cli_port, srv_port))
            add_http(proto, [srv, cli], cli_port)

        # socks UDP ASSOCIATE → freedom → 本地 UDP echo
        udp_socks = free_port()
        cases.append(("socks-udp→freedom",
                      [write_cfg(os.path.join(work, "udp.json"), direct_cfg(udp_socks, udp=True))],
                      udp_socks,
                      lambda: socks5_udp_roundtrip(udp_socks, udp_port, b"ping") == UDP_BODY + b"ping"))

        # vless over TLS（用 testenv/certs 里的 localhost 自签证书）
        tls_srv, tls_cli = free_port(), free_port()
        srv = write_cfg(os.path.join(work, "tls-srv.json"), server_cfg("vless", tls_srv, tls=True))
        cli = write_cfg(os.path.join(work, "tls-cli.json"), client_cfg("vless", tls_cli, tls_srv, tls=True))
        add_http("vless+tls", [srv, cli], tls_cli)

        # XTLS Vision（flow=xtls-rprx-vision，必须配 TLS）
        vi_srv, vi_cli = free_port(), free_port()
        srv = write_cfg(os.path.join(work, "vision-srv.json"),
                        server_cfg("vless", vi_srv, tls=True, flow="xtls-rprx-vision"))
        cli = write_cfg(os.path.join(work, "vision-cli.json"),
                        client_cfg("vless", vi_cli, vi_srv, tls=True, flow="xtls-rprx-vision"))
        add_http("vless+vision", [srv, cli], vi_cli)

        # hysteria：QUIC over UDP，服务端另占一个 UDP 端口
        hy_srv, hy_cli = free_udp_port(), free_port()
        srv = write_cfg(os.path.join(work, "hy-srv.json"), hysteria_server_cfg(hy_srv))
        cli = write_cfg(os.path.join(work, "hy-cli.json"), hysteria_client_cfg(hy_cli, hy_srv))
        add_http("hysteria", [srv, cli], hy_cli)

        # 明文传输层：ws / grpc / h2 / xhttp，协议固定用 vless
        # xhttp 的默认 mode 是 stream-one，它必须跑在 HTTP/2（或 H3）上，明文 H1
        # 下建不出双工流，所以这一条单独用 TLS + ALPN h2 承载；packet-up /
        # stream-up 两种子模式仍是明文 H1，已在下面统一循环里覆盖。
        xh_srv, xh_cli = free_port(), free_port()
        xh_stream_srv = {
            "network": "xhttp", "security": "tls",
            "tlsSettings": {"alpn": ["h2"],
                            "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
            "xhttpSettings": {"path": "/xh"},
        }
        xh_stream_cli = {
            "network": "xhttp", "security": "tls",
            "tlsSettings": {"serverName": "localhost", "alpn": ["h2"],
                            "pinnedPeerCertSha256": cert_pin(CERT)},
            "xhttpSettings": {"path": "/xh"},
        }
        srv = write_cfg(os.path.join(work, "xhttp-stream-one-srv.json"),
                        server_cfg("vless", xh_srv, stream=xh_stream_srv))
        cli = write_cfg(os.path.join(work, "xhttp-stream-one-cli.json"),
                        client_cfg("vless", xh_cli, xh_srv, stream=xh_stream_cli))
        add_http("vless+xhttp", [srv, cli], xh_cli)

        for tname, stream in TRANSPORTS.items():
            srv_port, cli_port = free_port(), free_port()
            srv = write_cfg(os.path.join(work, f"{tname}-srv.json"),
                            server_cfg("vless", srv_port, stream=dict(stream)))
            cli = write_cfg(os.path.join(work, f"{tname}-cli.json"),
                            client_cfg("vless", cli_port, srv_port, stream=dict(stream)))
            add_http(f"vless+{tname}", [srv, cli], cli_port)

        # 出站链：客户端 socks 入站 → socks 出站 → 上一跳 socks 入站 → freedom
        hop1, hop2 = free_port(), free_port()
        up = write_cfg(os.path.join(work, "hop1.json"), direct_cfg(hop1))
        mid = write_cfg(os.path.join(work, "hop2.json"), {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": hop2,
                          "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [{"tag": "socks-out", "protocol": "socks",
                           "settings": {"servers": [{"address": "127.0.0.1", "port": hop1}]}}],
        })
        add_http("socks-out", [up, mid], hop2)

        # 出站链：客户端 socks 入站 → http 出站 → 上一跳 http 入站 → freedom
        php1, php2 = free_port(), free_port()
        http_up = write_cfg(os.path.join(work, "http-up.json"), {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": php1,
                          "protocol": "http", "settings": {"auth": "noauth"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": SELF_LOOP_ALLOW}],
        })
        http_cli = write_cfg(os.path.join(work, "http-cli.json"), {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": php2,
                          "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [{"tag": "http-out", "protocol": "http",
                           "settings": {"servers": [{"address": "127.0.0.1", "port": php1}]}}],
        })
        add_http("http-out", [http_up, http_cli], php2)

        # freedom 路由规则：finalRules 只在服务端 relay 路径生效，因此用 vless 服务端承载
        # 一组放行、一组拦截 127.0.0.0/8，验证规则引擎真的生效
        for rule_name, action_name, expect_ok in (("allow", "allow", True), ("block", "block", False)):
            rsrv, rcli = free_port(), free_port()
            srv = server_cfg("vless", rsrv)
            srv["outbounds"][0]["settings"] = {
                "finalRules": [{"action": action_name, "ip": ["127.0.0.0/8"]}]
            }
            srv_path = write_cfg(os.path.join(work, f"fr-{rule_name}-srv.json"), srv)
            cli_path = write_cfg(os.path.join(work, f"fr-{rule_name}-cli.json"),
                                 client_cfg("vless", rcli, rsrv))
            add_http(f"freedom-{rule_name}", [srv_path, cli_path], rcli, expect_ok=expect_ok)

        if only:
            cases = [c for c in cases if any(o in c[0] for o in only)]

        failed = []
        skipped = []
        for idx, (name, cfgs, port, verify) in enumerate(cases):
            if name in KNOWN_UNSUPPORTED and not args.keep_known:
                skipped.append(name)
                print(f"SKIP  {name}（已知未支持，--keep-known 可强制运行）")
                continue
            started = []
            logs = []
            for cfg in cfgs:
                lp = os.path.join(work, f"case{idx}-{len(logs)}.log")
                fh = open(lp, "w", encoding="utf-8")
                logs.append((lp, fh))
                p = subprocess.Popen([binary, "run", "-c", cfg],
                                     stdout=fh, stderr=subprocess.STDOUT)
                started.append(p)
                procs.append(p)
            ok = wait_port(port)
            passed = False
            if ok:
                # 个别传输（h2）握手就绪比 socks 端口晚一点，失败后再给一次机会
                for attempt in range(2):
                    if attempt:
                        time.sleep(0.8)
                    if verify():
                        passed = True
                        break
            if passed:
                print(f"PASS  {name}")
            else:
                print(f"FAIL  {name}")
                failed.append(name)
                for lp, fh in logs:
                    fh.flush()
                    with open(lp, encoding="utf-8", errors="replace") as f:
                        tail = f.read().splitlines()[-6:]
                    print(f"  -- {os.path.basename(lp)} --")
                    for line in tail:
                        print("     " + line)
            for p in started:
                p.terminate()
            for p in started:
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                procs.remove(p)
            for _, fh in logs:
                fh.close()

        udp_sock.close()
        if failed:
            print("失败：" + "、".join(failed))
            return 1
        summary = f"全部通过（{len(cases) - len(skipped)} 个用例"
        if skipped:
            summary += f"，{len(skipped)} 个已知未支持跳过"
        print(summary + "）")
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())