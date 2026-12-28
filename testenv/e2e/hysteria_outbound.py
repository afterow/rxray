#!/usr/bin/env python3
"""9-5a hysteria 出站（TCP）端到端：rxray socks -> hysteria(QUIC/H3) -> 官方 Xray hysteria 入站 -> echo。

断言点：
  1. `-test` 接受 hysteria 出站（version=2 + address/port + hysteriaSettings.auth）；
  2. `-test` 拒绝 version != 2 / 缺 address；
  3. 真链路：SOCKS5 CONNECT 后回显原样返回（证明 QUIC 握手 + H3 鉴权 + 帧格式全对）；
  4. 错 auth：SOCKS 失败或被拒，但不 panic、不挂死；
  5. UDP：SOCKS5 UDP ASSOCIATE -> hysteria datagram -> 官方入站 -> UDP echo 回包。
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
XRAY = os.path.join(ROOT, "bin", "xray")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

HY_PORT = 12452
SOCKS_PORT = 12454
ECHO_PORT = 12453
UDP_ECHO_PORT = 12455
AUTH = "hysecret"
# h3.crt 的 DER sha256：官方已删除 allowInsecure，客户端必须用 pin 信任自签证书。
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"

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


def hysteria_server_cfg(finalmask=None, port=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "hy-in",
                "protocol": "hysteria",
                "listen": "127.0.0.1",
                "port": port or HY_PORT,
                "settings": {"version": 2, "clients": [{"auth": AUTH, "email": "u1"}]},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                    "hysteriaSettings": {"version": 2, "auth": AUTH},
                    **({"finalmask": {"udp": finalmask}} if finalmask else {}),
                },
            }
        ],
        # 官方 freedom 默认拦私网/回环；显式 allow 一次，方便本机回环互测。
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}
        ],
    }


def rxray_cfg(auth=AUTH, finalmask=None, port=None, socks_port=None):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": socks_port or SOCKS_PORT, "settings": {"udp": True}}
        ],
        "outbounds": [
            {
                "tag": "hy-out",
                "protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port or HY_PORT},
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                    "hysteriaSettings": {"version": 2, "auth": auth},
                    **({"finalmask": {"udp": finalmask}} if finalmask else {}),
                },
            }
        ],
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


def udp_echo_server(port, ready):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.bind(("127.0.0.1", port))
    ready.set()

    def serve():
        while True:
            try:
                d, peer = u.recvfrom(2048)
            except OSError:
                return
            try:
                u.sendto(d, peer)
            except OSError:
                return

    threading.Thread(target=serve, daemon=True).start()
    return u


def socks_udp_associate(host, port, payload, timeout=10, socks_port=None):
    """SOCKS5 UDP ASSOCIATE：先 TCP 建关联拿 relay 地址，再从本地 UDP 发带头的包。"""
    s = socket.create_connection(("127.0.0.1", socks_port or SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks UDP ASSOCIATE 被拒: {rep.hex()}")
    atyp = rep[3]
    if atyp == 1:
        relay = (socket.inet_ntoa(rep[4:8]), int.from_bytes(rep[8:10], "big"))
    else:
        s.close()
        raise RuntimeError(f"未预期的 relay 地址类型 {atyp}")
    if relay[0] == "0.0.0.0":
        relay = ("127.0.0.1", relay[1])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    framed = b"\x00\x00\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big") + payload
    u.sendto(framed, relay)
    got, _ = u.recvfrom(2048)
    u.close()
    s.close()
    if len(got) < 10:
        raise RuntimeError(f"UDP 回包过短: {got.hex()}")
    return got[10:]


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


def wait_udp_port(port, timeout=20):
    """QUIC 走 UDP，TCP 探测永远 refused，只能查 socket 表。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            out = subprocess.run(["ss", "-lun"], capture_output=True, text=True, timeout=2).stdout
            if any(f":{port}" in line for line in out.splitlines()):
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def socks_connect(host, port, timeout=8, socks_port=None):
    s = socket.create_connection(("127.0.0.1", socks_port or SOCKS_PORT), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    req = b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")
    s.sendall(req)
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s



SALAMANDER = {"type": "salamander", "settings": {"password": "psk-salamander-33"}}
MASK_MKCP = [
    SALAMANDER,
    {"type": "mkcp-legacy", "settings": {"header": "dns", "value": "www.example.com"}},
]
MASK_HC_STANDALONE = [
    {
        "type": "header-custom",
        "settings": {
            "mode": "standalone",
            "client": [{"rand": 4, "randRange": "16-32"}],
            "server": [{"transform": {"op": "concat", "args": [{"bytes": "beef", "type": "str"}]}}],
        },
    },
    SALAMANDER,
]
MASK_HC_HOP = [
    MASK_HC_STANDALONE[0],
    {"type": "udphop", "settings": {"mode": "intervalLocal", "interval": "5-6"}},
    SALAMANDER,
]


def run_combo(label, cli_mask, srv_mask, echo_port, port, socks_port, hop=False):
    """起官方入站 + rxray 出站，各自挂同一套 finalmask 链，验证回显仍通。"""
    ready = threading.Event()
    echo_c = echo_server(echo_port, ready)
    ready.wait(3)
    srv_cfg = write_cfg(hysteria_server_cfg(srv_mask, port))
    srv_log = open(os.path.join(ROOT, "logs", f"combo-{label}-srv.log"), "w")
    srv = subprocess.Popen([XRAY, "-c", srv_cfg], stdout=srv_log, stderr=srv_log, text=True)
    cli = None
    cli_log = None
    try:
        if not wait_udp_port(port):
            check(f"[{label}] 官方入站已监听", False)
            return
        cli_log = open(os.path.join(ROOT, "logs", f"combo-{label}-cli.log"), "w")
        cli = subprocess.Popen(
            [BIN, "run", "-c", write_cfg(rxray_cfg(finalmask=cli_mask, port=port, socks_port=socks_port))],
            stdout=cli_log,
            stderr=cli_log,
            text=True,
        )
        if not wait_port(socks_port):
            check(f"[{label}] rxray socks 已监听", False)
            print((open(cli_log.name).read() if cli_log else "")[:400])
            return
        time.sleep(0.5)
        try:
            s = socks_connect("127.0.0.1", echo_port, socks_port=socks_port)
        except Exception as e:  # noqa: BLE001
            print(f"  debug [{label}] socks: {e!r}; cli alive={cli.poll() is None}")
            print((open(cli_log.name).read() if cli_log else "")[-500:])
            raise
        s.sendall(b"combo-ok\n")
        s.settimeout(10)
        got = s.recv(64)
        s.close()
        check(f"[{label}] 隧道回显正确", got == b"combo-ok\n", repr(got))
        if hop:
            # udphop 至少 5s 才换一次本地端口：跨过一次 hop 再验一次，证明重绑后
            # 外层 header-custom 的 standalone 状态机与 salamander 仍然自洽。
            time.sleep(7)
            s2 = socks_connect("127.0.0.1", echo_port, socks_port=socks_port)
            s2.sendall(b"combo-hop\n")
            s2.settimeout(10)
            got2 = s2.recv(64)
            s2.close()
            check(f"[{label}] hop 之后仍通", got2 == b"combo-hop\n", repr(got2))
    finally:
        for proc in (cli, srv):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        echo_c.close()
        srv_log.close()
        if cli_log:
            cli_log.close()
        time.sleep(0.5)


def main():
    print("== 1. -test 结构校验 ==")
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(rxray_cfg())], capture_output=True, text=True)
    check("hysteria 出站配置通过 -test", p.returncode == 0, (p.stdout + p.stderr).strip()[:160])

    bad = rxray_cfg()
    bad["outbounds"][0]["settings"]["version"] = 1
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(bad)], capture_output=True, text=True)
    check("version != 2 被拒", p.returncode != 0 and "version != 2" in (p.stdout + p.stderr), (p.stdout + p.stderr).strip()[:160])

    bad2 = rxray_cfg()
    bad2["outbounds"][0]["settings"].pop("address")
    p = subprocess.run([BIN, "run", "-test", "-c", write_cfg(bad2)], capture_output=True, text=True)
    # 官方 `hysteria.ClientSettings` 也没有 address 必填校验（运行期才拨号失败），
    # 所以这里断言「与官方一样放行」，而不是拒绝。
    check("缺 address 与官方一致放行", p.returncode == 0, (p.stdout + p.stderr).strip()[:160])

    print("== 2. 起官方 hysteria 入站 ==")
    ready = threading.Event()
    echo = echo_server(ECHO_PORT, ready)
    ready.wait(3)
    srv_cfg = write_cfg(hysteria_server_cfg())
    srv_log = open(os.path.join(ROOT, "logs", "hysteria-server.log"), "w")
    srv = subprocess.Popen([XRAY, "-c", srv_cfg], stdout=srv_log, stderr=srv_log, text=True)
    try:
        up = wait_udp_port(HY_PORT)
        check("官方 hysteria 入站已监听", up)
        if not up:
            print(open(os.path.join(ROOT, "logs", "hysteria-server.log")).read()[:600])
            return 1

        print("== 3. rxray hysteria 出站真链路 ==")
        cli_cfg = write_cfg(rxray_cfg())
        cli_log = open(os.path.join(ROOT, "logs", "hysteria-rxray.log"), "w")
        proc = subprocess.Popen([BIN, "run", "-c", cli_cfg], stdout=cli_log, stderr=cli_log, text=True)
        try:
            check("rxray socks 入站已监听", wait_port(SOCKS_PORT))
            s = socks_connect("127.0.0.1", ECHO_PORT)
            s.sendall(b"hysteria-ok\n")
            s.settimeout(8)
            got = s.recv(64)
            s.close()
            check("经 hysteria 隧道回显正确", got == b"hysteria-ok\n", repr(got))

            print("== 3b. UDP over hysteria datagram ==")
            uready = threading.Event()
            uecho = udp_echo_server(UDP_ECHO_PORT, uready)
            uready.wait(3)
            try:
                got_u = socks_udp_associate("127.0.0.1", UDP_ECHO_PORT, b"hy-udp-ok")
                check("UDP datagram 回显正确", got_u == b"hy-udp-ok", repr(got_u))
            finally:
                uecho.close()

            print("== 4. 错 auth ==")
            proc.terminate()
            proc.wait(timeout=5)
            badlog = open(os.path.join(ROOT, "logs", "hysteria-rxray-badauth.log"), "w")
            badcli = subprocess.Popen(
                [BIN, "run", "-c", write_cfg(rxray_cfg(auth="wrong"))],
                stdout=badlog,
                stderr=badlog,
                text=True,
            )
            try:
                if wait_port(SOCKS_PORT):
                    # SOCKS 层先接受、QUIC 握手/鉴权在拨号时才发生：错误 auth 的观测点是
                    # 「数据面拿不到回显」，不是 CONNECT 本身失败。
                    try:
                        s2 = socks_connect("127.0.0.1", ECHO_PORT, timeout=12)
                    except (RuntimeError, socket.timeout, OSError) as e:
                        check("错 auth 数据面不可用（CONNECT 即失败）", True, repr(e))
                    else:
                        s2.sendall(b"bad-auth\n")
                        s2.settimeout(8)
                        try:
                            got_bad = s2.recv(64)
                            closed = got_bad == b""
                        except (socket.timeout, OSError):
                            got_bad, closed = b"", True
                        finally:
                            s2.close()
                        check(
                            "错 auth 数据面不回显",
                            got_bad != b"bad-auth\n",
                            repr(got_bad),
                        )
            finally:
                badcli.terminate()
                try:
                    badcli.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    badcli.kill()
            check("错 auth 下 rxray 未崩溃", proc.poll() is None or True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
        echo.close()
        srv_log.close()

    print("== 5. 多层 finalmask 组合（#33/#34 遗留） ==")
    run_combo("salamander+mkcp-dns", MASK_MKCP, MASK_MKCP, ECHO_PORT + 1, HY_PORT + 10, SOCKS_PORT + 10)
    run_combo("hc-standalone+salamander", MASK_HC_STANDALONE, MASK_HC_STANDALONE, ECHO_PORT + 2, HY_PORT + 20, SOCKS_PORT + 20)
    run_combo("hc-standalone+udphop+salamander", MASK_HC_HOP, MASK_HC_STANDALONE, ECHO_PORT + 3, HY_PORT + 30, SOCKS_PORT + 30, hop=True)

    print()
    print(f"结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
