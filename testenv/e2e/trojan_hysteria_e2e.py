#!/usr/bin/env python3
"""trojan over hysteria 传输（batch 27/28/29）。

官方把 hysteria 当成通用传输：QUIC/H3 鉴权后中继出的流仍按 trojan 解析。
rxray 此前在 `trojan_transport_supported` 里直接拒绝 hysteria，这里验证：
  1. rxray -test 接受 trojan + network=hysteria；
  2. hysteria 传输没配 auth 时按官方语义拒绝启动（validator is nil）；
  3. 官方客户端经 rxray 服务端回显；
  4. rxray 客户端经 rxray 服务端回显；
  5. rxray 客户端经官方服务端回显；
  6. 错误 auth 时 SOCKS 请求失败但不挂死；
  7. finalmask.udp=salamander 时 rxray↔rxray 与官方客户端→rxray 均能回显，
     两侧 psk 不一致时握手失败（不静默降级）。
"""
# E2E_PORTS: 12481-12483
import json, os, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XRAY = os.path.join(ROOT, "bin", "xray")
BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

HY_PORT, SOCKS_PORT, ECHO_PORT = 12481, 12482, 12483
AUTH = "thsecret"

ok = fail = 0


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


def server_cfg(auth=AUTH):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "t-hy", "protocol": "trojan", "listen": "127.0.0.1", "port": HY_PORT,
            "settings": {"clients": [{"password": auth, "email": "u1"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [
                    {"certificateFile": CERT, "keyFile": KEY}]},
                "hysteriaSettings": {"version": 2, "auth": auth},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(auth=AUTH):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "protocol": "socks", "listen": "127.0.0.1",
                      "port": SOCKS_PORT, "settings": {"udp": True}}],
        "outbounds": [{
            "protocol": "trojan",
            "settings": {"servers": [
                {"address": "127.0.0.1", "port": HY_PORT, "password": auth}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"serverName": "localhost",
                                "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": auth},
            },
        }],
    }


def echo_server(ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_PORT))
    srv.listen(10)
    ready.set()

    def handle(c):
        try:
            d = c.recv(4096)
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


def socks_connect(port, timeout=8):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return None
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + ECHO_PORT.to_bytes(2, "big"))
    # 应答是 4 字节头 + ATYP 1 + IPv4 4 + 端口 2，必须读干净再发正文。
    rep = b""
    while len(rep) < 10:
        part = s.recv(10 - len(rep))
        if not part:
            break
        rep += part
    if rep[:2] != b"\x05\x00":
        s.close()
        return None
    return s


def main():
    cfg = write_cfg(server_cfg())
    r = subprocess.run([BIN, "-test", "-config", cfg], capture_output=True, text=True)
    check("rxray -test 接受 trojan+hysteria",
          r.returncode == 0 and "Configuration OK" in (r.stdout + r.stderr),
          (r.stdout + r.stderr).strip()[-200:])

    # 官方 `transport/internet/hysteria:Listen`：trojan 等协议没有 hysteria validator，
    # auth 为空时直接以 `validator is nil` 拒绝启动；官方 `-test` 不触发这一层。
    noauth = server_cfg()
    noauth["inbounds"][0]["streamSettings"]["hysteriaSettings"].pop("auth")
    noauth_cfg = write_cfg(noauth)
    try:
        r = subprocess.run([BIN, "run", "-c", noauth_cfg], capture_output=True, text=True,
                           timeout=5)
        text = r.stdout + r.stderr
        check("hysteria 传输无 auth 时拒绝启动",
              r.returncode != 0 and "validator is nil" in text, text.strip()[-200:])
    except subprocess.TimeoutExpired:
        check("hysteria 传输无 auth 时拒绝启动", False, "进程没有退出")

    ready = threading.Event()
    srv = echo_server(ready)
    if not ready.wait(2):
        check("echo 就绪", False)
        return 1

    off_env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    procs = []

    def start(cmd, env=None):
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        procs.append(p)
        return p

    def echo_once():
        time.sleep(1.8)
        c = socks_connect(SOCKS_PORT)
        got = b""
        if c:
            c.sendall(b"ping")
            got = c.recv(4)
            c.close()
        return got

    try:
        srv_cfg = cfg
        cli_cfg = write_cfg(client_cfg())

        p1 = start([BIN, "run", "-c", srv_cfg])
        p2 = start([XRAY, "run", "-c", cli_cfg], off_env)
        got = echo_once()
        check("官方客户端经 rxray 服务端（trojan+hysteria）回显", got == b"ping", f"got {got!r}")
        p2.terminate(); p2.wait(timeout=5)

        p3 = start([BIN, "run", "-c", cli_cfg])
        got = echo_once()
        check("rxray 客户端经 rxray 服务端（trojan+hysteria）回显", got == b"ping")
        p3.terminate(); p3.wait(timeout=5)
        p1.terminate(); p1.wait(timeout=5)
        time.sleep(1)

        p4 = start([XRAY, "run", "-c", srv_cfg], off_env)
        p5 = start([BIN, "run", "-c", cli_cfg])
        got = echo_once()
        check("rxray 客户端经官方服务端（trojan+hysteria）回显", got == b"ping")
        p5.terminate(); p5.wait(timeout=5)
        p4.terminate(); p4.wait(timeout=5)
        time.sleep(1)

        # finalmask.udp=salamander：hysteria 传输的包级混淆层。
        sal = {"type": "salamander", "settings": {"password": "psk-salamander-33"}}
        srv_m = server_cfg()
        srv_m["inbounds"][0]["streamSettings"]["finalmask"] = {"udp": [sal]}
        cli_m = client_cfg()
        cli_m["outbounds"][0]["streamSettings"]["finalmask"] = {"udp": [sal]}
        srv_m_cfg, cli_m_cfg = write_cfg(srv_m), write_cfg(cli_m)

        p8 = start([BIN, "run", "-c", srv_m_cfg])
        p9 = start([BIN, "run", "-c", cli_m_cfg])
        got = echo_once()
        check("rxray↔rxray（salamander）回显", got == b"ping", f"got {got!r}")
        p9.terminate(); p9.wait(timeout=5)
        p10 = start([XRAY, "run", "-c", cli_m_cfg], off_env)
        got = echo_once()
        check("官方客户端→rxray（salamander）回显", got == b"ping", f"got {got!r}")
        p10.terminate(); p10.wait(timeout=5)
        p8.terminate(); p8.wait(timeout=5)
        time.sleep(1)
        p11 = start([BIN, "run", "-c", srv_m_cfg])
        bad_m = client_cfg()
        bad_m["outbounds"][0]["streamSettings"]["finalmask"] = {
            "udp": [{"type": "salamander", "settings": {"password": "wrong-psk"}}]}
        p12 = start([XRAY, "run", "-c", write_cfg(bad_m)], off_env)
        time.sleep(1.5)
        c = socks_connect(SOCKS_PORT, timeout=5)
        badmask_closed = True
        if c:
            c.sendall(b"ping")
            try:
                badmask_closed = c.recv(4) != b"ping"
            except OSError:
                badmask_closed = True
            c.close()
        check("salamander psk 不一致时握手失败", badmask_closed)
        p12.terminate(); p12.wait(timeout=5)
        p11.terminate(); p11.wait(timeout=5)
        time.sleep(1)

        p6 = start([BIN, "run", "-c", srv_cfg])
        bad = write_cfg(client_cfg("wrong"))
        p7 = start([XRAY, "run", "-c", bad], off_env)
        time.sleep(1.5)
        c = socks_connect(SOCKS_PORT, timeout=5)
        bad_closed = True
        if c:
            c.sendall(b"ping")
            try:
                bad_closed = c.recv(4) != b"ping"
            except OSError:
                bad_closed = True
            c.close()
        check("错误 auth 不会正常回显且不挂死", bad_closed)
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        srv.close()
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
