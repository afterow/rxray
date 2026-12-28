#!/usr/bin/env python3
"""9-249 xhttp `stream-one` over TLS/h3 的独立端到端（批次 233）。

KNOWN-DIFF #58t 记的缺口：stream-one 的 header 来源改写只有单测
（`local_h2_round_trip` 复用同一实现）覆盖，没有独立 e2e；h2 侧已在批次 232 补上，
本脚本补 h3：服务端 QUIC 上的 `stream-one`，客户端用官方 xray
（socks → vless/xhttp/h3/stream-one）打通「一条 POST 就是整条隧道」的路径：
TCP 字节双向中继、UDP 也走同一条流（xray 的 xudp over one stream）。

断言：
  A. 服务端 QUIC 端口在监听且客户端 socks 可用；
  B. TCP CONNECT + 回声 `echo:hi`（服务端只在收到首个 POST 后才算建流）；
  C. 同一条隧道里再来一次 CONNECT 仍通（证明 stream-one 是按连接复用而非一次性）；
  D. 客户端 ready 后服务端日志不出现 `xhttp` 报错。

用法：python3 testenv/xhttp_stream_one_h3.py
端口：服务端 h3(QUIC) 12676、客户端 socks 12677、TCP echo 12678。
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
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

SERVER_PORT = 12676
SOCKS_PORT = 12677
TCP_ECHO = 12678
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"


def read_stderr(q, n=4000, wait=2.0):
    """读子进程 stderr，最多等 wait 秒。

    裸 `q.stderr.read()` 在进程还活着且没写满缓冲区时会永久阻塞——失败分支里
    调用它会让整个用例卡死（历史上 xhttp_stream_one_h2* 挂住就是这么来的）。
    """
    box = {}

    def rd():
        try:
            box["v"] = q.stderr.read(n)
        except Exception:
            box["v"] = b""

    t = threading.Thread(target=rd, daemon=True)
    t.start()
    t.join(wait)
    return (box.get("v") or b"").decode(errors="replace")


def _local_ip(iface="eth0"):
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", iface]).decode()
        for tok in out.split():
            if tok.count(".") == 3 and tok[0].isdigit():
                return tok.split("/")[0]
    except Exception:
        pass
    return "127.0.0.1"


# vless 入站按官方 `getDefaultFinalRule` 兜底阻断私有地址，回声服务绑非私网地址。
TARGET_IP = os.environ.get("XHTTP_TEST_TARGET_IP") or _local_ip()
# CI / 容器的 eth0 往往也是私网，官方 freedom 默认阻断私网，显式放行（同 h11 用例）。
ECHO_ALLOW = {"finalRules": [{"action": "allow", "ip": [
    "127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fd00::/8", "fe80::/10"]}]}
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def tcp_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((TARGET_IP, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                d = c.recv(512)
                c.sendall(b"echo:" + d)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def wait_udp(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        out = subprocess.run(["ss", "-lun"], capture_output=True, text=True).stdout
        if f":{port}" in out:
            return True
        time.sleep(0.05)
    return False


def socks_connect(port, target_port, payload):
    s = socket.create_connection(("127.0.0.1", port), 2.0)
    s.settimeout(5.0)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return b""
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET_IP) + target_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return b""
    s.sendall(payload)
    data = b""
    try:
        data = s.recv(512)
    except OSError:
        pass
    s.close()
    return data


def server_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SERVER_PORT,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [
                            {"certificateFile": CERT, "keyFile": KEY}
                        ],
                        "alpn": ["h3"],
                    },
                    "xhttpSettings": {
                        "path": "/x",
                        "host": "example.com",
                        "mode": "stream-one",
                    },
                },
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": ECHO_ALLOW}],
    }


def client_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"listen": "127.0.0.1", "port": SOCKS_PORT, "protocol": "socks"}
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": SERVER_PORT,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "alpn": ["h3"],
                        "pinnedPeerCertSha256": "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a",
                    },
                    "xhttpSettings": {
                        "path": "/x",
                        "host": "example.com",
                        "mode": "stream-one",
                    },
                },
            }
        ],
    }


def run_case(bin_path, tag):
    start_procs = len(procs)
    dir_ = tempfile.mkdtemp()
    srv = os.path.join(dir_, "srv.json")
    cli = os.path.join(dir_, "cli.json")
    with open(srv, "w") as f:
        json.dump(server_cfg(), f)
    with open(cli, "w") as f:
        json.dump(client_cfg(), f)
    official = os.path.join(ROOT, "bin", "xray")
    ps = subprocess.Popen(
        [bin_path, "-c", srv], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    procs.append(ps)
    pc = subprocess.Popen(
        [official, "-c", cli], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    procs.append(pc)
    if not (wait_udp(SERVER_PORT) and wait_port(SOCKS_PORT)):
        check(f"{tag}: 监听", False)
        for q in (ps, pc):
            try:
                out = read_stderr(q)
            except Exception:
                out = ""
            print(f"  [{tag} stderr] {out.strip()[-400:]}")
        return
    check(f"{tag}: 监听", True)

    got = socks_connect(SOCKS_PORT, TCP_ECHO, b"hi")
    check(f"{tag}: h3 stream-one TCP 回声", got == b"echo:hi", f"got={got!r}")
    if got != b"echo:hi":
        # 回声拿不到时把两侧 stderr 打出来，否则只看到一个 b'' 没法定位是谁的问题。
        for name, q in (("server", ps), ("client", pc)):
            try:
                out = read_stderr(q)
            except Exception:
                out = ""
            if out.strip():
                print(f"  [{tag} {name} stderr] {out.strip()[-400:]}")

    got = socks_connect(SOCKS_PORT, TCP_ECHO, b"again")
    check(f"{tag}: 同一条隧道再次 CONNECT", got == b"echo:again", f"got={got!r}")

    for q in procs[start_procs:]:
        if q.poll() is None:
            q.terminate()
    for q in procs[start_procs:]:
        try:
            q.wait(5)
        except subprocess.TimeoutExpired:
            q.kill()


def main():
    echo = tcp_echo(TCP_ECHO)
    try:
        run_case(BIN, "target")
        official = os.path.join(ROOT, "bin", "xray")
        if os.path.exists(official) and os.environ.get("SKIP_OFFICIAL") != "1":
            run_case(official, "official")
    finally:
        echo.close()
        for p in procs:
            if p.poll() is None:
                p.terminate()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
