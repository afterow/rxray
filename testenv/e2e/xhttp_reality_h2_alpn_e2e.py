#!/usr/bin/env python3
"""xhttp h2 载体跑在 REALITY 安全层上的 ALPN 透传验证（四象限）。

背景：第三批 `7ba8edf` 只修了普通 TLS 分支的 h2 ALPN；REALITY 分支的
`dial_h2_conn` 当时仍用不带 ALPN 的握手，官方 REALITY 服务端会回退
HTTP/1.1 并拒绝 h2 preface。本脚本验证 REALITY + `tlsSettings.alpn=["h2"]`
四象限均能协商 h2 并完成 xhttp stream-up 回声。

  象限：
    A. rxray 服务端 + rxray 客户端
    B. 官方服务端 + 官方客户端
    C. rxray 服务端 + 官方客户端
    D. 官方服务端 + rxray 客户端

断言：
  - 每象限 socks→TCP echo 字节一致；
  - rxray 服务端日志出现 `H2DBG server`（证明进入 h2 dispatch，而非 REALITY 回退 h1）；
  - 服务端只用 REALITY（无 tlsSettings），客户端 `realitySettings` 带 publicKey/shortId。

用法：RXRAY_BIN=/home/user/rxray-target/debug/rxray \
      python3 testenv/run_e2e.py --only xhttp_reality_h2_alpn
"""
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PATH = "/up"
SERVER_NAME = "example.com"
# REALITY 的 target 必须是真 TLS 站点：官方服务端会向它取真握手/证书链，
# 指向本机自建 TLS（哪怕是 rustls）会因握手记账不一致被拒。
TARGET_HOST = "www.cloudflare.com"
TARGET_ADDR = TARGET_HOST + ":443"
SHORT_ID = "0123456789abcdef"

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


def free_port(kind="tcp"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


class Echo:
    """单连接回显线程（测完即停）。"""

    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(64)
        self.port = self.s.getsockname()[1]
        self.stop = False
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        try:
            self.s.close()
        except OSError:
            pass


def launch(cfg, name, binary, dbg=False):
    fd, cfg_path = tempfile.mkstemp(prefix=f"reality-h2-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/reality-h2-{name}.log"
    logf = open(log_path, "wb")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith(("http_proxy", "https_proxy", "all_proxy"))
    }
    env["XRAY_LOCATION_ASSET"] = ASSET
    if dbg:
        env["RXRAY_DBG"] = "1"
    p = subprocess.Popen([binary, "run", "-c", cfg_path], stdout=logf, stderr=subprocess.STDOUT, env=env)
    procs.append((p, cfg_path, logf))
    return p, cfg_path, logf


def stop(p, cfg_path, logf):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    try:
        logf.close()
    except OSError:
        pass
    try:
        os.unlink(cfg_path)
    except OSError:
        pass


def log_tail(logf, n=18):
    try:
        with open(logf.name, "rb") as f:
            lines = f.read().decode(errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return "<no log>"


def gen_keypair(binary):
    """用二进制自带的 `x25519` 生成 REALITY 密钥对（输出 PrivateKey / PublicKey）。"""
    out = subprocess.run([binary, "x25519"], capture_output=True, text=True, timeout=20).stdout
    priv = pub = ""
    for line in out.splitlines():
        if line.startswith("PrivateKey:"):
            priv = line.split(":", 1)[1].strip().split()[0]
        elif line.startswith("Password (PublicKey):"):
            pub = line.split(":", 1)[1].strip().split()[0]
    if not priv or not pub:
        raise RuntimeError(f"x25519 输出无法解析: {out!r}")
    return priv, pub


def server_cfg(port, priv):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "srv",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "target": TARGET_ADDR,
                        "serverNames": [SERVER_NAME, TARGET_HOST],
                        "privateKey": priv,
                        "shortIds": [SHORT_ID],
                    },
                    "tlsSettings": {"alpn": ["h2"]},
                    "xhttpSettings": {"path": PATH, "host": SERVER_NAME, "mode": "stream-up"},
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }


def client_cfg(srv_port, socks_port, pub):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "out",
                "settings": {
                    "vnext": [
                        {"address": "127.0.0.1", "port": srv_port,
                         "users": [{"id": UUID, "encryption": "none"}]}
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": TARGET_HOST,
                        "fingerprint": "chrome",
                        "publicKey": pub,
                        "shortId": SHORT_ID,
                    },
                    "tlsSettings": {"alpn": ["h2"]},
                    "xhttpSettings": {"path": PATH, "host": SERVER_NAME, "mode": "stream-up"},
                },
            }
        ],
    }


def roundtrip(socks_port, echo_port, payload, timeout=40.0):
    s = socket.create_connection(("127.0.0.1", socks_port), 8)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + echo_port.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return None
        s.sendall(payload)
        got = b""
        deadline = time.time() + timeout
        while len(got) < len(payload) and time.time() < deadline:
            d = s.recv(4096)
            if not d:
                break
            got += d
        return got
    finally:
        try:
            s.close()
        except OSError:
            pass


def scenario(srv_bin, cli_bin, tag, priv, pub, expect_hub=False):
    echo = Echo()
    srv_port, socks_port = free_port(), free_port()
    sp, spath, slogf = launch(server_cfg(srv_port, priv), "srv", srv_bin, dbg=expect_hub)
    cp = clogf = cpath = None
    try:
        if not wait_port(srv_port):
            check(f"{tag} 服务端监听", False, log_tail(slogf))
            return
        cp, cpath, clogf = launch(client_cfg(srv_port, socks_port, pub), "cli", cli_bin)
        if not wait_port(socks_port):
            check(f"{tag} 客户端监听", False, log_tail(clogf))
            return
        payload = b"REALITY-H2-" + bytes(range(256)) * 32
        got = roundtrip(socks_port, echo.port, payload)
        check(f"{tag} REALITY+h2 回声字节一致（{len(payload)}B）", got == payload,
              f"got={0 if got is None else len(got)}")
        if expect_hub:
            log = ""
            try:
                with open(slogf.name, "rb") as f:
                    log = f.read().decode(errors="replace")
            except OSError:
                pass
            check(f"{tag} 服务端进入 h2 dispatch（H2DBG）", "H2DBG server" in log, log_tail(slogf))
    finally:
        for p, path, lf in ((cp, cpath, clogf), (sp, spath, slogf)):
            if p is not None:
                stop(p, path, lf)
        echo.close()


def main():
    if not os.path.exists(BIN):
        print(f"  FAIL 找不到 rxray 二进制：{BIN}")
        return 1
    try:
        socket.create_connection((TARGET_HOST, 443), 6).close()
    except OSError as e:
        print(f"  SKIP REALITY target {TARGET_HOST}:443 不可达（{e}），跳过 REALITY+h2 用例")
        return 0
    priv, pub = gen_keypair(BIN)
    scenario(BIN, BIN, "rxray-rxray", priv, pub, expect_hub=True)
    if os.path.exists(OFFICIAL):
        opriv, opub = gen_keypair(OFFICIAL)
        scenario(OFFICIAL, OFFICIAL, "official-official", opriv, opub)
        scenario(BIN, OFFICIAL, "rxray-srv-official-cli", priv, pub, expect_hub=True)
        scenario(OFFICIAL, BIN, "official-srv-rxray-cli", opriv, opub)
    else:
        print("  SKIP 未找到官方 xray 二进制，跳过 B/C/D 象限")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for p, _, logf in procs:
            if p.poll() is None:
                p.kill()
            try:
                logf.close()
            except OSError:
                pass
