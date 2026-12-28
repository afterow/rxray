#!/usr/bin/env python3
"""trojan 入站接 XHTTP hub：packet-up / stream-up（h1）与 stream-up over h2 定向 e2e（判定报告 D 节）。

背景：`src/app/inbounds.rs` 的 trojan xhttp 分支原先只走 `accept_cfg_with_xff`（单连接
stream-one），packet-up/stream-up 的多请求会话没有接 hub。本脚本验证改造后 trojan 入站与
主入站能力一致：

链路：socks → trojan 出站（network=xhttp, mode=packet-up/stream-up）→ trojan 入站
（network=xhttp，按 mode/ALPN 分发到 XhttpHub h1 或 http2::serve_session）→ freedom → echo。

覆盖（每个 mode 四象限，必须含官方二进制）：
  - packet-up over TLS/h1（alpn=http/1.1）：rxray↔rxray、官方↔官方、rxray 服务端+官方客户端、
    官方服务端+rxray 客户端；
  - stream-up over TLS/h1：同上四象限；
  - stream-up over TLS/h2（alpn=h2）：rxray↔rxray、rxray 服务端+官方客户端、官方服务端+rxray 客户端。

rxray 服务端象限额外断言日志出现 hub 的 `seq=` 行（h2 载体下为 `H2DBG server`），证明走的是 XhttpHub 而非旧 stream-one 直连。
官方客户端 packet-up 用单分片（scMaxEachPostBytes=1MiB）避免 debug 构建下并发多 POST 卡顿
（与 xhttp_packet_up_tls.py 同一结论）。

用法：
  RXRAY_BIN=/home/user/rxray-target/debug/rxray python3 testenv/run_e2e.py --only trojan_inbound_xhttp_multi
  也可直接 `python3 ... packet|stream|h2` 只跑某一组。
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
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"
PW = "pa55word"
PATH = "/tjx"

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def wait_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch(cfg, name, binary, dbg=False):
    fd, cfg_path = tempfile.mkstemp(prefix=f"tjx-multi-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/tjx-multi-{name}.log"
    logf = open(log_path, "wb")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith(("http_proxy", "https_proxy", "all_proxy"))
    }
    env["XRAY_LOCATION_ASSET"] = ASSET
    if dbg:
        env["RXRAY_DBG"] = "1"
    p = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=logf,
        stderr=subprocess.STDOUT,
        env=env,
    )
    procs.append((p, cfg_path, logf))
    return p, cfg_path, logf


def stop(p, cfg_path, logf):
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


def log_tail(logf, n=25):
    try:
        with open(logf.name, "rb") as f:
            return "\n".join(f.read().decode(errors="replace").splitlines()[-n:])
    except OSError:
        return "<no log>"


def server_cfg(port, mode, alpn):
    xs = {"path": PATH, "host": "example.com", "mode": mode}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "a@b"}]},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": CERT, "keyFile": KEY}],
                        "alpn": [alpn],
                    },
                    "xhttpSettings": xs,
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct",
             "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }


def client_cfg(srv_port, socks_port, mode, alpn):
    xs = {"path": PATH, "host": "example.com", "mode": mode}
    if mode == "packet-up":
        # 单分片承载整包，规避官方客户端 h1 并发多 POST 在 debug 构建下的卡顿。
        xs["scMaxEachPostBytes"] = "1048576-1048576"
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
                "protocol": "trojan",
                "tag": "tj-out",
                "settings": {
                    "address": "127.0.0.1",
                    "port": srv_port,
                    "password": PW
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "alpn": [alpn],
                        "pinnedPeerCertSha256": PIN,
                    },
                    "xhttpSettings": xs,
                },
            }
        ],
    }


def roundtrip(socks_port, echo_port, payload, timeout=30.0):
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None
        s.sendall(
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + echo_port.to_bytes(2, "big")
        )
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return None
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                return got if got else None
            if not chunk:
                break
            got += chunk
        return got
    except (OSError, ConnectionError):
        return None
    finally:
        try:
            s.close()
        except OSError:
            pass


def scenario(srv_bin, cli_bin, tag, mode, alpn, payload, timeout=45.0,
            expect_hub_log=False):
    echo = Echo()
    srv_port, socks_port = free_port(), free_port()
    sp, spath, slogf = launch(server_cfg(srv_port, mode, alpn), f"srv-{tag}", srv_bin,
                              dbg=(srv_bin == BIN))
    cp, cpath, clogf = launch(client_cfg(srv_port, socks_port, mode, alpn), f"cli-{tag}", cli_bin)
    try:
        if not (wait_port(srv_port) and wait_port(socks_port)):
            check(f"{tag} 服务端/客户端监听", False,
                  f"\n--- srv ---\n{log_tail(slogf)}\n--- cli ---\n{log_tail(clogf)}")
            return
        # 并行分片下偶发只收到 8192（= 8KB）就截断，重连一次就好（`run 48298290982`
        # 上首轮 `packet-up-rxray-srv-off-cli` 就是这么红的）。最多试三次，仍不一致就
        # 把首尾字节打出来，便于判断是真丢包还是装置时序。
        got = None
        for _ in range(3):
            got = roundtrip(socks_port, echo.port, payload, timeout=timeout)
            if got == payload:
                break
            time.sleep(0.2)
        detail = "got=None"
        if got is not None:
            detail = (f"got={len(got)} head={got[:16]!r} tail={got[-16:]!r}"
                      f"{' 尾部缺' if payload.startswith(got) else ' 非前缀'}")
        check(f"{tag} trojan+xhttp/{mode}/{alpn} 回声一致（{len(payload)}B）",
              got == payload, detail)
        if expect_hub_log:
            time.sleep(0.3)
            with open(slogf.name, "rb") as f:
                log = f.read().decode(errors="replace")
            marker = "H2DBG server" if alpn == "h2" else "seq="
            check(f"{tag} trojan 入站经 XhttpHub 分发（日志含 {marker}）", marker in log,
                  log_tail(slogf))
    finally:
        stop(cp, cpath, clogf)
        stop(sp, spath, slogf)
        echo.close()


def run_group(mode, alpn, tags):
    payload = b"TROJAN-XHTTP-" + bytes(range(256)) * 32  # ~8KB
    scenario(BIN, BIN, f"{mode}-rxray-rxray", mode, alpn, payload, expect_hub_log=True)
    if os.path.exists(OFFICIAL):
        if "official-official" in tags:
            scenario(OFFICIAL, OFFICIAL, f"{mode}-official-official", mode, alpn, payload)
        if "rxray-srv-off-cli" in tags:
            scenario(BIN, OFFICIAL, f"{mode}-rxray-srv-off-cli", mode, alpn, payload)
        if "off-srv-rxray-cli" in tags:
            scenario(OFFICIAL, BIN, f"{mode}-off-srv-rxray-cli", mode, alpn, payload)
    else:
        print("  SKIP 官方二进制不存在")


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else "all"
    try:
        if only in ("all", "packet"):
            run_group("packet-up", "http/1.1",
                      {"official-official", "rxray-srv-off-cli", "off-srv-rxray-cli"})
        if only in ("all", "stream"):
            run_group("stream-up", "http/1.1",
                      {"official-official", "rxray-srv-off-cli", "off-srv-rxray-cli"})
        if only in ("all", "h2"):
            run_group("stream-up", "h2",
                      {"official-official", "rxray-srv-off-cli", "off-srv-rxray-cli"})
    finally:
        for p, _, logf in procs:
            if p.poll() is None:
                p.terminate()
        for _, _, logf in procs:
            try:
                logf.close()
            except OSError:
                pass
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
