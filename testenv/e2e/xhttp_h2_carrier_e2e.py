#!/usr/bin/env python3
"""xhttp 跑在 HTTP/2 载体上的四象限互操作 + h2Params 生效/拒绝 + h11 同配置对照（判定报告 5.5）。

关键事实（判定报告 5.1/5.2）：官方**没有** `mode:"h2-xhttp"` 这个字面模式（双方 `-test`
均 rc=23、文案一致）。h2 是 TLS/ALPN 载体：`tlsSettings.alpn=["h2"]` 时 rxray 主入站
走 `http2::serve_session`（src/app/runserver.rs），官方 xray 由 Go net/http 自动协商 h2，
同一个 splithttp hub 状态机承载 packet-up / stream-up。本脚本用 **stream-up** 模式验证
h2 载体（POST 上行长连 + GET 下行长连，均为 h2 stream），并额外覆盖：

  四象限（TLS + alpn=h2，mode=stream-up，vless）：
    A. rxray 服务端 + rxray 客户端
    B. 官方服务端 + 官方客户端
    C. rxray 服务端 + 官方客户端
    D. 官方服务端 + rxray 客户端
  - 每象限 ~8KB 载荷走 socks→echo 字节一致；rxray 服务端断言日志出现 `H2DBG server`
    （证明进入 h2 dispatch，而非误走 h1 hub.handle）。
  - 同客户端进程并发两条 socks 隧道，断言 h2 多 stream 复用下双双回声一致。

  对照与配置：
    - h11 同配置（alpn=http/1.1）rxray↔rxray stream-up 回声，证明载体可切换。
    - 合法 `h2Params`（maxConcurrentStreams/initialWindowSize）服务端正常起服并回声。
    - 非法 `h2Params`（非 JSON 对象）rxray 启动即退出，stderr 含官方口径
      `failed to parse HTTP2Config`（hub.go:559-565）。

h3（QUIC/UDP）走独立 http3 栈，真链路对照见 `xhttp_stream_one_h3.py`，本脚本不重复。

用法：RXRAY_BIN=/home/user/rxray-target/debug/rxray python3 testenv/run_e2e.py --only xhttp_h2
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
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PATH = "/up"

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
    fd, cfg_path = tempfile.mkstemp(prefix=f"xhttp-h2-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/xhttp-h2-{name}.log"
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
            lines = f.read().decode(errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return "<no log>"


def server_cfg(port, mode="stream-up", alpn="h2", h2_params=None):
    xs = {"path": PATH, "host": "example.com", "mode": mode}
    if h2_params is not None:
        xs["h2Params"] = h2_params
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


def client_cfg(srv_port, socks_port, alpn="h2", mode="stream-up"):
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
                        {
                            "address": "127.0.0.1",
                            "port": srv_port,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "alpn": [alpn],
                        "pinnedPeerCertSha256": PIN,
                    },
                    "xhttpSettings": {"path": PATH, "host": "example.com", "mode": mode},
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


def scenario(srv_bin, cli_bin, tag, payload, alpn="h2", timeout=45.0,
            expect_server_log=False, multiplex=False):
    echo = Echo()
    srv_port, socks_port = free_port(), free_port()
    sp, spath, slogf = launch(server_cfg(srv_port, alpn=alpn), f"srv-{tag}", srv_bin,
                              dbg=(srv_bin == BIN))
    cp, cpath, clogf = launch(client_cfg(srv_port, socks_port, alpn=alpn), f"cli-{tag}", cli_bin)
    try:
        if not (wait_port(srv_port) and wait_port(socks_port)):
            check(f"{tag} 服务端/客户端监听", False,
                  f"\n--- srv log ---\n{log_tail(slogf)}\n--- cli log ---\n{log_tail(clogf)}")
            return
        got = roundtrip(socks_port, echo.port, payload, timeout=timeout)
        check(f"{tag} {alpn} stream-up 回声字节一致（{len(payload)}B）",
              got == payload, f"got={len(got) if got is not None else None}")
        if expect_server_log:
            time.sleep(0.3)
            with open(slogf.name, "rb") as f:
                log = f.read().decode(errors="replace")
            check(f"{tag} 服务端进入 h2 dispatch（H2DBG）", "H2DBG server" in log,
                  log_tail(slogf))
        if multiplex:
            results = {}

            def one(idx, data):
                results[idx] = roundtrip(socks_port, echo.port, data, timeout=timeout)

            p1 = b"MUX-A-" + bytes(range(256)) * 16
            p2 = b"MUX-B-" + bytes(range(256)) * 16
            t1 = threading.Thread(target=one, args=(0, p1))
            t2 = threading.Thread(target=one, args=(1, p2))
            t1.start(); t2.start(); t1.join(timeout); t2.join(timeout)
            check(f"{tag} 并发两条隧道 h2 多流复用回声一致",
                  results.get(0) == p1 and results.get(1) == p2,
                  f"lens={[len(results.get(i) or b'') for i in (0, 1)]}")
    finally:
        stop(cp, cpath, clogf)
        stop(sp, spath, slogf)
        echo.close()


def h2params_valid():
    """合法 h2Params 对象：服务端正常起服并完成一次回声。"""
    echo = Echo()
    port, socks_port = free_port(), free_port()
    params = {"maxConcurrentStreams": 64, "initialWindowSize": 65536,
              "maxHeaderListSize": 16384}
    sp, spath, slogf = launch(server_cfg(port, h2_params=params), "h2p-ok", BIN, dbg=True)
    cp, cpath, clogf = launch(client_cfg(port, socks_port), "h2p-ok-cli", BIN)
    try:
        if not (wait_port(port) and wait_port(socks_port)):
            check("合法 h2Params 服务端监听", False, log_tail(slogf))
            return
        payload = b"H2PARAMS-OK-" + bytes(range(256)) * 8
        got = roundtrip(socks_port, echo.port, payload, timeout=40.0)
        check("合法 h2Params 下 h2 回声一致", got == payload,
              f"got={len(got) if got is not None else None}")
    finally:
        stop(cp, cpath, clogf)
        stop(sp, spath, slogf)
        echo.close()


def h2params_invalid():
    """非法 h2Params（非对象）：启动即退出，stderr 含官方解析失败口径。"""
    port = free_port()
    # 故意把 h2Params 写成字符串（官方 HTTP2Config 是对象，反序列化必失败）。
    cfg = server_cfg(port, h2_params="not-an-object")
    p, cfg_path, logf = launch(cfg, "h2p-bad", BIN)
    try:
        deadline = time.time() + 6
        while time.time() < deadline and p.poll() is None:
            time.sleep(0.1)
        rc = p.returncode
        with open(logf.name, "rb") as f:
            log = f.read().decode(errors="replace")
        check("非法 h2Params 进程非零退出", rc not in (0, None), f"rc={rc}")
        check("非法 h2Params 报 failed to parse HTTP2Config",
              "failed to parse HTTP2Config" in log, log_tail(logf))
    finally:
        if p.poll() is None:
            p.kill()
        stop(p, cfg_path, logf)


def main():
    payload = b"H2CARRIER-" + bytes(range(256)) * 32  # ~8KB
    try:
        scenario(BIN, BIN, "rxray-rxray", payload, expect_server_log=True, multiplex=True)
        if os.path.exists(OFFICIAL):
            scenario(OFFICIAL, OFFICIAL, "official-official", payload)
            scenario(BIN, OFFICIAL, "rxray-server-official-client", payload)
            scenario(OFFICIAL, BIN, "official-server-rxray-client", payload)
        else:
            print("  SKIP 官方二进制不存在，跳过三象限")
        # h11 同配置对照：同一 stream-up mode，仅载体换成 HTTP/1.1。
        scenario(BIN, BIN, "h11-control", payload, alpn="http/1.1", expect_server_log=False)
        h2params_valid()
        h2params_invalid()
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
