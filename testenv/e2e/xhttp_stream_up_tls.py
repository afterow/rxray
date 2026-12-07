#!/usr/bin/env python3
"""xhttp `stream-up` 四象限互操作 + 单 reader CAS / 保活 / 非法形态拒绝（判定报告 4.5）。

历史版本 `xhttp_stream_up_tls.py` 是 rxray↔rxray 自环、固定端口、只断言单次 `b"hi"`
与 GET path，不能证明与官方 xray 互操作。本脚本按判定报告 4.5 重写：

四象限（TLS + alpn=http/1.1，mode=stream-up，vless）：
  A. rxray 服务端 + rxray 客户端
  B. 官方服务端 + 官方客户端
  C. rxray 服务端 + 官方客户端
  D. 官方服务端 + rxray 客户端
每象限用 ~8KB 载荷走「上行长连 POST + 下行长连 GET」，断言 socks→echo 字节一致；
rxray 服务端额外断言 POST/GET 均为 `seq=None`（stream-up 无 seq 段）且无 `seq=Some`。

定向探针（raw TLS 直打 rxray hub，对齐官方 hub.go / upload_queue.go）：
  - 错 path / 错 Host → 404（hub.go:98-108）
  - 坏 padding → 400（hub.go:148-152）
  - stream-up 服务端收 packet-up 形态（带 seq）→ 400 packet-up mode is not allowed
  - 同一会话第二条 stream-up POST → 409（upload_queue.go:41-43 单 reader CAS）
  - 保活：`scStreamUpServerSecs=1-1` + Referer，长连 POST 响应体周期出现 `X` 填充
    （hub.go:222-234，客户端 uploadOnly 丢弃响应体，不污染隧道）

用法：RXRAY_BIN=/home/user/rxray-target/debug/rxray python3 testenv/run_e2e.py --only xhttp_stream_up
"""
import json
import os
import re
import socket
import ssl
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
# 与 testenv/certs/h3.crt 的 DER sha256 一致（xhttp_stream_one_h11.py 同款）。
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
    """127.0.0.1 上的原样回显服务，线程化，支持大载荷分片读写。"""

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
    fd, cfg_path = tempfile.mkstemp(prefix=f"xhttp-su-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/xhttp-su-{name}.log"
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


def server_cfg(port, mode="stream-up", stream_up_secs=None):
    xs = {"path": PATH, "host": "example.com", "mode": mode}
    if stream_up_secs is not None:
        # RangeConfig 接受 int 或 "min-max" 字符串；保活探针用 1s 间隔。
        xs["scStreamUpServerSecs"] = stream_up_secs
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
                        "alpn": ["http/1.1"],
                    },
                    "xhttpSettings": xs,
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }


def client_cfg(srv_port, socks_port):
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
                        "alpn": ["http/1.1"],
                        "pinnedPeerCertSha256": PIN,
                    },
                    "xhttpSettings": {"path": PATH, "host": "example.com", "mode": "stream-up"},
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


def scenario(srv_bin, cli_bin, tag, payload, timeout=40.0, expect_server_log=False):
    echo = Echo()
    srv_port, socks_port = free_port(), free_port()
    sp, spath, slogf = launch(server_cfg(srv_port), f"srv-{tag}", srv_bin,
                               dbg=(srv_bin == BIN))
    cp, cpath, clogf = launch(client_cfg(srv_port, socks_port), f"cli-{tag}", cli_bin)
    try:
        if not (wait_port(srv_port) and wait_port(socks_port)):
            check(f"{tag} 服务端/客户端监听", False,
                  f"\n--- srv log ---\n{log_tail(slogf)}\n--- cli log ---\n{log_tail(clogf)}")
            return
        got = roundtrip(socks_port, echo.port, payload, timeout=timeout)
        check(
            f"{tag} stream-up 回声字节一致（{len(payload)}B）",
            got == payload,
            f"got={len(got) if got is not None else None}",
        )
        if expect_server_log:
            time.sleep(0.3)
            with open(slogf.name, "rb") as f:
                log = f.read().decode(errors="replace")
            post_none = bool(re.search(r"XDBG server POST /up/\S+ seq=None", log))
            get_none = bool(re.search(r"XDBG server GET /up/\S+ seq=None", log))
            no_seq_some = "seq=Some" not in log
            check(f"{tag} 服务端 POST 为 stream-up（seq=None）", post_none)
            check(f"{tag} 服务端 GET 下行建立（seq=None）", get_none)
            check(f"{tag} stream-up 全程无 seq=Some", no_seq_some)
    finally:
        stop(cp, cpath, clogf)
        stop(sp, spath, slogf)
        echo.close()


def tls_open(port, host="example.com", timeout=5.0):
    ctx = ssl._create_unverified_context()
    raw = socket.create_connection(("127.0.0.1", port), timeout)
    s = ctx.wrap_socket(raw, server_hostname=host)
    s.settimeout(timeout)
    return s


def read_http_head(s, timeout=5.0):
    s.settimeout(timeout)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode(errors="replace"), rest


def raw_tls(port, raw, timeout=5.0):
    try:
        s = tls_open(port, timeout=timeout)
        s.sendall(raw)
        head, _ = read_http_head(s, timeout)
        s.close()
        return head.split("\r\n", 1)[0] if head else "EOF"
    except Exception as e:  # noqa: BLE001 - 探针需把异常转成状态串
        return f"ERR {e}"


def illegal_probes():
    """raw TLS 直打 rxray hub，断言官方口径状态码与 CAS/保活行为。"""
    echo = Echo()  # 仅占位，探针不走 socks
    su_port = free_port()
    sup, supath, sulogf = launch(server_cfg(su_port), "illegal-su", BIN, dbg=True)
    # 另起 packet-up 服务端用于反向门禁探针。
    pu_port = free_port()
    pup, pupath, pulogf = launch(server_cfg(pu_port, "packet-up"), "illegal-pu", BIN, dbg=True)
    # 保活专用服务端：1s 间隔，Referer 命中即写 X 填充。
    ka_port = free_port()
    kap, kapath, kalogf = launch(server_cfg(ka_port, stream_up_secs="1-1"), "keepalive", BIN, dbg=True)
    pad = "x" * 200
    try:
        if not (wait_port(su_port) and wait_port(pu_port) and wait_port(ka_port)):
            check("非法探针服务端监听", False,
                  f"\n--- su ---\n{log_tail(sulogf)}\n--- pu ---\n{log_tail(pulogf)}\n--- ka ---\n{log_tail(kalogf)}")
            return

        def req(path, host="example.com", extra="", body=b""):
            head = (
                f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
                f"Content-Length: {len(body)}\r\n{extra}\r\n"
            )
            return head.encode() + body

        # 错 path → 404。
        status = raw_tls(su_port, req(f"/wrong/sid?x_padding={pad}"))
        check("错 path 返回 404", status.startswith("HTTP/1.1 404"), status)

        # 错 Host → 404。
        status = raw_tls(su_port, req(f"/up/sid?x_padding={pad}", host="evil.com"))
        check("错 Host 返回 404", status.startswith("HTTP/1.1 404"), status)

        # 坏 padding → 400。
        status = raw_tls(su_port, req("/up/sid?x_padding=short"))
        check("坏 padding 返回 400", status.startswith("HTTP/1.1 400"), status)

        # stream-up 服务端收 packet-up 形态（带 seq）→ 400 packet-up mode is not allowed。
        status = raw_tls(su_port, req(f"/up/sid-pu/0?x_padding={pad}"))
        check("stream-up 服务端拒 packet-up 形态(400)", status.startswith("HTTP/1.1 400"), status)

        # packet-up 服务端收 stream-up 形态（无 seq）→ 400 stream-up mode is not allowed。
        status = raw_tls(pu_port, req(f"/up/sid-su?x_padding={pad}"))
        check("packet-up 服务端拒 stream-up 形态(400)", status.startswith("HTTP/1.1 400"), status)

        # 同一会话第二条 stream-up POST → 409（单 reader CAS）。
        head = (
            f"POST /up/sid-dup?x_padding={pad} HTTP/1.1\r\nHost: example.com\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n"
        ).encode()
        c1 = tls_open(su_port)
        c1.sendall(head)
        st1, _ = read_http_head(c1)
        c1.sendall(b"3\r\nabc\r\n")  # 保持首条长连并喂一块
        c2 = tls_open(su_port)
        c2.sendall(head)  # 同 session id
        st2, _ = read_http_head(c2)
        c1.close()
        c2.close()
        check("首条 stream-up POST 返回 200", st1.startswith("HTTP/1.1 200"), st1)
        check("重复 stream-up POST 返回 409", st2.startswith("HTTP/1.1 409"), st2)

        # 保活填充：Referer（legacy 兼容标记，padding 放在 Referer 查询串，rxray 非 obfs
        # 下优先从 Referer 提取 padding）+ 1s 间隔，长连 POST 响应体应出现 X 块。
        ka_head = (
            f"POST /up/sid-ka HTTP/1.1\r\nHost: example.com\r\n"
            f"Referer: http://example.com/up?x_padding={pad}\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n"
        ).encode()
        ks = tls_open(ka_port, timeout=8)
        ks.sendall(ka_head)
        ka_status, body = read_http_head(ks, timeout=5)
        ks.settimeout(6)
        buf = body
        deadline = time.time() + 6
        while time.time() < deadline and b"X" not in buf:
            try:
                chunk = ks.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        ks.close()
        check("保活 POST 首响应 200", ka_status.startswith("HTTP/1.1 200"), ka_status)
        check("保活响应体周期出现 X 填充", b"X" in buf, f"body={buf[:80]!r}")
    finally:
        stop(kap, kapath, kalogf)
        stop(pup, pupath, pulogf)
        stop(sup, supath, sulogf)
        echo.close()


def main():
    payload = b"STREAM-" + bytes(range(256)) * 32  # ~8KB，走上下行长连
    try:
        scenario(BIN, BIN, "rxray-rxray", payload, timeout=45.0, expect_server_log=True)
        if os.path.exists(OFFICIAL):
            scenario(OFFICIAL, OFFICIAL, "official-official", payload, timeout=45.0)
            scenario(BIN, OFFICIAL, "rxray-server-official-client", payload, timeout=40.0)
            scenario(OFFICIAL, BIN, "official-server-rxray-client", payload, timeout=45.0)
        else:
            print("  SKIP 官方二进制不存在，跳过三象限")
        illegal_probes()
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
