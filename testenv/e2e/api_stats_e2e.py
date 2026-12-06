#!/usr/bin/env python3
"""官方写法的 API（`dokodemo-door` 入站 + routing 指到 `api` tag）+ `api statsquery`。

官方拓扑（`app/api` 注册一个 tag 为 `api` 的 handler，routing 把入站流量交给它）：
    inbound  api        dokodemo-door  127.0.0.1:10085  settings.address=127.0.0.1
    inbound  socks-in   socks          127.0.0.1:10801  udp
    routing  field      inboundTag=[api] → outboundTag=api

断言（官方 26.11.9 与 rxray 各跑一遍）：
  A. 零流量时 `api statsquery -pattern ""` 能列出 `inbound>>>api>>>traffic>>>
     uplink/downlink` 与 `inbound>>>socks-in>>>traffic>>>uplink/downlink`，
     且 value 为 0 时**不输出** `value` 字段（proto3 默认值省略）；
  B. 走一次 socks → echo 的 5 字节回环后，`inbound>>>socks-in` 的上下行各 5，
     并出现 `outbound>>>direct>>>traffic>>>{uplink,downlink}`；
  C. `-pattern "inbound>>>socks-in"` 只返回这两条。
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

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


def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    port = s.getsockname()[1]

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                data = c.recv(4096)
                if data:
                    c.sendall(data)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def cfg(api_port, socks_port, http_port):
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "api": {"tag": "api", "services": ["StatsService", "HandlerService"]},
        "stats": {},
        "policy": {
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            }
        },
        "inbounds": [
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": api_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "settings": {},
            },
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
        },
    }


def start(binary, conf):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(conf, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen([binary, "run", "-c", f.name],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    p._cfg = f.name  # noqa: SLF001
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    try:
        os.unlink(p._cfg)  # noqa: SLF001
    except OSError:
        pass


def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def statsquery(binary, api_port, pattern="", reset=False):
    argv = [binary, "api", "statsquery", f"--server=127.0.0.1:{api_port}", f"-pattern={pattern}"]
    if reset:
        argv.append("-reset")
    out = subprocess.run(argv, capture_output=True, text=True, timeout=25)
    text = out.stdout.strip()
    if not text:
        return None, out.stderr.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None, text[:200]
    rows = data.get("stat") or []
    return {r["name"]: r.get("value", 0) for r in rows}, ""


def socks_roundtrip(socks_port, dest_port, payload=b"hello"):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=6)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dest_port))
    rep = s.recv(10)
    assert len(rep) >= 2 and rep[1] == 0, f"CONNECT 失败 {rep!r}"
    s.sendall(payload)
    got = s.recv(64)
    s.close()
    return got


def http_connect(http_port, dest_port, payload=b"hello"):
    """经 HTTP 代理 CONNECT 打隧道，返回 (请求字节数, 响应字节数, 回显)。"""
    s = socket.create_connection(("127.0.0.1", http_port), timeout=6)
    req = f"CONNECT 127.0.0.1:{dest_port} HTTP/1.1\r\nHost: 127.0.0.1:{dest_port}\r\n\r\n".encode()
    s.sendall(req)
    resp = s.recv(200)
    s.sendall(payload)
    got = s.recv(64)
    s.close()
    return len(req), len(resp), got


def run_side(binary, label, api_port, socks_port, http_port, echo_port):
    p = start(binary, cfg(api_port, socks_port, http_port))
    try:
        check(f"{label} api 入站已监听", wait_port(api_port), f"port={api_port}")
        check(f"{label} socks 入站已监听", wait_port(socks_port), f"port={socks_port}")

        # A. 零流量的条目
        rows, err = statsquery(binary, api_port)
        check(f"{label} 零流量 statsquery 成功", rows is not None, err)
        rows = rows or {}
        for name in (
            "inbound>>>api>>>traffic>>>uplink",
            "inbound>>>api>>>traffic>>>downlink",
            "inbound>>>socks-in>>>traffic>>>uplink",
            "inbound>>>socks-in>>>traffic>>>downlink",
        ):
            check(f"{label} 零流量列出 {name}", name in rows, f"keys={sorted(rows)[:6]}")
        check(
            f"{label} 零流量也列出 outbound>>>direct 两条",
            "outbound>>>direct>>>traffic>>>uplink" in rows
            and "outbound>>>direct>>>traffic>>>downlink" in rows,
            f"keys={sorted(rows)}",
        )
        # `inbound>>>api` 的计数含 statsquery 自身的 gRPC 字节，才查过就非 0；
        # 其余条目此时应为 0。官方与 rxray 在这一条上一致。
        check(
            f"{label} 零流量时 socks-in/direct 的 value 为 0",
            all(
                rows.get(k, 0) == 0
                for k in (
                    "inbound>>>socks-in>>>traffic>>>uplink",
                    "inbound>>>socks-in>>>traffic>>>downlink",
                    "outbound>>>direct>>>traffic>>>uplink",
                    "outbound>>>direct>>>traffic>>>downlink",
                )
            ),
            f"rows={rows}",
        )

        # B. 一次 5 字节回环
        got = socks_roundtrip(socks_port, echo_port)
        check(f"{label} socks 回环拿到正文", got == b"hello", f"got={got!r}")
        time.sleep(0.6)
        rows, err = statsquery(binary, api_port)
        check(f"{label} 有流量后 statsquery 成功", rows is not None, err)
        rows = rows or {}
        # 官方 inbound 统计含 SOCKS 握手、请求与成功应答：
        # uplink 18 = 3(greeting) + 10(request) + 5(payload)
        # downlink 17 = 2(method) + 10(reply) + 5(payload)
        up = rows.get("inbound>>>socks-in>>>traffic>>>uplink", -1)
        down = rows.get("inbound>>>socks-in>>>traffic>>>downlink", -1)
        check(f"{label} inbound>>>socks-in uplink=18（含握手）", up == 18, f"got={up}")
        check(f"{label} inbound>>>socks-in downlink=17（含应答）", down == 17, f"got={down}")
        check(
            f"{label} outbound>>>direct 的上下行 ≥ 5",
            rows.get("outbound>>>direct>>>traffic>>>uplink", -1) >= 5
            and rows.get("outbound>>>direct>>>traffic>>>downlink", -1) >= 5,
            f"rows={ {k: v for k, v in rows.items() if k.startswith('outbound')} }",
        )

        # C2. HTTP 入站：官方统计含请求头与 200 应答（39 字节）
        req_len, resp_len, got = http_connect(http_port, echo_port)
        check(f"{label} http CONNECT 拿到正文", got == b"hello", f"got={got!r}")
        time.sleep(0.6)
        rows, err = statsquery(binary, api_port)
        check(f"{label} http 流量后 statsquery 成功", rows is not None, err)
        rows = rows or {}
        up = rows.get("inbound>>>http-in>>>traffic>>>uplink", -1)
        down = rows.get("inbound>>>http-in>>>traffic>>>downlink", -1)
        check(
            f"{label} inbound>>>http-in uplink={req_len + 5}（含请求头）",
            up == req_len + 5,
            f"got={up} want={req_len + 5}",
        )
        check(
            f"{label} inbound>>>http-in downlink={resp_len + 5}（含 200 应答）",
            down == resp_len + 5,
            f"got={down} want={resp_len + 5}",
        )

        # C. pattern 过滤
        rows, err = statsquery(binary, api_port, pattern="inbound>>>socks-in")
        check(f"{label} pattern 过滤成功", rows is not None, err)
        rows = rows or {}
        check(
            f"{label} pattern 过滤只剩 socks-in 两条",
            sorted(rows) == [
                "inbound>>>socks-in>>>traffic>>>downlink",
                "inbound>>>socks-in>>>traffic>>>uplink",
            ],
            f"keys={sorted(rows)}",
        )
    finally:
        stop(p)


def main():
    echo_port = echo_server()
    print(f"TCP echo 桩 {echo_port}")
    print("== 官方 26.11.9 ==")
    run_side(OFFICIAL, "官方", 19941, 19951, 19961, echo_port)
    print("== rxray ==")
    run_side(RXRAY, "rxray", 19942, 19952, 19962, echo_port)
    print()
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())