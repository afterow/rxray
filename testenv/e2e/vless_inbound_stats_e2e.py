#!/usr/bin/env python3
"""vless 入站的 inbound 流量统计口径（官方 26.11.9 与 rxray 对拍）。

官方 `app/proxyman/inbound/worker.go` 把 `stat.CounterConnection` 包在 transport
连接上，所以 `inbound>>>tag>>>traffic>>>uplink` 含 vless 请求头。实测（明文 RAW、
`decryption: none`、目标 `127.0.0.1:<port>`、payload 5 字节）：

  * 请求头 26 字节（version 1 + uuid/flags 17 + addonLen 1 + cmd 1 + port 2 +
    atyp 1 + IPv4 4），`firstLen = 31`
  * 官方 uplink = 31；downlink = **0** —— 下行走了 `CopyRawConn` 的 splice
    零拷贝路径（日志 `CopyRawConn (maybe) readv`），绕过了 `WriteCounter`

rxray 没有 splice 快路径，下行记 payload 5 字节（响应头的 2 字节走裸写、
不进 dispatcher 的泵，因此也不计），其余（uplink 含请求头、outbound 计数）
与官方完全一致。
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PAYLOAD = b"hello"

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
    s.listen(8)
    port = s.getsockname()[1]

    def handle(c):
        try:
            while True:
                data = c.recv(4096)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


def cfg(vless_port, api_port):
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "api": {"tag": "api", "services": ["StatsService"]},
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
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            },
        ],
        # `finalRules: allow` 放行回环目标：官方 freedom 默认 finalrule 会拦截
        # `127.0.0.1`（`target blocked by a finalrule`），与本次要测的统计无关。
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow"}]},
            },
            {"tag": "api", "protocol": "blackhole"},
        ],
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
        },
    }


def start(binary, conf):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(conf, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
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


def statsquery(binary, api_port, pattern=""):
    argv = [
        binary,
        "api",
        "statsquery",
        f"--server=127.0.0.1:{api_port}",
        f"-pattern={pattern}",
    ]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=25)
    text = out.stdout.strip()
    if not text:
        return None, out.stderr.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None, text[:200]
    return {r["name"]: r.get("value", 0) for r in data.get("stat") or []}, ""


def vless_request(dest_port):
    """明文 vless 请求头（IPv4 目标）+ payload，返回 (字节, 头长度)。"""
    head = (
        b"\x00"
        + uuid.UUID(UUID).bytes
        + b"\x00"
        + b"\x01"
        + struct.pack("!H", dest_port)
        + b"\x01"
        + socket.inet_aton("127.0.0.1")
    )
    return head + PAYLOAD, len(head)


def roundtrip(vless_port, dest_port):
    req, hdr = vless_request(dest_port)
    s = socket.create_connection(("127.0.0.1", vless_port), timeout=8)
    s.sendall(req)
    # 官方一次写全（2 字节响应头 + payload），rxray 先写响应头再写 payload。
    buf = b""
    deadline = time.time() + 8
    while len(buf) < 2 + len(PAYLOAD) and time.time() < deadline:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    return hdr, buf


def run_side(binary, label, vless_port, api_port, echo_port, rxray=False):
    p = start(binary, cfg(vless_port, api_port))
    try:
        check(f"{label} vless 入站已监听", wait_port(vless_port), "端口未就绪")
        hdr, got = roundtrip(vless_port, echo_port)
        check(f"{label} 回显 payload 正确", got.endswith(PAYLOAD), f"got={got[:32]!r}")
        time.sleep(0.8)
        rows, err = statsquery(binary, api_port, "inbound>>>vless-in")
        check(f"{label} statsquery 成功", rows is not None, err)
        rows = rows or {}
        up = rows.get("inbound>>>vless-in>>>traffic>>>uplink", -1)
        down = rows.get("inbound>>>vless-in>>>traffic>>>downlink", 0)
        check(
            f"{label} inbound uplink = 请求头 {hdr} + payload {len(PAYLOAD)}",
            up == hdr + len(PAYLOAD),
            f"got={up} want={hdr + len(PAYLOAD)}",
        )
        if rxray:
            # rxray 无 splice 快路径，下行记 payload（响应头 2 字节是裸写，不计）。
            check(
                f"{label} inbound downlink = payload {len(PAYLOAD)}",
                down == len(PAYLOAD),
                f"got={down} want={len(PAYLOAD)}",
            )
        else:
            # 官方走 `CopyRawConn` splice，下行不经过 `CounterConnection`，记 0。
            check(
                f"{label} inbound downlink = 0（splice 不计下行）",
                down == 0,
                f"got={down}",
            )
        out, err2 = statsquery(binary, api_port, "outbound>>>direct")
        check(f"{label} statsquery(outbound) 成功", out is not None, err2)
        out = out or {}
        oup = out.get("outbound>>>direct>>>traffic>>>uplink", -1)
        odown = out.get("outbound>>>direct>>>traffic>>>downlink", -1)
        check(f"{label} outbound uplink = payload", oup == len(PAYLOAD), f"got={oup}")
        check(f"{label} outbound downlink = payload", odown == len(PAYLOAD), f"got={odown}")
    finally:
        stop(p)


def main():
    echo_port = echo_server()
    print("vless 入站统计（官方 vs rxray）")
    run_side(OFFICIAL, "官方", 31001, 31011, echo_port)
    run_side(RXRAY, "rxray", 31002, 31012, echo_port, rxray=True)
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())