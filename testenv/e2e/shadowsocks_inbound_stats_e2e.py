#!/usr/bin/env python3
"""shadowsocks 入站的 inbound 流量统计口径（官方 26.11.9 与 rxray 对拍）。

官方把 `stat.CounterConnection` 包在 transport 连接上，所以
`inbound>>>tag>>>traffic>>>uplink/downlink` 记的是 socket 上的**加密字节**：
salt、每块的长度字段与 AEAD tag、ss-2022 的随机 padding 全都算在内。这和
socks/http/vless/vmess/trojan 那几支不同——它们的协议头是明文，「头 + payload」
与 transport 字节等价；shadowsocks 加密后 payload 层推不出这些开销。

实测（客户端统一用官方 26.11.9，target 为 127.0.0.1 的 echo，payload 5 字节）：

- `2022-blake3-aes-128-gcm`：官方 downlink 稳定 **80**；uplink 每次不同
  （客户端 padding 随机，实测 319～969），下界是 salt 16 + 块 2+16+12+16 = 62。
- `aes-128-gcm`（legacy）：官方与 rxray uplink 都是 **96**（salt 16 + 分帧开销
  确定）；官方 downlink 为 **0**（freedom 直连回环走 `CopyRawConn` splice，
  绕过 `WriteCounter`，与 vless/vmess 同一现象），rxray 为 **55**。
"""
import base64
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

PAYLOAD = b"hello"
PASSWORD_LEGACY = "pass123"
PASSWORD_2022 = base64.b64encode(b"0123456789abcdef").decode()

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


def server_cfg(tport, aport, method, password):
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
                "port": aport,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            {
                "tag": "ss-in",
                "listen": "127.0.0.1",
                "port": tport,
                "protocol": "shadowsocks",
                "settings": {"method": method, "password": password},
            },
        ],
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


def client_cfg(sport, tport, method, password):
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": sport,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [
            {
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": "127.0.0.1",
                            "port": tport,
                            "method": method,
                            "password": password,
                        }
                    ]
                },
            }
        ],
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


def socks_roundtrip(sport, dest_port):
    s = socket.create_connection(("127.0.0.1", sport), timeout=8)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(
        b"\x05\x01\x00\x01"
        + socket.inet_aton("127.0.0.1")
        + struct.pack("!H", dest_port)
    )
    rep = s.recv(10)
    assert len(rep) >= 2 and rep[1] == 0, rep
    s.sendall(PAYLOAD)
    buf = b""
    deadline = time.time() + 8
    while len(buf) < len(PAYLOAD) and time.time() < deadline:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    return buf


def run_side(server_bin, label, case, tport, aport, sport, echo_port):
    method, password, spec = case
    sp = start(server_bin, server_cfg(tport, aport, method, password))
    cp = start(OFFICIAL, client_cfg(sport, tport, method, password))
    try:
        check(f"{label}/{method} 入站已监听", wait_port(tport), "端口未就绪")
        check(f"{label}/{method} 客户端 socks 已监听", wait_port(sport), "端口未就绪")
        got = socks_roundtrip(sport, echo_port)
        check(f"{label}/{method} 回显 payload 正确", got.endswith(PAYLOAD), f"got={got[:16]!r}")
        time.sleep(1.0)
        rows, err = statsquery(server_bin, aport, "inbound>>>ss-in")
        check(f"{label}/{method} statsquery 成功", rows is not None, err)
        rows = rows or {}
        up = rows.get("inbound>>>ss-in>>>traffic>>>uplink", -1)
        down = rows.get("inbound>>>ss-in>>>traffic>>>downlink", -1)

        if spec.get("up_exact") is not None:
            check(
                f"{label}/{method} inbound uplink = salt + 分帧开销（{spec['up_exact']}）",
                up == spec["up_exact"],
                f"got={up}",
            )
        else:
            # ss-2022 客户端每次随机 padding，只能断言下界：
            # salt 16 + 一个块（长度 2 + 长度 tag 16 + 明文 12 + 数据 tag 16）= 62。
            check(
                f"{label}/{method} inbound uplink 含 salt 与 AEAD 块开销（>= {spec['up_min']}）",
                up >= spec["up_min"],
                f"got={up}",
            )
        check(
            f"{label}/{method} inbound uplink 不只是 payload",
            up > len(PAYLOAD),
            f"got={up}",
        )
        if spec.get("down_zero_ok"):
            # legacy：官方 freedom 回环走 splice，`WriteCounter` 被绕过。
            check(
                f"{label}/{method} inbound downlink 为 0（splice）或含 salt（{spec['down']}）",
                down in (0, spec["down"]),
                f"got={down}",
            )
        else:
            check(
                f"{label}/{method} inbound downlink = salt + 块开销（{spec['down']}）",
                down == spec["down"],
                f"got={down}",
            )
    finally:
        stop(cp)
        stop(sp)


def main():
    echo_port = echo_server()
    print("shadowsocks 入站统计（官方 vs rxray，客户端统一用官方）")
    cases = [
        ("2022-blake3-aes-128-gcm", PASSWORD_2022, {"up_min": 62, "down": 80}),
        ("aes-128-gcm", PASSWORD_LEGACY, {"up_exact": 96, "down": 55, "down_zero_ok": True}),
    ]
    for i, case in enumerate(cases):
        method, password, spec = case
        shown = (method, password, spec)
        run_side(OFFICIAL, "官方", shown, 35001 + i * 2, 35011 + i * 2, 35101 + i * 2, echo_port)
        run_side(RXRAY, "rxray", shown, 35002 + i * 2, 35012 + i * 2, 35102 + i * 2, echo_port)
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())