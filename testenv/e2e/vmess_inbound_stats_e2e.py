#!/usr/bin/env python3
"""vmess 入站的 inbound 流量统计口径（官方 26.11.9 与 rxray 对拍）。

官方把 `stat.CounterConnection` 包在 transport 连接上，所以 vmess 的
`inbound>>>tag>>>traffic>>>uplink` 从第一字节（16 字节 authID）起算，含
长度密文(18) + nonce(8) + 密文请求头，`downlink` 含响应头。

vmess 的请求头在客户端侧带随机 padding（header padding 0..15，开了
`globalPadding` 时 body 每个 chunk 还有 0..512 随机长度），因此**上行字节数
天然不可精确预测**；本用例断言的是「协议头确实被计入」这一口径：

  * uplink  >= payload + 16(authID) + 18(len) + 8(nonce) + 38(最小明文头) + 16(tag)
  * uplink  <= payload + 2048（上限，防止把 payload 重复计多次）
  * downlink：官方可能为 0（下行命中 `CopyRawConn` 的 splice 零拷贝，绕过
    `WriteCounter`，与 vless 同一现象），rxray 记响应头 + payload

两侧都用官方 26.11.9 作客户端（同一个 socks 入站 + vmess 出站），保证
「客户端行为」这一侧的变量被消掉。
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


def server_cfg(vport, aport):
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
                "tag": "vmess-in",
                "listen": "127.0.0.1",
                "port": vport,
                "protocol": "vmess",
                "settings": {"clients": [{"id": UUID}]},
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


def client_cfg(sport, vport):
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
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": vport,
                            "users": [{"id": UUID, "security": "auto", "alterId": 0}],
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


def run_side(server_bin, label, vport, aport, sport, echo_port):
    sp = start(server_bin, server_cfg(vport, aport))
    cp = start(OFFICIAL, client_cfg(sport, vport))
    try:
        check(f"{label} vmess 入站已监听", wait_port(vport), "端口未就绪")
        check(f"{label} 客户端 socks 已监听", wait_port(sport), "端口未就绪")
        got = socks_roundtrip(sport, echo_port)
        check(f"{label} 回显 payload 正确", got.endswith(PAYLOAD), f"got={got[:16]!r}")
        # 计数是异步累加的：并行（2 核抢）时 1s 可能还没落账，断言就会读到 -1/0。
        # 这里按「uplink 出现正数」轮询，最多 8s，读到就往下走。
        rows, err, up = None, "", -1
        for _ in range(40):
            rows, err = statsquery(server_bin, aport, "inbound>>>vmess-in")
            if rows:
                up = rows.get("inbound>>>vmess-in>>>traffic>>>uplink", -1)
                if up > 0:
                    break
            time.sleep(0.2)
        check(f"{label} statsquery 成功", rows is not None, err)
        rows = rows or {}
        up = rows.get("inbound>>>vmess-in>>>traffic>>>uplink", -1)
        down = rows.get("inbound>>>vmess-in>>>traffic>>>downlink", -1)
        # 头部下界：16(authID) + 18(长度密文) + 8(nonce) + 38(最小明文头) + 16(GCM tag)
        low = len(PAYLOAD) + 16 + 18 + 8 + 38 + 16
        check(
            f"{label} uplink 含协议头（>={low}）",
            up >= low,
            f"got={up} want>={low}",
        )
        check(
            f"{label} uplink 未重复计数 payload（<=2048）",
            up <= 2048,
            f"got={up}",
        )
        if label == "官方":
            # 命中 splice 时官方 downlink 为 0；未命中时含响应头。
            check(
                f"{label} downlink 为 0（splice）或含响应头",
                down == 0 or down >= len(PAYLOAD) + 16,
                f"got={down}",
            )
        else:
            check(
                f"{label} downlink 含响应头（>={len(PAYLOAD) + 16}）",
                down >= len(PAYLOAD) + 16,
                f"got={down}",
            )
        # 这里只防「payload 被重复计多次」：官方没有 splice 时会把响应头（最多约 64 字节
        # 缓冲）连同 payload 一起记，实测出现过 66，所以上界给 响头上限 + payload 一次。
        check(
            f"{label} downlink 未重复计数 payload（<=128）",
            down <= 128,
            f"got={down}",
        )
    finally:
        stop(cp)
        stop(sp)


def main():
    echo_port = echo_server()
    print("vmess 入站统计（官方 vs rxray，客户端统一用官方）")
    run_side(OFFICIAL, "官方", 32001, 32011, 32101, echo_port)
    run_side(RXRAY, "rxray", 32002, 32012, 32102, echo_port)
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())