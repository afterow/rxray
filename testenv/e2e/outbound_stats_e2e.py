#!/usr/bin/env python3
"""出站（outbound）流量统计口径：官方 26.11.9 与 rxray 对拍。

官方在 dispatcher 的 `getLink` 上给连接套 `SizeStatWriter`，所以出站计数是
**实时**的（长连接期间 `api statsquery` 就能看到），并且记的是 transport 层
真实字节——含协议头、长度字段、AEAD tag、随机 padding。

rxray 早先把出站统计放在连接结束时一次性入库，且算的是明文 payload，结果
三种代理出站的 `outbound>>>tag>>>traffic>>>*` 全是 0。现在的做法是把
`stats::outbound_meter` 包在拨号得到的 socket 上，写=uplink、读=downlink，
每块立即入库。

对拍方法：被测二进制作**客户端**（socks 入站 + 出站 tag `proxy`），服务端
统一用官方 26.11.9，这样 `proxy` 的出站字节必须与服务端入站看到的字节守恒。

一个「CONNECT 127.0.0.1:<echo> + 5 字节回环」的实测口径：

    trojan  官方 0/5   rxray 5/5   （官方上行走 CopyRawConn splice，不计上行）
    vmess   官方 23/99 左右浮动     rxray 上行 == 服务端入站上行（守恒）
    ss2022  官方 494/80 上下浮动    rxray 下行 80，上行 == 服务端入站上行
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
TROJAN_PASSWORD = "pass123"
VMESS_UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SS_METHOD = "2022-blake3-aes-128-gcm"
SS_KEY = base64.b64encode(b"0123456789abcdef").decode()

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


def server_cfg(proto, tport, aport):
    """服务端：官方二进制，入站为被测协议，tag 固定 p-in。"""
    if proto == "trojan":
        inbound = {
            "tag": "p-in",
            "listen": "127.0.0.1",
            "port": tport,
            "protocol": "trojan",
            "settings": {"clients": [{"password": TROJAN_PASSWORD}]},
        }
    elif proto == "vmess":
        inbound = {
            "tag": "p-in",
            "listen": "127.0.0.1",
            "port": tport,
            "protocol": "vmess",
            "settings": {"clients": [{"id": VMESS_UUID}]},
        }
    elif proto == "ss":
        inbound = {
            "tag": "p-in",
            "listen": "127.0.0.1",
            "port": tport,
            "protocol": "shadowsocks",
            "settings": {"method": SS_METHOD, "password": SS_KEY, "network": "tcp"},
        }
    else:
        raise ValueError(proto)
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
            inbound,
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


def client_cfg(proto, sport, tport, aport):
    """客户端：被测二进制，socks 入站 + 出站 tag proxy + api。"""
    if proto == "trojan":
        out = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {"address": "127.0.0.1", "port": tport, "password": TROJAN_PASSWORD}
                ]
            },
        }
    elif proto == "vmess":
        out = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": "127.0.0.1",
                        "port": tport,
                        "users": [{"id": VMESS_UUID, "security": "auto"}],
                    }
                ]
            },
        }
    elif proto == "ss":
        out = {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": tport,
                        "method": SS_METHOD,
                        "password": SS_KEY,
                    }
                ]
            },
        }
    else:
        raise ValueError(proto)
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
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": sport,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            },
        ],
        "outbounds": [out, {"tag": "api", "protocol": "blackhole"}],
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


def run_side(proto, server_bin, client_bin, label, ports, echo_port, strict):
    """跑一侧并查询两侧统计。strict=True（rxray）时做硬断言，官方只做参照打印。

    官方的上行会走 `CopyRawConn` splice（`proxy/copy.go`），上行写路径绕过
    `SizeStatWriter`，所以官方自己的出站 uplink 有时是 0（trojan 就是），
    不能拿它当断言基准。
    """
    tport, saport, sport, caport = ports
    sp = start(server_bin, server_cfg(proto, tport, saport))
    cp = start(client_bin, client_cfg(proto, sport, tport, caport))
    try:
        check(f"{label}/{proto} 服务端已监听", wait_port(tport), "端口未就绪")
        check(f"{label}/{proto} 客户端 socks 已监听", wait_port(sport), "端口未就绪")
        got = socks_roundtrip(sport, echo_port)
        check(f"{label}/{proto} 回显 payload 正确", got.endswith(PAYLOAD), f"got={got[:16]!r}")
        # 官方是实时累加，连接没结束也能查到；这里仍等一下让最后一块落库。
        time.sleep(1.0)
        rows, err = statsquery(client_bin, caport, "outbound>>>proxy")
        check(f"{label}/{proto} 客户端 statsquery 成功", rows is not None, err)
        rows = rows or {}
        up = rows.get("outbound>>>proxy>>>traffic>>>uplink", -1)
        down = rows.get("outbound>>>proxy>>>traffic>>>downlink", -1)
        srows, serr = statsquery(server_bin, saport, "inbound>>>p-in")
        check(f"{label}/{proto} 服务端 statsquery 成功", srows is not None, serr)
        srows = srows or {}
        sup = srows.get("inbound>>>p-in>>>traffic>>>uplink", -1)
        sdown = srows.get("inbound>>>p-in>>>traffic>>>downlink", -1)
        print(f"    {label}/{proto} out={up}/{down} server_in={sup}/{sdown}")
        if not strict:
            return up, down, sup, sdown

        check(f"{label}/{proto} 出站 uplink 不再是 0", up > 0, f"got={up}")
        check(
            f"{label}/{proto} 出站 downlink >= payload {len(PAYLOAD)}",
            down >= len(PAYLOAD),
            f"got={down}",
        )
        # 出站写出的字节必须与服务端从同一条流读到的相等：证明计量发生在
        # socket / transport 层，而不是明文 payload 层。
        check(
            f"{label}/{proto} 出站 uplink 与服务端入站 uplink 守恒",
            up == sup,
            f"out={up} server_in={sup}",
        )
        if sdown > 0:
            check(
                f"{label}/{proto} 出站 downlink 与服务端入站 downlink 守恒",
                down == sdown,
                f"out={down} server_in={sdown}",
            )
        return up, down, sup, sdown
    finally:
        stop(cp)
        stop(sp)


def main():
    echo_port = echo_server()
    print("出站统计（官方 vs rxray，被测作客户端，服务端统一官方 26.11.9）")

    for proto, base in (("trojan", 34000), ("vmess", 34100), ("ss", 34200)):
        ports = (base + 1, base + 2, base + 3, base + 4)
        run_side(proto, OFFICIAL, OFFICIAL, "官方", ports, echo_port, strict=False)
        ports = (base + 11, base + 12, base + 13, base + 14)
        up, down, sup, sdown = run_side(
            proto, OFFICIAL, RXRAY, "rxray", ports, echo_port, strict=True
        )
        if proto == "trojan":
            # trojan 请求头 68 字节 + payload 5，响应无协议头所以 downlink 就是 5。
            check(
                "rxray/trojan 出站 uplink = 请求头 68 + payload 5",
                up == 68 + len(PAYLOAD),
                f"got={up}",
            )
            check("rxray/trojan 出站 downlink = payload 5", down == 5, f"got={down}")
        if proto == "ss":
            # ss-2022 下行 = salt 32 + [len 2 + tag 16] + payload 5 + [len 3 + tag 16] = 80，
            # 与官方一致；上行随每块 padding 浮动，只做守恒与下界断言。
            check("rxray/ss 出站 downlink 与官方同为 80", down == 80, f"got={down}")
            check("rxray/ss 出站 uplink 至少含 salt 与 tag", up >= 62, f"got={up}")
        if proto == "vmess":
            # vmess 响应头 + padding 使得 downlink 大于 payload，且随 padding 浮动。
            check("rxray/vmess 出站 downlink 含响应头", down > len(PAYLOAD), f"got={down}")

    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())