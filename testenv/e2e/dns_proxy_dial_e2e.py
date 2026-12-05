#!/usr/bin/env python3
"""`tcp://` 上游经**代理出站**拨号（vless）。

`dns_dispatcher_dial_e2e.py` 只证明了「经出站」这一步（默认出站是本地 socks 桩）。
真实场景里默认出站通常是 vless/vmess/trojan/ss，DNS 查询要能在代理链上把
「拨到 DNS 服务器」这件事做完。本用例把默认出站设成 vless，看 DNS 查询能不能通。

链路（两侧各一套）：
  dokodemo UDP（DNS 入口） → dns 出站 → `tcp://127.0.0.1:<DNS 桩>`
     → dispatcher 默认出站 = vless 客户端 → vless 服务端 → 本地 DNS 桩

断言：
  1. 查询拿到 DNS 桩给的地址（说明经 vless 把 TCP 打到 DNS 桩上了）；
  2. vless 服务端日志里有 `tunneling request to tcp:127.0.0.1:<DNS 桩>`。

端口：DNS 入口 UDP 19871 / 19872，vless 服务端 19875 / 19876，DNS 桩随机。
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

UUID = "5d2b7c1e-9a44-4f18-8c33-1b2a3d4e5f60"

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


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def tcp_dns_server(hits):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(30)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                c.settimeout(5)
                head = c.recv(2)
                if len(head) < 2:
                    continue
                need = struct.unpack("!H", head)[0]
                data = b""
                while len(data) < need:
                    chunk = c.recv(need - len(data))
                    if not chunk:
                        break
                    data += chunk
                if len(data) < 12:
                    continue
                end = question_end(data, 12)
                qtype = struct.unpack("!H", data[end:end + 2])[0]
                hits.append(qtype)
                q = data[12:end + 4]
                answers = 1 if qtype == 1 else 0
                body = b""
                if answers:
                    body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + bytes([127, 0, 0, 1])
                reply = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body
                c.sendall(struct.pack("!H", len(reply)) + reply)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def query(port, name, timeout=8):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x7C51
    msg = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        msg += bytes([len(label)]) + label.encode()
    msg += b"\x00" + struct.pack("!HH", 1, 1)
    sock.sendto(msg, ("127.0.0.1", port))
    data, _ = sock.recvfrom(2048)
    sock.close()
    flags, ancount = struct.unpack("!HH", data[2:6])
    rcode = flags & 0xF
    off = 12
    while data[off] != 0:
        if data[off] & 0xC0 == 0xC0:
            off += 1
            break
        off += 1 + data[off]
    off += 5
    ips = []
    for _ in range(ancount):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            off += 1
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
    return ips, rcode


def vless_server_cfg(port):
    return {
        "log": {"loglevel": "info", "access": "none"},
        "inbounds": [
            {
                "tag": "vin",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID, "email": "dns@test"}], "decryption": "none"},
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow"}]},
            }
        ],
    }


def client_cfg(dns_port, vless_port, dns_server):
    return {
        "log": {"loglevel": "info", "access": "none"},
        "dns": {"servers": [dns_server]},
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": dns_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"},
            }
        ],
        "outbounds": [
            {
                "tag": "via-vless",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": vless_port,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {"network": "tcp"},
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns"},
        ],
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"}]
        },
    }


def start(binary, cfg):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    p._cfg_path = f.name  # noqa: SLF001  测试脚本自用
    return p


def stop(p):
    p.terminate()
    try:
        out, err = p.communicate(timeout=8)
    except Exception:  # noqa: BLE001
        p.kill()
        out, err = p.communicate()
    try:
        os.unlink(p._cfg_path)  # noqa: SLF001
    except OSError:
        pass
    return (out + err).decode("utf-8", "replace")


def main():
    dns_hits = []
    dns_port = tcp_dns_server(dns_hits)
    print(f"DNS over TCP 桩 {dns_port}")

    cases = [(OFFICIAL, "官方", 19871, 19875), (RXRAY, "rxray", 19872, 19876)]
    for binary, label, entry, vport in cases:
        srv = start(binary, vless_server_cfg(vport))
        time.sleep(1.2)
        cli = start(binary, client_cfg(entry, vport, f"tcp://127.0.0.1:{dns_port}"))
        time.sleep(1.5)
        try:
            ips, rcode = query(entry, "proxy.test")
        except Exception as e:  # noqa: BLE001
            ips, rcode = [], f"异常 {e}"
        cli_log = stop(cli)
        srv_log = stop(srv)

        check(f"{label} tcp:// 经 vless 拿到期望地址", "127.0.0.1" in ips, f"ips={ips} rcode={rcode}")
        # 官方 vless 入站的两行：`firstLen = <n>` + `received request for tcp:<dest>`。
        check(
            f"{label} vless 服务端收到 DNS 连接",
            f"received request for tcp:127.0.0.1:{dns_port}" in srv_log,
            "服务端日志里没有该目标",
        )
        check(
            f"{label} vless 客户端发出 tunneling request",
            f"tunneling request to tcp:127.0.0.1:{dns_port}" in cli_log,
            "客户端日志里没有 tunneling request",
        )
        check(
            f"{label} 客户端走了 default route",
            "app/dispatcher: default route for tcp:127.0.0.1:" in cli_log,
            "客户端日志里没有 default route 行",
        )

    print(f"\n{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())