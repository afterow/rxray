#!/usr/bin/env python3
"""UDP 上游（`dns.servers` 里的裸地址）经**代理出站**发出（vless）。

官方 `app/dns/nameserver_udp.go` 用 `udp.NewDispatcher(dispatcher, s.HandleResponse)`
再加 `Dispatch(toDnsContext(...), dest, payload)`：UDP 查询同样由 dispatcher 决定出站，
默认出站是代理时会跟着走代理。本用例把默认出站设成 vless，看 UDP DNS 能不能通。

链路（两侧各一套）：
  dokodemo UDP（DNS 入口） → dns 出站 → UDP `<DNS 桩>`
     → dispatcher 默认出站 = vless 客户端 → vless 服务端 → 本地 UDP DNS 桩

断言：
  1. 查询拿到 DNS 桩给的地址（说明经 vless 把 UDP 打到桩上了）；
  2. vless 服务端日志里有 `received request for udp:<DNS 桩>`。

端口：DNS 入口 UDP 19881 / 19882，vless 服务端 19885 / 19886，DNS 桩随机。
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


def udp_dns_server(hits):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.settimeout(30)

    def loop():
        while True:
            try:
                data, peer = s.recvfrom(4096)
            except OSError:
                return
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
            try:
                s.sendto(reply, peer)
            except OSError:
                pass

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
        "dns": {"servers": [{"address": "127.0.0.1", "port": dns_server}]},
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
    hits = []
    dns_port = udp_dns_server(hits)
    print(f"DNS over UDP 桩 {dns_port}")

    cases = [(OFFICIAL, "官方", 19881, 19885), (RXRAY, "rxray", 19882, 19886)]
    for binary, label, entry, vport in cases:
        srv = start(binary, vless_server_cfg(vport))
        time.sleep(1.2)
        cli = start(binary, client_cfg(entry, vport, dns_port))
        time.sleep(1.5)
        try:
            ips, rcode = query(entry, "udp-proxy.test")
        except Exception as e:  # noqa: BLE001
            ips, rcode = [], f"异常 {e}"
        cli_log = stop(cli)
        srv_log = stop(srv)

        check(f"{label} UDP 上游经 vless 拿到期望地址", "127.0.0.1" in ips, f"ips={ips} rcode={rcode}")
        check(
            f"{label} vless 服务端收到 UDP 报文",
            f"received request for udp:127.0.0.1:{dns_port}" in srv_log,
            "服务端日志里没有该目标",
        )
        if label == "rxray":
            print("---- rxray 客户端日志片段 ----")
            for line in cli_log.splitlines():
                if "dns" in line.lower() or "dispatch" in line.lower() or "vless" in line.lower():
                    print("   ", line)
            print("---- rxray 服务端日志片段 ----")
            for line in srv_log.splitlines():
                if "udp" in line.lower() or "vless" in line.lower():
                    print("   ", line)

    print()
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
