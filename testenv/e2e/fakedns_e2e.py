#!/usr/bin/env python3
"""`fakeDns` 数据面验收：假地址池 + `servers: ["fakedns"]` + `destOverride: ["fakedns"]`。

官方（26.11.9）的语义：
- 顶层 `fakeDns`（对象或数组）建假地址池，算法是「池首地址 + unixMilli 对池容量取模」，
  池内地址与域名双向映射，LRU 容量 `poolSize`；
- `dns.servers` 里写 `"fakedns"` 时 A/AAAA 查询直接回池里的假地址，`ttl` 固定 1，
  不查上游；
- `destOverride: ["fakedns"]` 在分发前把假 IP 还原成域名（日志
  `fake dns got domain: <域名> for ip: <假 IP>`），还原出的域名参与路由。

用例：
  1. 通过 DNS 入口查 `allow.test` 的 A：拿到 10.111.0.0/16 内的地址，ttl=1，同域名稳定；
  2. 用 socks 直接连那个假 IP：xray 还原成域名后命中 `domain: ["allow.test"]` 规则，
     交给本机一个「上游 socks 服务器」；它记下收到的 CONNECT 目标——是 `allow.test`
     才算真的还原了（没还原就会是那个假 IP）；
  3. `fakeDns` 配置非法（缺 `poolSize`）时两侧都起不来。

端口：DNS 入口 UDP 19761 / 19762，socks 19763 / 19764，上游 socks 随机。
"""
import json
import os
import socket
import struct
import subprocess
import sys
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


def socks_upstream(targets):
    """极简 socks5 服务端：记下 xray 送来的 CONNECT 目标，然后回 ECHO。"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(20)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            if c.recv(3)[:2] != b"\x05\x01":
                return
            c.sendall(b"\x05\x00")
            head = c.recv(4)
            atyp = head[3]
            if atyp == 1:
                host = socket.inet_ntoa(c.recv(4))
            elif atyp == 3:
                host = c.recv(c.recv(1)[0]).decode()
            else:
                host = socket.inet_ntop(socket.AF_INET6, c.recv(16))
            c.recv(2)
            targets.append(host)
            c.sendall(b"\x05\x00\x00\x01" + bytes(4) + bytes(2))
            data = c.recv(64)
            c.sendall(b"ECHO:" + data)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def query_a(port, name, timeout=4):
    """发一条 A 查询，返回 (地址列表, ttl 列表, rcode)。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x5A17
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
    off += 5  # 根域名结束符 + qtype + qclass
    ips, ttls = [], []
    for _ in range(ancount):
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            off += 1
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
            ttls.append(ttl)
    return ips, ttls, rcode


def socks_connect_ip(port, ip, dest_port, timeout=6):
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    c.sendall(b"\x05\x01\x00")
    if c.recv(2) != b"\x05\x00":
        raise RuntimeError("socks greeting failed")
    packed = socket.inet_aton(ip)
    c.sendall(b"\x05\x01\x00\x01" + packed + dest_port.to_bytes(2, "big"))
    head = c.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError(f"socks connect failed: {head!r}")
    if head[3] == 1:
        c.recv(4)
    elif head[3] == 3:
        c.recv(c.recv(1)[0])
    else:
        c.recv(16)
    c.recv(2)
    return c


def config(socks_port, dns_port, up_port, fake=None):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "fakeDns": fake or {"ipPool": "10.111.0.0/16", "poolSize": 65535},
        "dns": {"servers": ["fakedns"]},
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": dns_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "8.8.8.8", "port": 53, "network": "udp"},
            },
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
                "sniffing": {"enabled": True, "destOverride": ["fakedns"]},
            },
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "blackhole", "settings": {}},
            {
                "tag": "to-echo",
                "protocol": "socks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": up_port}]},
            },
            {"tag": "dns-out", "protocol": "dns"},
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["dns-in"],
                    "outboundTag": "dns-out",
                },
                {"type": "field", "domain": ["allow.test"], "outboundTag": "to-echo"},
            ]
        },
    }


def run(binary, cfg, socks_port, timeout=12):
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
    end = time.time() + timeout
    while time.time() < end:
        if p.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", socks_port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    p._cfg_file = f.name
    return p


def stop(p):
    try:
        p.terminate()
        out, err = p.communicate(timeout=8)
    except Exception:  # noqa: BLE001
        p.kill()
        out, err = p.communicate()
    try:
        os.unlink(p._cfg_file)
    except OSError:
        pass
    return out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def main():
    targets = []
    up = socks_upstream(targets)
    print(f"上游 socks 端口 {up}")
    results = {}
    for binary, socks_port, dns_port, label in [
        (OFFICIAL, 19763, 19761, "官方"),
        (RXRAY, 19764, 19762, "rxray"),
    ]:
        p = run(binary, config(socks_port, dns_port, up), socks_port)
        if p.poll() is not None:
            out, err = stop(p)
            check(f"{label}: fakeDns 配置能启动", False, (out + err)[-600:])
            continue

        # 1) DNS 入口拿到池内假地址，ttl 固定 1。
        try:
            ips, ttls, rcode = query_a(dns_port, "allow.test")
        except Exception as e:  # noqa: BLE001
            ips, ttls, rcode = [], [], f"异常 {e}"
        in_pool = [
            ip
            for ip in ips
            if ip.startswith("10.111.")
        ]
        check(f"{label}: A 查询回池内假地址", bool(in_pool), f"ips={ips} rcode={rcode}")
        check(f"{label}: 假地址 ttl=1", ttls == [1] * len(ips) and bool(ips), f"ttls={ttls}")
        ips2, _, _ = query_a(dns_port, "allow.test") if in_pool else ([], [], 0)
        check(f"{label}: 同域名地址稳定", ips2 == ips, f"{ips} vs {ips2}")

        # 2) 直接连假 IP：还原成域名后命中 domain 规则，交给上游 socks。
        got = b""
        before = len(targets)
        if in_pool:
            try:
                c = socks_connect_ip(socks_port, in_pool[0], 443)
                c.sendall(b"hi")
                c.settimeout(5)
                got = c.recv(32)
                c.close()
            except Exception:  # noqa: BLE001
                got = b""
        seen = targets[before:]
        check(f"{label}: 假 IP 被还原并命中域名规则", got.startswith(b"ECHO:"), f"got={got!r}")
        check(f"{label}: 上游看到的目标是域名", seen == ["allow.test"], f"seen={seen}")

        out, err = stop(p)
        text = out + err
        results[label] = text
        # 3) 日志里能看出还原动作。
        check(
            f"{label}: 日志记录假地址还原",
            "allow.test" in text and (in_pool[0] in text if in_pool else False),
            "",
        )

    # 4) 非法池配置：缺 poolSize，两侧都起不来。
    bad = {"ipPool": "10.111.0.0/16"}
    for binary, socks_port, dns_port, label in [
        (OFFICIAL, 19765, 19766, "官方"),
        (RXRAY, 19767, 19768, "rxray"),
    ]:
        p = run(binary, config(socks_port, dns_port, up, fake=bad), socks_port)
        died = p.poll() is not None
        out, err = stop(p)
        check(f"{label}: 非法 fakeDns 起不来", died, (out + err)[-300:])
        print(f"    [{label}] 错误文本：{(out + err).strip().splitlines()[-1] if (out + err).strip() else '(无)'}")

    for label, text in results.items():
        print(f"--- {label} 日志片段 ---")
        for line in text.splitlines():
            if "fake" in line.lower() or "allow.test" in line:
                print("   ", line[:200])

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())