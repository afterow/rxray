#!/usr/bin/env python3
"""`dns.servers` 的 `localhost` / `tcp://` / `tcp+local://` 三种取址方式。

官方（26.11.9）的语义：
- `"localhost"`：系统解析器（`getaddrinfo`），TTL 用 `dns.DefaultTTL` = 300；
- `"tcp://host:port"`：DNS over TCP（RFC 7766，2 字节长度前缀），经 dispatcher 拨号；
- `"tcp+local://host:port"`：同样 TCP，但直连、不经出站；
- 应答里的 A/AAAA 与 TTL 原样带回去。

用例（每个 binary 各起一份 xray，dokodemo UDP + `dns` 出站做 DNS 入口）：
  1. `tcp://127.0.0.1:<桩>`：查询走 TCP 桩，拿到 127.0.0.1 与桩给的 TTL 30；
  2. `tcp+local://127.0.0.1:<桩>`：同样命中桩；
  2b. `tcp://localhost:<桩>`：主机名先解析再连（官方交给 dispatcher，rxray 用系统解析）；
  3. `"localhost"`：查 `localhost` 拿到 127.0.0.1，TTL 300。

端口：DNS 入口 UDP 19771 / 19772 / 19773，TCP DNS 桩随机。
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

from _wait import wait_log_contains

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


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def tcp_dns_server(hits):
    """DNS over TCP 桩：回 127.0.0.1、TTL 30。"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(4)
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
                hits.append((qtype, s.getsockname()[1]))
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


def query(port, name, timeout=5):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x7C31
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


def config(dns_port, servers, access="none"):
    return {
        "log": {"loglevel": "debug", "access": access, "error": ""},
        "dns": {"servers": servers},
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
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns"},
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"}
            ]
        },
    }


def run_once(binary, cfg, dns_port, label, expect_ip, expect_ttl, name="a.test", access_path=None,
             wait_access=False):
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
    # dokodemo UDP 没有 TCP 监听，直接等一会儿再查。
    time.sleep(1.5)
    try:
        ips, ttls, rcode = query(dns_port, name)
    except Exception as e:  # noqa: BLE001
        ips, ttls, rcode = [], [], f"异常 {e}"
    # access 行是进程写盘后才有的：并行（2 核抢）时 terminate 往往早于落盘，
    # 断言就拿到 lines=[]。这里等这一行出现，等不到再按原样判失败。
    if access_path and wait_access:
        wait_log_contains([access_path], [" from DNS "], timeout=6.0)
    p.terminate()
    try:
        out, err = p.communicate(timeout=8)
    except Exception:  # noqa: BLE001
        p.kill()
        out, err = p.communicate()
    try:
        os.unlink(f.name)
    except OSError:
        pass
    check(f"{label}: 拿到期望地址", expect_ip in ips, f"ips={ips} rcode={rcode}")
    if expect_ttl:
        check(f"{label}: TTL={expect_ttl}", ttls == [expect_ttl] * len(ips) and bool(ips), f"ttls={ttls}")
    if access_path:
        try:
            with open(access_path, encoding="utf-8") as fh:
                lines = [ln.strip() for ln in fh if ln.strip()]
        except OSError:
            lines = []
        try:
            os.unlink(access_path)
        except OSError:
            pass
        return lines
    return (out + err).decode("utf-8", "replace")


def main():
    hits = []
    up = tcp_dns_server(hits)
    print(f"TCP DNS 桩端口 {up}")

    cases = [
        ("tcp://", lambda: f"tcp://127.0.0.1:{up}", 30),
        ("tcp+local://", lambda: f"tcp+local://127.0.0.1:{up}", 30),
        ("tcp://localhost", lambda: f"tcp://localhost:{up}", 30),
    ]
    port = 19771
    for binary, label in [(OFFICIAL, "官方"), (RXRAY, "rxray")]:
        for scheme, mk, ttl in cases:
            before = len(hits)
            run_once(binary, config(port, [mk()]), port, f"{label} {scheme}", "127.0.0.1", ttl)
            check(
                f"{label} {scheme} 真的走了 TCP",
                len(hits) > before,
                f"hits={hits[before:]}",
            )
            port += 1
        # localhost：系统解析器，TTL 300。
        run_once(binary, config(port, ["localhost"]), port, f"{label} localhost", "127.0.0.1", 300, name="localhost")
        port += 1
        # 拨号前的 AccessMessage：带 +local 记 `local`，不带 +local 记 dispatcher 的
        # `<system> >> <默认出站>`。
        # 官方：`tcp://` 经 dispatcher，记一条 `DNS ... tcp:<addr> [<system> >> <出站>]`；
        # `tcp+local://` 用 `internet.DialSystem` 直连，不记 access。
        for scheme, want in [
            ("tcp+local://", None),
            ("tcp://", ">>"),
        ]:
            access = os.path.join(tempfile.gettempdir(), f"dns-access-{port}.log")
            lines = run_once(
                binary,
                config(port, [f"{scheme}127.0.0.1:{up}"], access=access),
                port,
                f"{label} {scheme} access",
                "127.0.0.1",
                30,
                access_path=access,
                wait_access=(scheme == "tcp://"),
            )
            dns_lines = [ln for ln in lines if " from DNS " in ln and " tcp:" in ln]
            if want is None:
                check(f"{label} {scheme} 不记 access", not dns_lines, f"line={dns_lines}")
            else:
                check(f"{label} {scheme} 有 DNS 拨号日志", bool(dns_lines), f"lines={lines}")
                check(
                    f"{label} {scheme} detour 含 {want}",
                    bool(dns_lines) and want in dns_lines[0],
                    f"line={dns_lines[0] if dns_lines else lines}",
                )
            port += 1

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())