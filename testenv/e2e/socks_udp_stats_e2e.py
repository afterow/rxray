#!/usr/bin/env python3
"""socks UDP ASSOCIATE 的上下行统计口径（官方 26.11.9 对拍）。

官方把统计挂在 transport 层：
- **入站**：`SizeStatWriter` 包住 socks 的 UDP socket，读到/写回多少字节算多少，
  所以含 socks UDP 头（10 字节地址头），控制连接（greeting + request + 两条应答）
  也计在同一条入站上；
- **出站**：dispatcher 的 udp link 只包住 UDP 载荷，socks UDP 头在入站侧已经剥掉，
  所以 freedom 出站只有载荷字节。

rxray 原来这一步整块是空的：入站只记了控制连接的 13/12，UDP 数据面 0 字节；
出站干脆 0/0。修好后两侧逐字段相等（一条 5 字节的 hello 回环：入站 28/32、
出站 5/10）。

第二个场景验证逐包路由：把 UDP 目标指到另一个 freedom tag（`alt`），出站计数
必须记到 `alt`，`direct` 保持 0。

# E2E_PORTS: 24501(控制/数据 socks), 24502(api), 24503(udp echo), 24511-24514(场景二)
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

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

ok = 0
fail = 0
PAYLOAD = b"hello"
REPLY = b"ECHO:" + PAYLOAD


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def stat_block():
    return {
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
    }


def config(sport, aport, alt_rule=False):
    c = stat_block()
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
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
            "settings": {"auth": "noauth", "udp": True},
        },
    ]
    c["outbounds"] = [
        {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
        {"tag": "alt", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
        {"tag": "api", "protocol": "blackhole"},
    ]
    rules = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
    if alt_rule:
        # 只把 UDP 指到 alt：TCP（api 控制流）不受影响。
        rules.append(
            {
                "type": "field",
                "network": "udp",
                "inboundTag": ["socks-in"],
                "outboundTag": "alt",
            }
        )
    c["routing"] = {"rules": rules}
    return c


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


def wait_tcp(port, timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.1)
        finally:
            s.close()
    return False


def stats(binary, aport, pattern=""):
    out = subprocess.run(
        [binary, "api", "statsquery", f"--server=127.0.0.1:{aport}", f"-pattern={pattern}"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    try:
        d = json.loads(out.stdout)
    except json.JSONDecodeError:
        return None
    return {r["name"]: r.get("value", 0) for r in d.get("stat") or []}


def echo_server(port, stop_ev):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop_ev.is_set():
        try:
            d, a = s.recvfrom(4096)
            s.sendto(b"ECHO:" + d, a)
        except (OSError, TimeoutError):
            continue
    s.close()


def udp_associate(sport, dport, times=1):
    """走完整 SOCKS5 UDP ASSOCIATE，发 times 个包，回 (payload 列表, 控制连接, udp socket)。"""
    ctl = socket.create_connection(("127.0.0.1", sport), timeout=6)
    ctl.sendall(b"\x05\x01\x00")
    assert ctl.recv(2) == b"\x05\x00", "socks greeting"
    ctl.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
    rep = ctl.recv(10)
    assert len(rep) >= 10 and rep[1] == 0, rep
    rport = struct.unpack("!H", rep[8:10])[0]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(6)
    got = []
    for _ in range(times):
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dport)
        u.sendto(pkt + PAYLOAD, ("127.0.0.1", rport))
        data, _ = u.recvfrom(4096)
        # 回包也带 10 字节 socks UDP 头，剥掉后应等于 ECHO:<payload>
        got.append(data[10:] if len(data) > 10 else data)
    return got, ctl, u


def run_side(binary, sport, aport, echo_port, label):
    p = start(binary, config(sport, aport))
    try:
        check(f"{label}: socks 已监听", wait_tcp(sport), "端口未就绪")
        before = stats(binary, aport) or {}
        got, ctl, u = udp_associate(sport, echo_port, times=1)
        time.sleep(0.4)
        row = stats(binary, aport) or {}
        u.close()
        ctl.close()
        time.sleep(0.3)
        row2 = stats(binary, aport) or {}

        def g(d, name):
            return d.get(name, 0) - before.get(name, 0)

        up = g(row, "inbound>>>socks-in>>>traffic>>>uplink")
        dn = g(row, "inbound>>>socks-in>>>traffic>>>downlink")
        oup = g(row, "outbound>>>direct>>>traffic>>>uplink")
        odn = g(row, "outbound>>>direct>>>traffic>>>downlink")
        print(f"    {label}: 入站 {up}/{dn} 出站 {oup}/{odn}")
        check(f"{label}: 回显 payload 正确", got == [REPLY], f"got={got}")
        # 控制连接 = greeting 3 + request 10 = 13 上行、应答 2 + 10 = 12 下行；
        # UDP 数据 = 头 10 + 载荷 5 = 15 上行、头 10 + 回包 10 = 20 下行。
        check(
            f"{label}: 入站上行含 socks UDP 头（13 控制 + 15 数据 = 28）",
            up == 28,
            f"got={up}",
        )
        check(
            f"{label}: 入站下行含 socks UDP 头（12 控制 + 20 数据 = 32）",
            dn == 32,
            f"got={dn}",
        )
        check(f"{label}: 出站上行只算载荷（5）", oup == len(PAYLOAD), f"got={oup}")
        check(f"{label}: 出站下行只算载荷（10）", odn == len(REPLY), f"got={odn}")
        after = {
            k: row2.get(k, 0) - row.get(k, 0)
            for k in (
                "inbound>>>socks-in>>>traffic>>>uplink",
                "inbound>>>socks-in>>>traffic>>>downlink",
                "outbound>>>direct>>>traffic>>>uplink",
                "outbound>>>direct>>>traffic>>>downlink",
            )
        }
        check(
            f"{label}: 关掉控制连接后四项都不再增长",
            set(after.values()) == {0},
            f"delta={after}",
        )
        return {"up": up, "dn": dn, "oup": oup, "odn": odn}
    finally:
        stop(p)


def run_multi(binary, sport, aport, echo_port, label):
    """一个关联里发 3 个包：入站增量 3×15、出站增量 3×5（证明是逐包记，不是只记首包）。"""
    p = start(binary, config(sport, aport))
    try:
        wait_tcp(sport)
        before = stats(binary, aport) or {}
        got, ctl, u = udp_associate(sport, echo_port, times=3)
        time.sleep(0.4)
        row = stats(binary, aport) or {}
        u.close()
        ctl.close()

        def g(name):
            return row.get(name, 0) - before.get(name, 0)

        print(
            f"    {label}: 3 包 入站 {g('inbound>>>socks-in>>>traffic>>>uplink')}"
            f"/{g('inbound>>>socks-in>>>traffic>>>downlink')}"
            f" 出站 {g('outbound>>>direct>>>traffic>>>uplink')}"
            f"/{g('outbound>>>direct>>>traffic>>>downlink')}"
        )
        check(f"{label}: 3 包回显都正确", got == [REPLY] * 3, f"got={got}")
        check(
            f"{label}: 入站上行按包累加（13 + 3×15 = 58）",
            g("inbound>>>socks-in>>>traffic>>>uplink") == 58,
            f"got={g('inbound>>>socks-in>>>traffic>>>uplink')}",
        )
        check(
            f"{label}: 入站下行按包累加（12 + 3×20 = 72）",
            g("inbound>>>socks-in>>>traffic>>>downlink") == 72,
            f"got={g('inbound>>>socks-in>>>traffic>>>downlink')}",
        )
        check(
            f"{label}: 出站上行按包累加（3×5 = 15）",
            g("outbound>>>direct>>>traffic>>>uplink") == 15,
            f"got={g('outbound>>>direct>>>traffic>>>uplink')}",
        )
        check(
            f"{label}: 出站下行按包累加（3×10 = 30）",
            g("outbound>>>direct>>>traffic>>>downlink") == 30,
            f"got={g('outbound>>>direct>>>traffic>>>downlink')}",
        )
        return {k: g(k) for k in (
            "inbound>>>socks-in>>>traffic>>>uplink",
            "inbound>>>socks-in>>>traffic>>>downlink",
            "outbound>>>direct>>>traffic>>>uplink",
            "outbound>>>direct>>>traffic>>>downlink",
        )}
    finally:
        stop(p)


def run_alt_tag(binary, sport, aport, echo_port, label):
    """逐包路由指到 alt 出站：计数必须记在 alt 上，direct 保持 0。"""
    p = start(binary, config(sport, aport, alt_rule=True))
    try:
        wait_tcp(sport)
        before = stats(binary, aport) or {}
        got, ctl, u = udp_associate(sport, echo_port, times=1)
        time.sleep(0.4)
        row = stats(binary, aport) or {}
        u.close()
        ctl.close()

        def g(name):
            return row.get(name, 0) - before.get(name, 0)

        alt_up = g("outbound>>>alt>>>traffic>>>uplink")
        alt_dn = g("outbound>>>alt>>>traffic>>>downlink")
        dir_up = g("outbound>>>direct>>>traffic>>>uplink")
        dir_dn = g("outbound>>>direct>>>traffic>>>downlink")
        print(f"    {label}: alt {alt_up}/{alt_dn} direct {dir_up}/{dir_dn}")
        check(f"{label}: 回显正确", got == [REPLY], f"got={got}")
        check(f"{label}: 出站计数记到路由选中的 alt（5/10）", (alt_up, alt_dn) == (5, 10), f"{alt_up}/{alt_dn}")
        check(f"{label}: 未被选中的 direct 保持 0", (dir_up, dir_dn) == (0, 0), f"{dir_up}/{dir_dn}")
    finally:
        stop(p)


ECHO_PORT = 24503


def main():
    stop_ev = threading.Event()
    threading.Thread(target=echo_server, args=(ECHO_PORT, stop_ev), daemon=True).start()
    time.sleep(0.2)
    try:
        return _run_all()
    finally:
        stop_ev.set()
        time.sleep(0.1)


def _run_all():
    ref = run_side(OFFICIAL, 24501, 24502, ECHO_PORT, "官方")
    mine = run_side(RXRAY, 24501, 24502, ECHO_PORT, "rxray")
    if ref and mine:
        check("rxray 与官方四项逐项相等", ref == mine, f"{ref} vs {mine}")
    ref_m = run_multi(OFFICIAL, 24501, 24502, ECHO_PORT, "官方")
    mine_m = run_multi(RXRAY, 24501, 24502, ECHO_PORT, "rxray")
    if ref_m and mine_m:
        check("rxray 与官方多包增量逐项相等", ref_m == mine_m, f"{ref_m} vs {mine_m}")
    run_alt_tag(OFFICIAL, 24511, 24512, ECHO_PORT, "官方")
    run_alt_tag(RXRAY, 24511, 24512, ECHO_PORT, "rxray")
    print(f"{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())