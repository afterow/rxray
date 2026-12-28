#!/usr/bin/env python3
"""26.12.22 `streamSettings.finalmask.tcp` 的 `proxy-protocol`（出站方向）。

官方（26.12.22 实测，socks 入站 + freedom 直连本机捕获服务）：

| 配置 | 捕获到的首包 |
| --- | --- |
| `finalmask.tcp: [{type:"proxy-protocol", settings:{version:1}}]` | `PROXY TCP4 127.0.0.1 127.0.0.1 <本地临时端口> <目标端口>\r\n` + 业务数据 |
| 同上 `version:2` | `\r\n\r\n\x00\r\nQUIT\n` + `0x21 0x11 0x000c` + 源 IP + 目标 IP + 源端口 + 目标端口 + 业务数据 |
| 不带该 mask | 直接是业务数据，无头 |

`version` 缺省或写 0 时官方按 2 处理（`ProxyProtocol.Build`）；配置层校验文案由
`config_diff` 覆盖，这里只看数据面字节。头里的源端口是本地临时端口，比较前归一化。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

# E2E_PORTS: 26701-26719
ECHO = 26701
SOCKS = {
    ("v1", "official"): 26702,
    ("v1", "rxray"): 26703,
    ("v2", "official"): 26704,
    ("v2", "rxray"): 26705,
    ("none", "official"): 26706,
    ("none", "rxray"): 26707,
    ("default", "official"): 26708,
    ("default", "rxray"): 26709,
}

PAYLOAD = b"PAYLOAD"
V2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"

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


def capture_srv(stop, got):
    """收一次连接，把首包（最多 400 字节）存进 got，再回一段固定应答。"""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", ECHO))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        c.settimeout(2)
        buf = b""
        try:
            while len(buf) < 400:
                d = c.recv(400)
                if not d:
                    break
                buf += d
        except OSError:
            pass
        got.append(buf)
        try:
            c.sendall(b"ECHO")
        except OSError:
            pass
        c.close()
    s.close()


def cfg(sport, cport, version):
    out = {"tag": "f", "protocol": "freedom"}
    if version is not None:
        settings = {} if version == "default" else {"version": version}
        out["streamSettings"] = {"finalmask": {"tcp": [
            {"type": "proxy-protocol", "settings": settings}]}}
    return {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": cport,
                          "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [out]}


def run_case(which, version):
    name = "none" if version is None else ("default" if version == "default" else f"v{version}")
    cport = SOCKS[(name, which)]
    d = tempfile.mkdtemp()
    json.dump(cfg(ECHO, cport, version), open(f"{d}/c.json", "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    stop = threading.Event()
    got = []
    th = threading.Thread(target=capture_srv, args=(stop, got), daemon=True)
    th.start()
    proc = subprocess.Popen([OFFICIAL if which == "official" else RXRAY, "run", "-c", f"{d}/c.json"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    reply = b""
    try:
        s = socket.create_connection(("127.0.0.1", cport), timeout=5)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(PAYLOAD)
        s.settimeout(3)
        try:
            reply = s.recv(100)
        except OSError:
            pass
        s.close()
    except OSError:
        pass
    time.sleep(1.0)
    stop.set()
    th.join(timeout=3)
    proc.terminate()
    try:
        proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
    return (got[0] if got else b""), reply


V1 = re.compile(rb"^PROXY TCP4 127\.0\.0\.1 127\.0\.0\.1 (\d+) 26701\r\n")


def norm_v1(b):
    m = V1.match(b)
    if not m:
        return None
    return b[:m.start(1)] + b"<sport>" + b[m.end(1):]


def parse_v2(b):
    if not b.startswith(V2_SIG):
        return None
    h = b[len(V2_SIG):len(V2_SIG) + 16]
    if len(h) < 16 or h[0] != 0x21 or h[1] != 0x11 or h[2:4] != b"\x00\x0c":
        return None
    src = socket.inet_ntoa(h[4:8])
    dst = socket.inet_ntoa(h[8:12])
    sport = int.from_bytes(h[12:14], "big")
    dport = int.from_bytes(h[14:16], "big")
    return src, dst, sport, dport, b[len(V2_SIG) + 16:]




# ---- 入站方向：`proxy-protocol` 在 listener 层剥头并改写来源地址 -------------
SRV_SOCKS = {"official": 26711, "rxray": 26712}
V2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def v2_header(src_ip, src_port, dst_ip, dst_port):
    return (V2_SIG + bytes([0x21, 0x11]) + (12).to_bytes(2, "big")
            + socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
            + src_port.to_bytes(2, "big") + dst_port.to_bytes(2, "big"))


def srv_cfg(port):
    return {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port,
                          "protocol": "socks", "settings": {"udp": False},
                          "streamSettings": {"finalmask": {"tcp": [
                              {"type": "proxy-protocol"}]}}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"firewall": [
                               {"action": "allow", "ip": ["0.0.0.0/0"]}]}}]}


TS2 = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+ ")
SID2 = re.compile(r"\[\d{6,}\]")
PORT2 = re.compile(r":\d{4,5} ")


def norm_line(line):
    s = SID2.sub("[<id>]", TS2.sub("", line))
    s = PORT2.sub(":<port> ", s)
    return s.replace("[Info] ", "", 1).strip()


def run_server(which, header):
    """入站 socks + proxy-protocol：先送 header，再送 socks5 greeting。"""
    port = SRV_SOCKS[which]
    d = tempfile.mkdtemp()
    json.dump(srv_cfg(port), open(f"{d}/s.json", "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    proc = subprocess.Popen([OFFICIAL if which == "official" else RXRAY, "run", "-c", f"{d}/s.json"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1.6)
    greet = b""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        if header:
            s.sendall(header)
        s.sendall(b"\x05\x01\x00")
        s.settimeout(3)
        try:
            greet = s.recv(10)
        except OSError:
            greet = b"<timeout>"
        s.close()
    except OSError:
        greet = b"<refused>"
    time.sleep(0.8)
    proc.terminate()
    try:
        out = proc.communicate(timeout=8)[0]
    except subprocess.TimeoutExpired:
        proc.kill()
        out = proc.communicate()[0]
    lines = [norm_line(l) for l in out.splitlines()
             if "connection ends" in l or " from tcp:" in l]
    return greet, lines


def server_checks():
    print("== 入站 proxy-protocol（v1 头改写来源）")
    h1 = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 26711\r\n"
    go1, lo1 = run_server("official", h1)
    gr1, lr1 = run_server("rxray", h1)
    check("v1 grep 握手成功", go1 == gr1 == b"\x05\x00", f"{go1!r} vs {gr1!r}")
    # `connection ends` 与 access 行的先后由官方异步通道决定，比较前排序。
    check("v1 日志逐字一致", sorted(lo1) == sorted(lr1) and lo1, f"{lo1} vs {lr1}")
    check("v1 来源改写为头内地址",
          any("from tcp:1.2.3.4:<port>" in l for l in lo1)
          and any("from tcp:1.2.3.4:<port>" in l for l in lr1), f"{lo1} {lr1}")

    print("== 入站 proxy-protocol（v2 头改写来源）")
    h2 = v2_header("1.2.3.4", 1111, "5.6.7.8", 26711)
    go2, lo2 = run_server("official", h2)
    gr2, lr2 = run_server("rxray", h2)
    check("v2 握手成功", go2 == gr2 == b"\x05\x00", f"{go2!r} vs {gr2!r}")
    check("v2 日志逐字一致", sorted(lo2) == sorted(lr2) and lo2, f"{lo2} vs {lr2}")
    check("v2 来源改写为头内地址",
          any("from tcp:1.2.3.4:<port>" in l for l in lo2)
          and any("from tcp:1.2.3.4:<port>" in l for l in lr2), f"{lo2} {lr2}")

    print("== 入站 proxy-protocol（UNKNOWN 不改写来源）")
    go3, lo3 = run_server("official", b"PROXY UNKNOWN\r\n")
    gr3, lr3 = run_server("rxray", b"PROXY UNKNOWN\r\n")
    check("UNKNOWN 握手成功", go3 == gr3 == b"\x05\x00", f"{go3!r} vs {gr3!r}")
    check("UNKNOWN 日志逐字一致", sorted(lo3) == sorted(lr3) and lo3, f"{lo3} vs {lr3}")
    check("UNKNOWN 保留真实来源",
          any("from tcp:127.0.0.1:<port>" in l for l in lo3)
          and any("from tcp:127.0.0.1:<port>" in l for l in lr3), f"{lo3} {lr3}")

    print("== 入站 proxy-protocol（缺头报错）")
    go4, lo4 = run_server("official", None)
    gr4, lr4 = run_server("rxray", None)
    check("缺头两侧都关闭连接", go4 == gr4 == b"", f"{go4!r} vs {gr4!r}")
    check("缺头错误行逐字一致", lo4 == lr4 and lo4, f"{lo4} vs {lr4}")
    check("缺头文案",
          any(l.endswith("failed to read from connection > proxyproto: "
                         "proxy protocol signature not present") for l in lr4), f"{lr4}")


def main():
    print("== 出站 proxy-protocol（v1）")
    o1, or1 = run_case("official", 1)
    r1, rr1 = run_case("rxray", 1)
    check("official v1 头形态", norm_v1(o1) is not None, repr(o1[:80]))
    check("rxray v1 头形态", norm_v1(r1) is not None, repr(r1[:80]))
    check("v1 归一化后逐字节相同", norm_v1(o1) == norm_v1(r1) and norm_v1(o1) is not None,
          f"{o1[:80]!r} vs {r1[:80]!r}")
    check("v1 头后紧跟业务数据", o1.endswith(PAYLOAD) and r1.endswith(PAYLOAD),
          f"{o1!r} vs {r1!r}")
    check("v1 回程正常", or1 == b"ECHO" and rr1 == b"ECHO", f"{or1!r} vs {rr1!r}")

    print("== 出站 proxy-protocol（v2）")
    o2, or2 = run_case("official", 2)
    r2, rr2 = run_case("rxray", 2)
    po, pr = parse_v2(o2), parse_v2(r2)
    check("official v2 头形态", po is not None, repr(o2[:40]))
    check("rxray v2 头形态", pr is not None, repr(r2[:40]))
    if po and pr:
        check("v2 源/目标 IP 一致", po[0] == pr[0] == "127.0.0.1" and po[1] == pr[1] == "127.0.0.1",
              f"{po[:2]} vs {pr[:2]}")
        check("v2 目标端口一致", po[3] == pr[3] == ECHO, f"{po[3]} vs {pr[3]}")
        check("v2 源端口为临时端口", po[2] > 0 and pr[2] > 0, f"{po[2]} vs {pr[2]}")
        check("v2 头后紧跟业务数据", po[4] == pr[4] == PAYLOAD, f"{po[4]!r} vs {pr[4]!r}")
    check("v2 回程正常", or2 == b"ECHO" and rr2 == b"ECHO", f"{or2!r} vs {rr2!r}")

    print("== 不带 mask：首包即业务数据")
    on, orn = run_case("official", None)
    rn, rrn = run_case("rxray", None)
    check("两侧都不写头", on == rn == PAYLOAD, f"{on!r} vs {rn!r}")
    check("回程正常", orn == b"ECHO" and rrn == b"ECHO", f"{orn!r} vs {rrn!r}")

    print("== settings 缺省：官方按 v2 处理")
    od, ordd = run_case("official", "default")
    rd, rrd = run_case("rxray", "default")
    pod, prd = parse_v2(od), parse_v2(rd)
    check("official 缺省即 v2", pod is not None, repr(od[:40]))
    check("rxray 缺省即 v2", prd is not None, repr(rd[:40]))
    check("缺省 v2 目标端口一致", pod and prd and pod[3] == prd[3] == ECHO,
          f"{pod and pod[3]} vs {prd and prd[3]}")

    server_checks()

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
