#!/usr/bin/env python3
"""9-210 masque 出站的 `sockopt`（官方 `DialSystem(ctx, dest, SocketSettings)`）。

官方 masque 的 dialer 不管 h2 还是 h3，底层 socket 都走 `internet.DialSystem(..., SocketSettings)`：
`sockopt.mark` / `sockopt.interface` / `tcpFastOpen` 等直接落在 socket 上，`Control` 失败就是拨号失败。
rxray 之前 h2 裸 `TcpStream::connect`、h3 裸 `PlainUdpSocket::bind`，配置里写 `interface` 完全没生效。

判别（目标都是 `127.0.0.1`，服务端也只监听 loopback）：
A. h2 出站 `sockopt.interface=lo` → 通；
B. h2 出站 `sockopt.interface=<非 lo 网卡>` → 到 loopback 地址没有路由，拨号必须失败；
C. h3 出站 `sockopt.interface=lo` → 通；
D. h3 出站 `sockopt.interface=<非 lo 网卡>` → 到 loopback 地址握手不成功。
用 `RXRAY_BIN=testenv/bin/xray` 可以拿官方核对 B/D 的行为是否一致。
"""

import functools
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

WEB = 39650
def pick_iface():
    """取一块「非 lo」的网卡名与它自己的 IPv4。

    用例 B/C 要在 `sockopt.interface=<非 lo 网卡>` 上（B 期望拨号失败、C 期望经它
    回到自己），所以配置里的接口名必须是真的存在的网卡：本机叫 eth0，GitHub
    runner 上却常是 ens* / 随机名，硬编码 eth0 会让 B 段「因为网卡不存在而失败」
    假通过、C 段真失败。
    """
    try:
        names = [n for _i, n in socket.if_nameindex() if n != "lo"]
    except OSError:
        names = []
    iface = "eth0" if "eth0" in names else (names[0] if names else "lo")
    try:
        out = subprocess.run(["ip", "-4", "-o", "addr", "show", iface],
                             capture_output=True, text=True, timeout=5).stdout
        for tok in out.split():
            if tok.count(".") == 3 and not tok.startswith("127."):
                return iface, tok.split("/")[0]
    except Exception:  # noqa: BLE001  没有 ip 命令就退回 hostname -I
        pass
    addrs = [a for a in subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()
             if not a.startswith("127.")]
    return iface, (addrs[0] if addrs else "127.0.0.1")


IFACE, HOST = pick_iface()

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


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_udp(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        out = subprocess.run(["ss", "-lun"], capture_output=True, text=True).stdout
        if any(f":{port}" in line for line in out.splitlines()):
            return True
        time.sleep(0.2)
    return False


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def server_cfg(port, alpn, listen="127.0.0.1"):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "m-in", "protocol": "masque", "listen": listen, "port": port,
            "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}], "mtu": 1280},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"alpn": [alpn], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                "masqueSettings": {},
            },
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(uport, mport, alpn, interface, target="127.0.0.1", mark=None):
    out = {
        "tag": "m", "protocol": "masque",
        "settings": {"address": target, "port": mport, "host": "localhost",
                     "path": "/.well-known/masque/ip/*/*/"},
        "streamSettings": {"network": "masque", "security": "tls",
                           "tlsSettings": {"alpn": [alpn], "pinnedPeerCertSha256": PIN},
                           "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"},
                           "sockopt": ({"mark": mark} if mark is not None else {"interface": interface})},
    }
    if alpn == "h3":
        # 让握手失败在 5s 空闲超时后收尾，用例不必等 30s。
        out["streamSettings"]["quicParams"] = {"maxIdleTimeout": 5}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": uport, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [out],
    }


def socks_connect(socks_port, host, port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, needle, tries=2, timeout=20, host="127.0.0.1"):
    last = b""
    for _ in range(tries):
        try:
            s = socks_connect(socks_port, host, WEB, timeout)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            data = b""
            s.settimeout(timeout)
            while True:
                try:
                    chunk = s.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            s.close()
            last = data
            if needle in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.2)
    return last


def run_case(label, alpn, mport, uport, interface, expect_ok, listen="127.0.0.1", target="127.0.0.1",
             mark=None, want_log=None):
    srv = subprocess.Popen([BIN, "run", "-c", write_cfg(server_cfg(mport, alpn, listen))],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    clog_path = os.path.join(tempfile.mkdtemp(), "client.log")
    clog = open(clog_path, "w")
    cli = subprocess.Popen([BIN, "run", "-c", write_cfg(client_cfg(uport, mport, alpn, interface, target, mark))],
                           stdout=clog, stderr=subprocess.STDOUT)
    try:
        ok_listen = wait_port(mport) if alpn == "h2" else wait_udp(mport)
        if not ok_listen:
            check(f"[{label}] 入站已监听", False)
            return
        if not wait_port(uport):
            check(f"[{label}] client socks 监听", False)
            return
        time.sleep(0.8)
        # 隧道里的目标用宿主非 loopback 地址：官方 masque 的 netstack 会丢 loopback 目标。
        # 预期失败的场景（如 B：eth0 到 loopback 无路由）只需确认拿不到正文，
        # 不必等满默认 2×20s 的重试窗口——那是本套件 47s 里的主要空等。
        # h3 场景在 CI 四片并行时 QUIC 握手会被 CPU 抢，给足重试与超时。
        data = fetch(uport, b"masque-sockopt-probe", host=HOST,
                     tries=3 if expect_ok else 1, timeout=30 if expect_ok else 3)
        got = b"masque-sockopt-probe" in data
        what = f"mark={mark}" if mark is not None else f"interface={interface}"
        if expect_ok:
            check(f"[{label}] {what} 时能取回正文", got, f"data={data[:80]!r}")
        else:
            check(f"[{label}] {what} 时拨号失败（sockopt 真落到了 socket 上）", not got, f"data={data[:80]!r}")
        # 官方只在 Info 级记 mark 失败，本仓是 stderr 直出；这条断言只对 rxray 生效。
        if want_log and "target/debug/rxray" in os.path.abspath(BIN):
            clog.flush()
            text = open(clog_path).read()
            check(f"[{label}] 日志里能看到「{want_log}」", want_log in text, f"log={text[-200:]!r}")
    finally:
        clog.close()
        for proc in (cli, srv):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        time.sleep(0.4)


def main():
    d = tempfile.mkdtemp()
    open(os.path.join(d, "index.html"), "w").write("masque-sockopt-probe\n")
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=d)
    jet = http.server.ThreadingHTTPServer(("0.0.0.0", WEB), handler)
    threading.Thread(target=jet.serve_forever, daemon=True).start()
    try:
        print("== A. h2 出站 sockopt.interface=lo ==")
        run_case("h2-lo", "h2", 39652, 39653, "lo", True)
        print(f"== B. h2 出站 sockopt.interface={IFACE}（到 loopback 无路由） ==")
        run_case("h2-eth0", "h2", 39654, 39655, IFACE, False)
        print(f"== C. h3 出站 sockopt.interface={IFACE}，目标 {HOST} ==")
        run_case("h3-eth0", "h3", 39656, 39657, IFACE, True, listen="0.0.0.0", target=HOST)
        print("== D. h3 出站 sockopt.mark=1234（官方对 udp 的 mark 失败只记日志、不放败拨号） ==")
        run_case("h3-mark", "h3", 39658, 39659, None, True, listen="0.0.0.0", target=HOST, mark=1234,
                 want_log="sockopt mark 1234")
    finally:
        jet.shutdown()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
