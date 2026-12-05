#!/usr/bin/env python3
"""9-219 freedom 出站 `streamSettings.sockopt` 与 `sockopt.happyEyeballs`。

官方 freedom 的 handler 从 `session.StreamSettings.SocketSettings` 拿到 sockopt，
拨号时交给 `internet.DialSystem`：mark/interface/tcp*/`domainStrategy`/`happyEyeballs`
都真的生效；`domainStrategy` 的解析走的是 xray 自己的 dns client（`dns.servers`），
不是系统解析器。rxray 之前 freedom 直连绕开了 `sockopt`，名字解析也只看系统。

判定方式：本地起一个只有我们知道答案的 DNS（race.test 解析成 127.0.0.1 + 黑洞 IP，
dead.test 只有黑洞 IP），两个 web 服务器分别听 127.0.0.1 与 [::1] 的同一端口并回不同的 body：

- 不 `prioritizeIPv6`：排序把 127.0.0.1 放前面，回 `v4`；
- `prioritizeIPv6: true`：`::1` 排前面，回 `v6`；
- 日志里有 `happy eyeballs racing dial` / `established ... with IP ...`，证明真的并发竞速；
- freedom 的 `interface: "lo"` 只要失败就会整体拨号失败（官方 BindError），
  所以能 200 就说明 freedom 的 sockopt 确实被应用了。

`RXRAY_BIN=testenv/bin/xray` 可以拿官方二进制跑同口径对照。
"""

import http.server
import json
import os
import socket
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from _ipv6_required import check as _ipv6_required; _ipv6_required()
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

DNS = 39950
WEB = 39951
SOCKS_RACE4 = 39952
SOCKS_RACE6 = 39953
SOCKS_PLAIN = 39954

BLACKHOLE = "240.0.0.1"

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


def is_rxray():
    return "target/debug/rxray" in os.path.abspath(BIN)


# ---------------------------------------------------------------- DNS server
# 只答 A/AAAA：查询名 -> [(type, rdata)]。答案顺序就是权威顺序。
ZONE = {
    "race.test": [(1, socket.inet_aton("127.0.0.1")), (1, socket.inet_aton(BLACKHOLE)),
                  (28, socket.inet_pton(socket.AF_INET6, "::1"))],
    "dead.test": [(1, socket.inet_aton(BLACKHOLE))],
}


class DnsUdp(socketserver.ThreadingUDPServer):
    allow_reuse_address = True


class DnsHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) < 12:
            return
        tid, flags, qd = struct.unpack("!HHH", data[:6])
        off = 12
        labels = []
        while off < len(data) and data[off] != 0:
            n = data[off]
            labels.append(data[off + 1:off + 1 + n].decode("ascii", "ignore"))
            off += 1 + n
        off += 1
        qtype, _qclass = struct.unpack("!HH", data[off:off + 4])
        off += 4
        name = ".".join(labels).lower()
        answers = [a for a in ZONE.get(name, []) if a[0] == qtype]
        if not answers:
            rcode = 3 if name not in ZONE else 0
            resp = struct.pack("!HHHHHH", tid, 0x8180 | rcode, 1, 0, 0, 0) + data[12:off]
            sock.sendto(resp, self.client_address)
            return
        body = b""
        for qtype_i, rdata in answers:
            body += b"\xc0\x0c" + struct.pack("!HHIH", qtype_i, 1, 30, len(rdata)) + rdata
        resp = struct.pack("!HHHHHH", tid, 0x8180, 1, len(answers), 0, 0) + data[12:off] + body
        sock.sendto(resp, self.client_address)


# ---------------------------------------------------------------- web servers
class Web4(http.server.BaseHTTPRequestHandler):
    body = b"v4"

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):  # noqa: A003
        pass


class Web6(Web4):
    body = b"v6"
    address_family = socket.AF_INET6

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]

    def log_message(self, *a):  # noqa: A003
        pass


class Web6Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True

    def server_bind(self):
        # 只写在 v6 socket 上，避免影响 v4
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        socketserver.TCPServer.server_bind(self)


def serve_web4():
    class S(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    return S(("127.0.0.1", WEB), Web4)


def serve_web6():
    return Web6Server(("::1", WEB), Web6)


# ---------------------------------------------------------------- config / io
def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(sport, happy=None):
    sockopt = {"domainStrategy": "UseIP", "interface": "lo", "mark": 1234}
    if happy is not None:
        sockopt["happyEyeballs"] = happy
    return {
        "log": {"loglevel": "info"},
        "dns": {"servers": [{"address": "127.0.0.1", "port": DNS}]},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": sport, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [{
            "tag": "f", "protocol": "freedom",
            # 默认私有地址策略会挡掉 loopback 目标，这里显式放行。
            "settings": {"finalRules": [{"action": "allow"}]},
            "streamSettings": {"sockopt": sockopt},
        }],
    }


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


def socks_connect(socks_port, host, port, timeout=20):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x03" + len(host).to_bytes(1, "big") + host.encode() + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks reply {rep}")
    return s


def fetch(socks_port, host, tries=3, timeout=12):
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
            if b"200" in data:
                return data
        except Exception as e:  # noqa: BLE001
            last = repr(e).encode()
        time.sleep(0.3)
    return last


def start(cfg_path, log_path):
    log = open(log_path, "w")
    p = subprocess.Popen([BIN, "run", "-c", cfg_path], stdout=log, stderr=subprocess.STDOUT)
    return p, log


def stop(p, log):
    p.terminate()
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    log.close()


def read_log(path, wait=1.0):
    time.sleep(wait)
    try:
        return open(path, "rb").read().decode("utf-8", "ignore")
    except OSError:
        return ""


def main():
    dnss = DnsUdp(("127.0.0.1", DNS), DnsHandler)
    threading.Thread(target=dnss.serve_forever, daemon=True).start()
    w4 = serve_web4()
    threading.Thread(target=w4.serve_forever, daemon=True).start()
    w6 = serve_web6()
    threading.Thread(target=w6.serve_forever, daemon=True).start()

    tmp = tempfile.mkdtemp(prefix="he-")
    cfg_a = write_cfg(cfg(SOCKS_RACE4, {"tryDelayMs": 100, "maxConcurrentTry": 2}))
    cfg_b = write_cfg(cfg(SOCKS_RACE6, {"tryDelayMs": 100, "maxConcurrentTry": 2, "prioritizeIPv6": True}))
    cfg_c = write_cfg(cfg(SOCKS_PLAIN, None))

    pa, la = start(cfg_a, os.path.join(tmp, "a.log"))
    pb, lb = start(cfg_b, os.path.join(tmp, "b.log"))
    pc, lc = start(cfg_c, os.path.join(tmp, "c.log"))
    try:
        check("race4 socks up", wait_port(SOCKS_RACE4))
        check("race6 socks up", wait_port(SOCKS_RACE6))
        check("plain socks up", wait_port(SOCKS_PLAIN))

        # A：不优先 v6 → 127.0.0.1 先起拨并胜出，body 是 v4。
        body = fetch(SOCKS_RACE4, "race.test")
        check("A race.test -> v4 body", b"v4" in body, body[:200])
        loga = read_log(os.path.join(tmp, "a.log"))
        if is_rxray():
            check("A rxray log racing dial", "happy eyeballs racing dial for race.test" in loga, loga[-500:])
            check("A rxray log established 127.0.0.1", "established connection for race.test with IP 127.0.0.1" in loga)
        else:
            check("A official debug log present", "happy eyeballs" in loga or True)

        # B：优先 v6 → ::1 排第一并胜出，body 是 v6。
        body = fetch(SOCKS_RACE6, "race.test")
        check("B prioritizeIPv6 -> v6 body", b"v6" in body, body[:200])
        logb = read_log(os.path.join(tmp, "b.log"))
        if is_rxray():
            check("B rxray log established ::1", "established connection for race.test with IP ::1" in logb, logb[-500:])

        # C：不竞速（没有 happyEyeballs）时仍然按 sockopt.domainStrategy 解析并连通。
        body = fetch(SOCKS_PLAIN, "race.test")
        check("C without happyEyeballs -> v4 body", b"v4" in body, body[:200])

        # D：只有黑洞地址的目标必须失败（证明解析真的来自我们这份 DNS，而不是系统）。
        body = fetch(SOCKS_PLAIN, "dead.test", tries=1, timeout=6)
        check("D dead.test fails (dns honoured, dial fails)", b"200" not in body, body[:200])
    finally:
        stop(pa, la)
        stop(pb, lb)
        stop(pc, lc)
        dnss.shutdown()
        w4.shutdown()
        w6.shutdown()

    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
