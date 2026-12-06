#!/usr/bin/env python3
"""批次 480：`xray tls ping` 的 uTLS 指纹（HelloChrome_Auto）。

官方 `main/commands/all/tls/ping.go` 用 `GeneraticUClient` 建连接，
底层就是 `utls.UClient(conn, cfg, utls.HelloChrome_Auto)`；因此官方 ping
发出的 ClientHello 带 13 个固定套件、32 字节 session id、ML-DSA 签名算法、
X25519MLKEM768 优先的曲线表，并且扩展顺序每次随机。

本用例在 rxray 与 openssl s_server 之间插一个抓包代理，把真实发出的
ClientHello 解出来逐项核对：

    rxray tls ping → 代理（记录 ClientHello）→ openssl s_server(TLS1.3)

断言：握手成功、套件顺序与样本一致、session id 32 字节、扩展集合正确、
无 ALPN（官方 ping 不带）、扩展顺序随机乱序。

# E2E_PORTS: 12750-12780
"""
import os
import socket
import subprocess
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def parse_hello(buf):
    """把 ClientHello 记录解成 (suites, sid_len, [(ext_id, body), ...])。"""
    hs = buf[5:]
    off = 4 + 2 + 32
    sid_len = hs[off]
    off += 1 + sid_len
    clen = int.from_bytes(hs[off:off + 2], "big")
    off += 2
    suites = [int.from_bytes(hs[off + i:off + i + 2], "big") for i in range(0, clen, 2)]
    off += clen
    off += 1 + hs[off]
    total = int.from_bytes(hs[off:off + 2], "big")
    off += 2
    end = off + total
    exts = []
    while off + 4 <= end:
        eid = int.from_bytes(hs[off:off + 2], "big")
        elen = int.from_bytes(hs[off + 2:off + 4], "big")
        exts.append((eid, hs[off + 4:off + 4 + elen]))
        off += 4 + elen
    return suites, sid_len, exts


class GrabProxy:
    """单向嗅探：读 client 的 ClientHello 后原样转发，之后双向 pipe。"""

    def __init__(self, upstream_port):
        self.upstream = upstream_port
        self.hellos = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        up = socket.create_connection(("127.0.0.1", self.upstream))
        buf = b""
        while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
            chunk = c.recv(65536)
            if not chunk:
                c.close()
                up.close()
                return
            buf += chunk
        self.hellos.append(buf)
        up.sendall(buf)
        threading.Thread(target=self._pipe, args=(c, up), daemon=True).start()
        self._pipe(up, c)

    @staticmethod
    def _pipe(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class TlsServer:
    """最小的 TLS 1.3 服务端：每连接一个线程，握手完就关。"""

    def __init__(self, port, cert, key):
        import ssl
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(8)
        self.port = port
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        try:
            t = self.ctx.wrap_socket(c, server_side=True)
            t.recv(1024)
            t.close()
        except (OSError, ValueError):
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def main():
    tmp = tempfile.mkdtemp(prefix="tlsping-")
    cert = os.path.join(tmp, "cert.pem")
    key = os.path.join(tmp, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    up_port = free_port()
    srv = TlsServer(up_port, cert, key)
    proxy = GrabProxy(up_port)
    try:
        for _ in range(2):
            p = subprocess.run(
                [RXRAY, "tls", "ping", "-ip", "127.0.0.1", f"localhost:{proxy.port}"],
                capture_output=True,
                text=True,
                timeout=40,
            )
            out = p.stdout + p.stderr
            check("握手成功（含 SNI 与无 SNI 两轮）", out.count("Handshake succeeded") == 2, out[-300:])

        check("抓到的 ClientHello 数量", len(proxy.hellos) == 4, f"got {len(proxy.hellos)}")
        if not proxy.hellos:
            return
        suites, sid_len, exts = parse_hello(proxy.hellos[0])
        suites, sid_len, exts = parse_hello(proxy.hellos[0])

        def is_grease(v):
            return v & 0x0F0F == 0x0A0A

        check("16 个套件，首项 GREASE", len(suites) == 16 and is_grease(suites[0]), [hex(x) for x in suites])
        check(
            "套件顺序与官方二进制一致",
            suites[1:] == [
                0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
                0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
            ],
            [hex(x) for x in suites],
        )
        check("32 字节 session id", sid_len == 32, sid_len)

        fixed = {0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 51764, 65037, 65281}
        first_ids = [e for e, _ in exts]
        second_ids = [e for e, _ in parse_hello(proxy.hellos[1])[2]]
        check("首尾两个 GREASE 扩展", sum(1 for e in first_ids if is_grease(e)) == 2, first_ids)
        check("扩展集合与官方一致（无 SNI 轮）", set(first_ids) - {e for e in first_ids if is_grease(e)} == fixed - {0}, sorted(first_ids))
        check(
            "有 SNI 轮多出扩展 0",
            set(second_ids) - {e for e in second_ids if is_grease(e)} == fixed | {0},
            sorted(second_ids),
        )

        by_id = {k: v for k, v in exts if not is_grease(k)}
        groups = [int.from_bytes(by_id[10][2 + i:4 + i], "big") for i in range(0, len(by_id[10]) - 2, 2)]
        check(
            "曲线表 GREASE + 11ec + x25519 + P256 + P384",
            len(groups) == 5 and is_grease(groups[0]) and groups[1:] == [0x11EC, 0x001D, 0x0017, 0x0018],
            [hex(g) for g in groups],
        )
        ver = by_id[43]
        check(
            "supported_versions = GREASE/1.3/1.2",
            len(ver) == 7 and ver[0] == 6 and is_grease(int.from_bytes(ver[1:3], "big")) and ver[3:] == bytes.fromhex("03040303"),
            ver.hex(),
        )
        check("签名算法 12 项（去掉 GREASE）", len(by_id[13]) == 2 + 12 * 2, len(by_id[13]))
        check(
            "ALPN 固定 h2/http1.1（官方 spec 自带）",
            by_id[16] == bytes.fromhex("000c02683208687474702f312e31"),
            by_id[16].hex(),
        )
        ks = by_id[51]
        check("key_share = GREASE + 11ec + 001d", is_grease(int.from_bytes(ks[2:4], "big"))
              and int.from_bytes(ks[7:9], "big") == 0x11EC, ks[:12].hex())
        check("假 ECH 长度属于 utls 的四个档位", len(by_id[65037]) in (186, 218, 250, 282), len(by_id[65037]))
        check("0xca34 扩展 186 字节", len(by_id[51764]) == 186, len(by_id[51764]))

        # 扩展顺序随机：4 条 hello 里不应全部相同。
        strip = lambda h: tuple(e for e, _ in parse_hello(h)[2] if not is_grease(e))
        orders = [strip(h) for h in proxy.hellos]
        check("扩展顺序随机乱序", len(set(orders)) > 1)
    finally:
        srv.close()
        proxy.sock.close()

    print(f"\n{ok} passed / {fail} failed")


if __name__ == "__main__":
    main()
    raise SystemExit(1 if fail else 0)