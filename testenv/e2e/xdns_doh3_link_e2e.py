#!/usr/bin/env python3
"""xdns 层走 DoH3（h3 resolver）的真链路：vless over kcp + finalmask.udp xdns。

背景：第三批只做到「配置层可解析」，台账里一直挂账「xdns h3 运行期真链路未验证」。
本次补上：rxray 服务端 kcp 入站挂 `finalmask.udp: [{type: xdns}]`（服务端解码 DNS 查询），
rxray 客户端 kcp 出站挂同一个 xdns 层，`resolvers` 指向本脚本起的 DoH3 端（aioquic），
DoH3 端把 `application/dns-message` 原样转发到服务端 UDP 口，再把应答回给客户端。

链路：socks → vless(kcp, xdns, DoH3 resolver) → vless(kcp, xdns server) → echo。

同时顺带验证「kcp 出站/入站是否真的挂了 finalmask.udp」——挂之前客户端一条 DNS 查询都不发
（`dns queries: 0`），这也是挂账的直接原因。

用法：python3 testenv/e2e/xdns_doh3_link_e2e.py
"""

import asyncio
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
CERT = os.path.join(TESTENV, "certs", "h3.crt")
KEY = os.path.join(TESTENV, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"
HOST = "example.com"
UUID = "b2c3d4e5-6789-4abc-8def-0123456789ab"
DOMAIN = "t.xdns.test"

try:
    import aioquic  # noqa: F401
except Exception:
    print("SKIP aioquic 不可用，无法起 DoH3 端")
    sys.exit(0)

ok = 0
fail = 0
procs = []
stats = {"doh3": 0, "fwd": 0, "reply_bytes": 0, "dns_err": 0}


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            try:
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    c.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def udp_socks(port):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    return s


def relay(dns_wire, xdns_port):
    """DoH3 端收到的 DNS 报文 → 服务端 xdns UDP 口 → 应答原路回。"""
    # 端口由 start_doh3 绑定，便于一条 DoH3 端只服务当前这一条腿。
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(6)
    try:
        u.sendto(dns_wire, ("127.0.0.1", xdns_port))
        stats["fwd"] += 1
        for _ in range(4):
            try:
                data, _ = u.recvfrom(65535)
            except socket.timeout:
                break
            # 只回长度 >= 12 的 DNS 应答（服务端可能先回别的报文）
            if len(data) >= 12 and data[:2] == dns_wire[:2]:
                stats["reply_bytes"] += len(data)
                return data
        stats["dns_err"] += 1
        return b""
    finally:
        u.close()


def start_doh3(port, xdns_port):
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class H3Server(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._http = H3Connection(self._quic)
            self._reqs = {}

        def quic_event_received(self, event):
            for ev in self._http.handle_event(event):
                if isinstance(ev, HeadersReceived):
                    self._reqs[ev.stream_id] = [ev.headers, bytearray()]
                    if ev.stream_ended:
                        asyncio.ensure_future(self._answer(ev.stream_id))
                elif isinstance(ev, DataReceived):
                    if ev.stream_id in self._reqs:
                        self._reqs[ev.stream_id][1] += ev.data
                        if ev.stream_ended:
                            asyncio.ensure_future(self._answer(ev.stream_id))

        async def _answer(self, sid):
            hdrs, body = self._reqs.pop(sid, (None, bytearray()))
            if hdrs is None:
                return
            path = dict(hdrs).get(b":path", b"/")
            if path != b"/dns-query":
                self._http.send_headers(sid, [(b":status", b"404"), (b"content-length", b"0")])
                self._http.send_data(sid, b"", True)
                self.transmit()
                return
            stats["doh3"] += 1
            answer = await asyncio.get_running_loop().run_in_executor(
                None, relay, bytes(body), xdns_port
            )
            self._http.send_headers(
                sid,
                [
                    (b":status", b"200"),
                    (b"content-type", b"application/dns-message"),
                    (b"content-length", str(len(answer)).encode()),
                ],
            )
            self._http.send_data(sid, answer, True)
            self.transmit()

    cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    cfg.load_cert_chain(CERT, KEY)

    loop = asyncio.new_event_loop()

    def run():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(
            serve(
                "127.0.0.1",
                port,
                configuration=cfg,
                create_protocol=H3Server,
            )
        )
        loop.run_forever()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    time.sleep(0.6)
    return t


def write_cfg(cfg):
    fd, p = tempfile.mkstemp(suffix=".json")
    os.write(fd, json.dumps(cfg).encode())
    os.close(fd)
    return p


def start_bin(cfg, log_path, bin_path=None, extra=None):
    p = subprocess.Popen(
        [bin_path or BIN, "run", "-c", cfg] + (extra or []),
        stdout=open(log_path, "wb"),
        stderr=subprocess.STDOUT,
    )
    procs.append(p)
    return p


def run_leg(label, srv_bin, cli_bin, eport):
    """跑一条腿：DoH3 端 + (服务端 kcp xdns) + (客户端 kcp xdns) + socks→echo。"""
    global procs
    procs = []
    for k in ("doh3", "fwd", "reply_bytes", "dns_err"):
        stats[k] = 0
    p_srv = free_port(socket.SOCK_DGRAM)
    p_doh = free_port()
    p_socks = free_port()

    start_doh3(p_doh, p_srv)

    server = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "kcp-in",
                "listen": "127.0.0.1",
                "port": p_srv,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {
                    "network": "kcp",
                    "kcpSettings": {"mtu": 900, "tti": 200, "congestion": False},
                    "finalmask": {
                        "udp": [
                            {
                                "type": "xdns",
                                "settings": {
                                    "domains": [{"names": [DOMAIN], "types": [16]}],
                                },
                            }
                        ]
                    },
                },
            }
        ],
        # vless 入站默认带「私网目标 block」的 finalrule，这里显式 allow 回环，方便打回环 echo
        # （与其余 e2e 一致；官方同语义）。
        "outbounds": [
            {"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }
    client = {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": p_socks,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": p_srv,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "kcp",
                    "kcpSettings": {"mtu": 130, "tti": 200, "congestion": False},
                    "finalmask": {
                        "udp": [
                            {
                                "type": "xdns",
                                "settings": {
                                    "domains": [{"names": [DOMAIN], "types": [16]}],
                                    # 用官方 `addrs` 形状（官方解析器只认 `addrs`，不认 `type`/`addr`），
                                    # 本仓两种写法都接，这样同一条腿的配置能直接换官方二进制跑。
                                    "resolvers": [
                                        {
                                            "addrs": [f"https://127.0.0.1:{p_doh}/dns-query"],
                                            "tlsConfig": {
                                                "serverName": HOST,
                                                # 官方 conf 层字段名是 `alpn`（写进 `tls.Config.NextProtocol`），
                                                # 本仓也认 `nextProtocol`；这里用官方名字保证同配置能换二进制跑。
                                                "alpn": ["h3"],
                                                "pinnedPeerCertSha256": PIN,
                                            },
                                        }
                                    ],
                                },
                            }
                        ]
                    },
                },
            }
        ],
    }
    tag = label.replace(" ", "_")
    start_bin(write_cfg(server), f"/tmp/xdns3-{tag}-srv.log", srv_bin)
    time.sleep(1.0)
    start_bin(write_cfg(client), f"/tmp/xdns3-{tag}-cli.log", cli_bin)
    time.sleep(1.5)

    print(f"xdns + DoH3（vless over kcp）: {label}")
    rep = b""
    got = b""
    payload = b"xdns-h3-link-e2e"
    try:
        s = udp_socks(p_socks)
        s.settimeout(120)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + eport.to_bytes(2, "big"))
        rep = s.recv(10)
        s.sendall(payload)
        while len(got) < len(payload):
            d = s.recv(4096)
            if not d:
                break
            got += d
        s.close()
    except OSError as e:
        print(f"  连接异常: {e}")
    check(f"[{label}] socks 建连成功", rep[:2] == b"\x05\x00", repr(rep))
    check(f"[{label}] DoH3 收到查询", stats["doh3"] >= 1, f"doh3={stats['doh3']}")
    check(
        f"[{label}] 转发到 xdns 服务端并拿到应答",
        stats["fwd"] >= 1 and stats["reply_bytes"] > 0,
        f"fwd={stats['fwd']} reply={stats['reply_bytes']} err={stats['dns_err']}",
    )
    check(f"[{label}] 回显字节一致", got == payload, f"got={got!r}")

    for p in procs:
        try:
            p.terminate()
        except OSError:
            pass
    time.sleep(0.3)


def main():
    if not os.path.exists(BIN):
        print(f"SKIP 缺二进制 {BIN}")
        return 0
    eport = echo_server()
    run_leg("rxray↔rxray", BIN, BIN, eport)
    if os.path.exists(OFFICIAL):
        run_leg("rxray 服务端 + 官方客户端", BIN, OFFICIAL, eport)
        run_leg("官方服务端 + rxray 客户端", OFFICIAL, BIN, eport)
    else:
        print(f"SKIP 无官方二进制 {OFFICIAL}")
    print(f"\nxdns/DoH3: {ok}/{ok + fail} PASS")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
