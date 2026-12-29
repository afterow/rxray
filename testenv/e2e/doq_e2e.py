#!/usr/bin/env python3
"""`dns.servers: ["quic+local://…"]`（DNS over QUIC，RFC 9250）数据面验收。

官方 26.11.9 的 `nameserver_quic.go`：
- 默认端口 853，`tls.Config{}` 走系统根证书、不跳过校验；
- ALPN 列表 `http/1.1`、`h2`、`doq`，服务端挑 `doq`；
- 每条查询开一条双向流，报文是 2 字节长度前缀 + DNS 报文，写完半关流；
- 连接复用，连接关了就重开（失败再重试一次）。

用例（本机 openssl 生成 CA + 叶子，SAN=IP:127.0.0.1；aioquic 起 DoQ 桩，回
127.0.0.1、TTL 45）：

A. 信任自签 CA（`SSL_CERT_FILE=<CA>`）时 rxray 侧能查通：
   拿到 127.0.0.1、TTL 45，且桩确实收到一次 2 字节长度前缀的查询——证明流格式、
   ALPN `doq`、长度前缀都与官方实现一致（官方读内置 Mozilla bundle，不认
   `SSL_CERT_FILE`，所以这一段只跑 rxray）。
B. 不信任自签时官方与 rxray 都应握手失败并拿不到地址——证明「不跳过证书校验」
   这条语义两边一致。

依赖 python `aioquic`；缺失时整条跳过（CI 里由 workflow 装）。
端口：DNS 入口 UDP 19783 / 19784，DoQ 桩随机。
"""
import asyncio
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

try:
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import StreamDataReceived
except ImportError:  # pragma: no cover
    print("SKIP: 缺少 python aioquic 包（pip install aioquic）")
    sys.exit(0)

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


def dns_reply(query, ip="127.0.0.1", ttl=45):
    end = question_end(query, 12)
    qtype = struct.unpack("!H", query[end:end + 2])[0]
    q = query[12:end + 4]
    answers = 1 if qtype == 1 else 0
    body = b""
    if answers:
        body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
    return query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body


HITS = []


class DoQServer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.bufs = {}
        self.done = set()

    def quic_event_received(self, event):
        if isinstance(event, StreamDataReceived) and event.stream_id not in self.done:
            buf = self.bufs.get(event.stream_id, b"") + event.data
            self.bufs[event.stream_id] = buf
            if len(buf) < 2:
                return
            n = int.from_bytes(buf[:2], "big")
            if len(buf) < 2 + n:
                return
            query = buf[2:2 + n]
            self.done.add(event.stream_id)
            HITS.append(len(query))
            reply = dns_reply(query)
            framed = len(reply).to_bytes(2, "big") + reply
            self._quic.send_stream_data(event.stream_id, framed, end_stream=True)
            self.transmit()


def gen_certs(tmp):
    ca_key = os.path.join(tmp, "ca.key")
    ca_crt = os.path.join(tmp, "ca.crt")
    leaf_key = os.path.join(tmp, "leaf.key")
    leaf_csr = os.path.join(tmp, "leaf.csr")
    leaf_crt = os.path.join(tmp, "leaf.crt")
    ext = os.path.join(tmp, "ext.cnf")
    with open(ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\n")
        f.write("extendedKeyUsage=serverAuth\n")
        f.write("subjectAltName=IP:127.0.0.1,DNS:dns.test\n")
    run = lambda *a: subprocess.run(a, check=True, capture_output=True)  # noqa: E731
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", ca_key, "-out", ca_crt, "-days", "2", "-subj", "/CN=rxray-doq-test-ca")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", leaf_key, "-out", leaf_csr, "-subj", "/CN=dns.test")
    run("openssl", "x509", "-req", "-in", leaf_csr, "-CA", ca_crt, "-CAkey", ca_key,
        "-CAcreateserial", "-out", leaf_crt, "-days", "2", "-extfile", ext)
    return ca_crt, leaf_crt, leaf_key


def start_doq(leaf_crt, leaf_key):
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()

    async def boot():
        cfg = QuicConfiguration(is_client=False, alpn_protocols=["doq"])
        cfg.load_cert_chain(leaf_crt, leaf_key)
        return await serve("127.0.0.1", 0, configuration=cfg, create_protocol=DoQServer)

    srv = asyncio.run_coroutine_threadsafe(boot(), loop).result(20)
    port = srv._transport.get_extra_info("sockname")[1]
    return srv, port, loop


def query(port, name, timeout=8):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    qid = 0x2C31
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
        off += 2 if data[off] & 0xC0 == 0xC0 else 1
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
            ttls.append(ttl)
    return ips, ttls, rcode


def config(dns_port, doq_port, access="none"):
    return {
        "log": {"loglevel": "debug", "access": access, "error": ""},
        "dns": {"servers": [f"quic+local://127.0.0.1:{doq_port}"]},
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


def main():
    tmp = tempfile.mkdtemp(prefix="doq-")
    ca, leaf_crt, leaf_key = gen_certs(tmp)
    srv, doq_port, loop = start_doq(leaf_crt, leaf_key)
    print(f"DoQ 桩端口 {doq_port}")

    # A. 信任自签 CA：rxray 侧数据面跑通
    for binary, dns_port, label in [(RXRAY, 19784, "rxray(信任自签)")]:
        before = len(HITS)
        access = os.path.join(tempfile.gettempdir(), f"doq-access-{dns_port}.log")
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(config(dns_port, doq_port, access=access), f)
        f.close()
        env = {
            **os.environ,
            "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin"),
            "SSL_CERT_FILE": ca,
        }
        p = subprocess.Popen(
            [binary, "run", "-c", f.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        time.sleep(1.5)
        try:
            ips, ttls, rcode = query(dns_port, "a.test")
        except Exception as e:  # noqa: BLE001
            ips, ttls, rcode = [], [], f"异常 {e}"
        time.sleep(1.2)
        try:
            ips2, ttls2, rcode2 = query(dns_port, "a.test")
        except Exception as e:  # noqa: BLE001
            ips2, ttls2, rcode2 = [], [], f"异常 {e}"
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
        check(f"{label}: DoQ 拿到期望地址", "127.0.0.1" in ips, f"ips={ips} rcode={rcode}")
        check(f"{label}: TTL=45", ttls == [45] * len(ips) and bool(ips), f"ttls={ttls}")
        check(f"{label}: 第二次命中缓存", ips2 == ips and bool(ips2), f"ips2={ips2} rcode2={rcode2}")
        check(
            f"{label}: 缓存回剩余 TTL",
            bool(ttls2) and bool(ttls) and ttls2[0] < ttls[0] and ttls2[0] > 0,
            f"first={ttls} second={ttls2}",
        )
        check(f"{label}: 桩只收到一次查询", len(HITS) - before == 1, f"hits={HITS[before:]}")
        # 官方 `openConnection` 无条件记 `DNS -> udp:<addr> [local]`。
        try:
            with open(access, encoding="utf-8") as fh:
                lines = [ln.strip() for ln in fh if ln.strip()]
        except OSError:
            lines = []
        dns_lines = [ln for ln in lines if " from DNS " in ln and "udp:127.0.0.1" in ln]
        check(f"{label}: 有 DoQ 拨号日志", bool(dns_lines), f"lines={lines}")
        check(
            f"{label}: DoQ detour 是 [local]",
            bool(dns_lines) and "[local]" in dns_lines[0],
            f"line={dns_lines[0] if dns_lines else lines}",
        )
        try:
            os.unlink(access)
        except OSError:
            pass
        if not ips:
            print("    stderr:", (out + err).decode("utf-8", "replace")[-500:])

    # B. 不信任自签 CA：两侧都必须被证书校验挡住
    for binary, dns_port, label in [(OFFICIAL, 19783, "官方"), (RXRAY, 19785, "rxray")]:
        before = len(HITS)
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(config(dns_port, doq_port), f)
        f.close()
        env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
        env.pop("SSL_CERT_FILE", None)
        p = subprocess.Popen(
            [binary, "run", "-c", f.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        time.sleep(1.5)
        try:
            ips, _ttls, _rcode = query(dns_port, "b.test", timeout=10)
        except Exception:  # noqa: BLE001
            ips = []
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
        text = (out + err).decode("utf-8", "replace").lower()
        check(f"{label}: 不信任时拿不到地址", not ips, f"ips={ips}")
        check(
            f"{label}: 报的是证书校验失败",
            "certificate" in text or "unknown authority" in text,
            text[-200:],
        )
        check(f"{label}: 不信任时不放行查询", len(HITS) == before, f"hits={HITS[before:]}")
        # 日志口径逐行对照：决定顺序 / 发起查询 / 单 server 失败 / 出站汇总。
        server = f"quic+local://127.0.0.1:{doq_port}"
        for want in [
            f"app/dns: domain b.test will use DNS in order: [{server}]",
            f"app/dns: {server} querying: b.test.",
            f"failed to lookup ip for domain b.test at server {server} in serial query mode > app/dns: record not found",
        ]:
            check(f"{label}: 有日志 {want[:40]}…", want.lower() in text, text[-300:])
        # 证书不信任时上游彻底问不到 → `RCodeFromError` 给 ServerFailure，
        # 官方**不**走 `LogInfoInner(err, "ip query")` 那条静默分支，两侧都不该有这行。
        check(
            f"{label}: 失败时没有 ip query 静默行",
            "proxy/dns: ip query" not in text,
            text[-300:],
        )

    srv.close()
    loop.call_soon_threadsafe(loop.stop)
    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())