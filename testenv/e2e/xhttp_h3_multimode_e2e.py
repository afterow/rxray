#!/usr/bin/env python3
"""xhttp `packet-up` / `stream-up` 跑在 HTTP/3（QUIC/UDP）载体上的四象限真链路 e2e。

背景：h3 是独立 QUIC 栈（`src/transport/http3.rs`），此前只有 stream-one 覆盖
（`xhttp_stream_one_h3.py` / `xhttp_stream_one_h3_udp.py`）。本脚本补齐 packet-up /
stream-up 两条多模式链路在 h3 载体下的真实验证，对齐 h1（`xhttp_packet_up_tls.py`、
`xhttp_stream_up_tls.py`）与 h2（`xhttp_h2_carrier_e2e.py`）的验收口径：

  四象限（TLS + ALPN=h3，vless，QUIC/UDP）：
    A. rxray 服务端 + rxray 客户端
    B. 官方 xray 服务端 + 官方 xray 客户端（行为对照，记录 rc 与关键日志）
    C. rxray 服务端 + 官方客户端（交叉互操作）
    D. 官方服务端 + rxray 客户端（交叉互操作）

  每象限 socks→TCP echo 字节级一致；rxray 服务端额外断言 hub 日志：
    - packet-up：`XDBG server POST /up/<sid> seq=Some("0")`，seq 从 0 单调递增无重复；
    - stream-up：`XDBG server POST ... seq=None` + `GET ... seq=None`，全程无 seq=Some，
      且单会话只出现一条 stream-up POST（单 reader CAS 只取一次上行，happy path 不触发 409）。

  附加：
    - quicParams 冒烟：rxray 两端带 streamSettings.quicParams 仍能起服并回声（透传接线）；
    - aioquic 原生 h3 探针：同一会话并发两条 stream-up POST，第二条必须 409（单 reader CAS）。

注意：h3 走 UDP，服务端就绪用 `ss -lun` 等待（不能用 TCP connect）；客户端 socks 仍是 TCP。

用法：
  cd /home/user/rxray-w-h3 && \
  RXRAY_BIN=/home/user/rxray-target/debug/rxray \
  python3 testenv/run_e2e.py --only xhttp_h3_multimode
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

# 与兄弟用例一致：本文件在 testenv/e2e/ 下，两层 dirname 得到 testenv/。
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

# 官方二进制：优先环境变量，其次任务指定的主仓 testenv，最后本工作区 testenv。
OFFICIAL_CANDIDATES = [
    os.environ.get("XRAY_OFFICIAL_BIN", ""),
    "/home/user/rxray/testenv/bin/xray",
    os.path.join(ROOT, "bin", "xray"),
]
OFFICIAL = next((p for p in OFFICIAL_CANDIDATES if p and os.path.exists(p)), "")
# 官方同目录带 geoip.dat/geosite.dat；找不到则回落到本工作区 testenv/bin。
OFFICIAL_ASSET = os.path.dirname(OFFICIAL) if OFFICIAL and os.path.exists(
    os.path.join(os.path.dirname(OFFICIAL), "geoip.dat")
) else os.path.join(ROOT, "bin")

CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
# 与 testenv/certs/h3.crt 的 DER sha256 一致（xhttp_stream_one_h3.py 同款）。
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PATH = "/up"

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    """TCP 探测端口；run_e2e 的 sitecustomize 会把 bind(0) 改写到分片窗口。"""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_udp_port():
    """UDP 探测端口（QUIC 服务端用）；同样经 sitecustomize 窗口改写。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    """127.0.0.1 上的原样回显服务，线程化，支持大载荷分片读写。"""

    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def wait_port(port, timeout=12.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def wait_udp(port, timeout=12.0):
    """QUIC/h3 服务端监听 UDP，TCP connect 不通，用 ss -lun 判定。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = subprocess.run(["ss", "-lun"], capture_output=True, text=True).stdout
        if f":{port}" in out:
            return True
        time.sleep(0.05)
    return False


def launch(cfg, name, binary, dbg=False):
    fd, cfg_path = tempfile.mkstemp(prefix=f"xhttp-h3mm-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/xhttp-h3mm-{name}.log"
    logf = open(log_path, "wb")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith(("http_proxy", "https_proxy", "all_proxy"))
    }
    env["XRAY_LOCATION_ASSET"] = OFFICIAL_ASSET
    if dbg:
        env["RXRAY_DBG"] = "1"
    p = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=logf,
        stderr=subprocess.STDOUT,
        env=env,
    )
    procs.append((p, cfg_path, logf))
    return p, cfg_path, logf


def stop(p, cfg_path, logf):
    rc = None
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(3)
    rc = p.returncode
    try:
        logf.close()
    except OSError:
        pass
    try:
        os.unlink(cfg_path)
    except OSError:
        pass
    return rc


def log_tail(logf, n=30):
    try:
        with open(logf.name, "rb") as f:
            lines = f.read().decode(errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return "<no log>"


def server_cfg(port, mode, quic_params=None):
    ss = {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
            "certificates": [{"certificateFile": CERT, "keyFile": KEY}],
            "alpn": ["h3"],
        },
        "xhttpSettings": {"path": PATH, "host": "example.com", "mode": mode},
    }
    if quic_params is not None:
        ss["quicParams"] = quic_params
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "srv",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": ss,
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct",
             "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }


def client_cfg(srv_port, socks_port, mode, chunk=None, quic_params=None):
    xs = {"path": PATH, "host": "example.com", "mode": mode}
    if chunk:
        # 强制客户端把上行切成小片，触发多 seq（packet-up）。
        xs["scMaxEachPostBytes"] = f"{chunk}-{chunk}"
    ss = {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
            "serverName": "example.com",
            "alpn": ["h3"],
            "pinnedPeerCertSha256": PIN,
        },
        "xhttpSettings": xs,
    }
    if quic_params is not None:
        ss["quicParams"] = quic_params
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "out",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": srv_port,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": ss,
            }
        ],
    }


def roundtrip(socks_port, echo_port, payload, timeout=30.0):
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.settimeout(timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None
        s.sendall(
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + echo_port.to_bytes(2, "big")
        )
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return None
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                return got if got else None
            if not chunk:
                break
            got += chunk
        return got
    except (OSError, ConnectionError):
        return None
    finally:
        try:
            s.close()
        except OSError:
            pass


def read_log(logf):
    try:
        with open(logf.name, "rb") as f:
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def scenario(srv_bin, cli_bin, tag, mode, payload, chunk=None,
             expect_hub=False, timeout=45.0, quic_params=None):
    echo = Echo()
    srv_port, socks_port = free_udp_port(), free_port()
    sp, spath, slogf = launch(
        server_cfg(srv_port, mode, quic_params=quic_params),
        f"srv-{tag}", srv_bin, dbg=(srv_bin == BIN))
    cp, cpath, clogf = launch(
        client_cfg(srv_port, socks_port, mode, chunk=chunk, quic_params=quic_params),
        f"cli-{tag}", cli_bin)
    srv_rc = cli_rc = None
    try:
        if not (wait_udp(srv_port) and wait_port(socks_port)):
            check(f"{tag} [{mode}] 服务端(UDP)/客户端(TCP) 监听", False,
                  f"\n--- srv log ---\n{log_tail(slogf)}\n--- cli log ---\n{log_tail(clogf)}")
            return
        check(f"{tag} [{mode}] 服务端(UDP)/客户端(TCP) 监听", True)
        got = roundtrip(socks_port, echo.port, payload, timeout=timeout)
        check(f"{tag} [{mode}] h3 回声字节一致（{len(payload)}B）",
              got == payload, f"got={len(got) if got is not None else None}")
        if expect_hub:
            time.sleep(0.4)
            log = read_log(slogf)
            check(f"{tag} [{mode}] 进入 h3 dispatch（H3DBG/XDBG）",
                  ("H3DBG server" in log) or ("XDBG server" in log), log_tail(slogf))
            if mode == "packet-up":
                seqs = []
                for line in log.splitlines():
                    if "XDBG server POST" in line and "seq=Some" in line:
                        m = re.search(r'seq=Some\("(\d+)"\)', line)
                        if m:
                            seqs.append(int(m.group(1)))
                check(f"{tag} [{mode}] 服务端记录 seq=0 分片",
                      bool(seqs) and seqs[0] == 0, f"seqs={seqs[:8]}")
                # 交叉象限刻意只发 1 片（单 POST 确定性），故此处允许 1 片；
                # 本仓↔本仓的小片场景仍会命中多片。
                check(f"{tag} [{mode}] seq 从 0 单调递增且无重复",
                      len(seqs) >= 1 and seqs[0] == 0
                      and seqs == sorted(seqs) and len(set(seqs)) == len(seqs),
                      f"seqs={seqs[:12]}")
            else:  # stream-up
                post_none = bool(re.search(r"XDBG server POST /up/\S+ seq=None", log))
                get_none = bool(re.search(r"XDBG server GET /up/\S+ seq=None", log))
                no_seq_some = "seq=Some" not in log
                post_count = len(re.findall(r"XDBG server POST /up/\S+ seq=None", log))
                no_spurious_409 = "already exists -> 409" not in log
                check(f"{tag} [{mode}] POST 为 stream-up（seq=None）", post_none)
                check(f"{tag} [{mode}] GET 下行建立（seq=None）", get_none)
                check(f"{tag} [{mode}] 全程无 seq=Some", no_seq_some)
                check(f"{tag} [{mode}] 单 reader 只取一次上行（恰好 1 条 POST）",
                      post_count == 1, f"post_count={post_count}")
                check(f"{tag} [{mode}] happy path 无误触发 409", no_spurious_409)
        # 官方进程记录 rc 与关键日志，作为行为对照。
        if srv_bin == OFFICIAL or cli_bin == OFFICIAL:
            time.sleep(0.2)
    finally:
        cli_rc = stop(cp, cpath, clogf)
        srv_rc = stop(sp, spath, slogf)
        echo.close()
    if srv_bin == OFFICIAL or cli_bin == OFFICIAL:
        print(f"  INFO {tag} [{mode}] 官方进程退出 rc: srv={srv_rc} cli={cli_rc}")
        if srv_bin == OFFICIAL:
            tail = log_tail(slogf, 12)
            if tail and tail != "<no log>":
                print(f"  INFO {tag} [{mode}] 官方服务端日志尾部:\n{tail}")


def quic_params_smoke():
    """rxray 两端带 streamSettings.quicParams：配置可解析、h3 回声正常（透传接线）。"""
    echo = Echo()
    srv_port, socks_port = free_udp_port(), free_port()
    qp = {
        "maxIdleTimeout": 30,
        "keepAlivePeriod": 10,
        "maxIncomingStreams": 100,
        "initStreamReceiveWindow": 65536,
        "maxStreamReceiveWindow": 262144,
        "initConnectionReceiveWindow": 65536,
        "maxConnectionReceiveWindow": 262144,
    }
    sp, spath, slogf = launch(server_cfg(srv_port, "stream-up", quic_params=qp),
                               "qp-srv", BIN, dbg=True)
    cp, cpath, clogf = launch(client_cfg(srv_port, socks_port, "stream-up", quic_params=qp),
                              "qp-cli", BIN)
    try:
        if not (wait_udp(srv_port) and wait_port(socks_port)):
            check("quicParams 冒烟 监听", False,
                  f"\n--- srv ---\n{log_tail(slogf)}\n--- cli ---\n{log_tail(clogf)}")
            return
        payload = b"QUICPARAMS-H3-" + bytes(range(256)) * 8
        got = roundtrip(socks_port, echo.port, payload, timeout=40.0)
        check("quicParams 透传下 h3 stream-up 回声一致", got == payload,
              f"got={len(got) if got is not None else None}")
    finally:
        stop(cp, cpath, clogf)
        stop(sp, spath, slogf)
        echo.close()


def cas_probe():
    """aioquic 原生 h3：同一会话并发两条 stream-up POST，第二条必须 409（单 reader CAS）。

    仅在 aioquic 可用时执行；探针自身的协议细节失败记 FAIL，缺库记 SKIP（不冒充已验证）。
    """
    try:
        import asyncio
        import ssl
        from aioquic.asyncio import connect
        from aioquic.asyncio.protocol import QuicConnectionProtocol
        from aioquic.h3.connection import H3_ALPN, H3Connection
        from aioquic.h3.events import HeadersReceived
        from aioquic.quic.configuration import QuicConfiguration
    except Exception as e:  # noqa: BLE001
        print(f"  SKIP stream-up CAS h3 原生探针（aioquic 不可用：{e}）")
        return

    echo = Echo()  # 占位：探针不走 socks
    srv_port = free_udp_port()
    sp, spath, slogf = launch(server_cfg(srv_port, "stream-up"), "cas-srv", BIN, dbg=True)
    pad = "x" * 200
    try:
        if not wait_udp(srv_port, timeout=12.0):
            check("CAS 探针服务端监听", False, log_tail(slogf))
            return

        class H3Probe(QuicConnectionProtocol):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)
                self._http = H3Connection(self._quic)
                self.status = {}
                self.events = {}

            def quic_event_received(self, event):
                for ev in self._http.handle_event(event):
                    if isinstance(ev, HeadersReceived):
                        st = next((v for k, v in ev.headers if k == b":status"), None)
                        self.status[ev.stream_id] = int(st) if st else None
                        ev_obj = self.events.get(ev.stream_id)
                        if ev_obj is not None:
                            ev_obj.set()

            async def post_hold(self, path):
                sid = self._quic.get_next_available_stream_id()
                ev = asyncio.Event()
                self.events[sid] = ev
                headers = [
                    (b":method", b"POST"),
                    (b":scheme", b"https"),
                    (b":authority", b"example.com"),
                    (b":path", path.encode()),
                    (b"content-type", b"application/octet-stream"),
                ]
                self._http.send_headers(sid, headers, end_stream=False)
                self.transmit()
                await asyncio.wait_for(ev.wait(), timeout=8.0)
                return self.status.get(sid)

        async def run():
            cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                                     verify_mode=ssl.CERT_NONE)
            async with connect("127.0.0.1", srv_port, configuration=cfg,
                               create_protocol=H3Probe, wait_connected=True) as cli:
                p1 = await cli.post_hold(f"/up/casprobe?x_padding={pad}")
                await asyncio.sleep(0.3)  # 确保首条 CAS 已在服务端占用
                p2 = await cli.post_hold(f"/up/casprobe?x_padding={pad}")
                await asyncio.sleep(0.3)
                return p1, p2

        p1, p2 = asyncio.run(run())
        check("CAS 探针首条 stream-up POST 返回 200", p1 == 200, f"p1={p1}")
        check("CAS 探针重复 stream-up POST 返回 409", p2 == 409, f"p2={p2}")
        time.sleep(0.3)
        log = read_log(slogf)
        check("CAS 探针服务端记录 reader already exists -> 409",
              "already exists -> 409" in log, log_tail(slogf))
    except Exception as e:  # noqa: BLE001
        check("CAS h3 原生探针执行", False, f"{type(e).__name__}: {e}")
    finally:
        stop(sp, spath, slogf)
        echo.close()


def main():
    multi = b"PKTSEQ-H3-" + bytes(range(256)) * 47   # ~12KB，1024 分片约 12 片
    single = b"PKTSEQ-H3-" + bytes(range(256)) * 30    # ~7.7KB，单 POST（交叉象限确定性）
    stream = b"STREAM-H3-" + bytes(range(256)) * 32     # ~8KB，上下行长连
    try:
        # A. rxray↔rxray：两模式，断言 hub 日志语义。
        scenario(BIN, BIN, "rxray-rxray", "packet-up", multi, chunk=1024, expect_hub=True)
        scenario(BIN, BIN, "rxray-rxray", "stream-up", stream, expect_hub=True)

        if OFFICIAL and os.environ.get("SKIP_OFFICIAL") != "1":
            print(f"  INFO 使用官方二进制：{OFFICIAL}（asset={OFFICIAL_ASSET}）")
            # B. 官方↔官方：行为对照。
            scenario(OFFICIAL, OFFICIAL, "official-official", "packet-up", multi, chunk=1024)
            scenario(OFFICIAL, OFFICIAL, "official-official", "stream-up", stream)
            # C. rxray 服务端 + 官方客户端。
            scenario(BIN, OFFICIAL, "rxray-srv-official-cli", "packet-up", single,
                     chunk=1 << 20, expect_hub=True)
            scenario(BIN, OFFICIAL, "rxray-srv-official-cli", "stream-up", stream,
                     expect_hub=True)
            # D. 官方服务端 + rxray 客户端。
            scenario(OFFICIAL, BIN, "official-srv-rxray-cli", "packet-up", multi, chunk=1024)
            scenario(OFFICIAL, BIN, "official-srv-rxray-cli", "stream-up", stream)
        else:
            print("  SKIP 未找到官方 xray 二进制（XRAY_OFFICIAL_BIN / /home/user/rxray/testenv/bin/xray），跳过 B/C/D 象限")

        quic_params_smoke()
        cas_probe()
    finally:
        for p, _, logf in procs:
            if p.poll() is None:
                p.terminate()
        for _, _, logf in procs:
            try:
                logf.close()
            except OSError:
                pass
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
