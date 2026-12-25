#!/usr/bin/env python3
"""出站 TLS `curvePreferences` 客户端接线（自研 tls13 握手）。

官方 v26.11.9 的 `ParseCurveName` 词表为 `curvep256/curvep384/curvep521/x25519/
x25519mlkem768/secp256r1mlkem768/secp384r1mlkem1024`（大小写不敏感），rxray 自研握手
已全部实现：`curvep256`(0x0017)/`curvep384`(0x0018)/`curvep521`(0x0019) 走 ring ECDH、
`x25519`(0x001d)、`x25519mlkem768`(0x11ec)、`secp256r1mlkem768`(0x11eb)、
`secp384r1mlkem1024`(0x11ed)。

**这里断言的是 rxray 的有意保留差异**：抓包实测官方 26.11.9 的 TLS **客户端**完全忽略
`tlsSettings.curvePreferences`（配 `curvep521` 后发出去的 `supported_groups` 与不配时
一模一样，仍是 uTLS `HelloChrome_Auto` 的固定组表），只有**服务端**才真正强制该字段
（见 `inbound_tls_curve_preferences_e2e.py`）。rxray 保留「显式配置即严格收窄」的语义，
用来和 P-521-only / 混合组-only 的服务端完成握手；默认（不配）时的 Chrome 形态由
`outbound_tls_default_hello_e2e.py` 锁定。

本用例在 rxray 与一个**只记录 ClientHello 的裸 TCP 对端**之间触发一次 vless+tls 出站，
把真实发出的 ClientHello 解出来核对 supported_groups(ext 10) 与 key_share(ext 51)：

  1. `["curvep256"]`            → 仅 0x0017，key_share 65 字节（未压缩点）；
  2. `["x25519"]`               → 仅 0x001d，key_share 32 字节；
  3. `["curvep256","x25519"]`   → 组与份额都按配置顺序保序。

词表外的名字（`p-256`、`secp256r1` 等）官方只 `errors.LogWarning` 后跳过，等价于空列表
（退回默认组合），因此这里的 ClientHello 固定组不可断言，那类形态改由单测覆盖。

真实握手（含 ring P-256 ECDH 运行时）另在本机用官方 26.11.9 `curvep256`-only 服务端
人工验证过：rxray 显式 curvep256 可完成 TLS1.3 + vless 数据通路，x25519-only 被服务端
alert 40 拒绝。这里不依赖官方二进制与 curl（本机 no_proxy 会绕过 127.0.0.1 代理），
只用裸 socket 抓包，保证并行稳定。

# E2E_PORTS: 20131-20134
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

from _wait import wait_tcp_listen

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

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


def parse_client_hello(buf):
    """返回 (supported_groups, [(group, key_exchange_len), ...])。"""
    # TLS record: content_type(1) version(2) length(2)；handshake: type(1) length(3)。
    p = 5 + 4
    p += 2 + 32  # client_version + random
    sid_len = buf[p]
    p += 1 + sid_len
    cs_len = int.from_bytes(buf[p:p + 2], "big")
    p += 2 + cs_len
    comp_len = buf[p]
    p += 1 + comp_len
    ext_total = int.from_bytes(buf[p:p + 2], "big")
    p += 2
    end = p + ext_total
    groups, shares = [], []
    while p + 4 <= end:
        etype = int.from_bytes(buf[p:p + 2], "big")
        elen = int.from_bytes(buf[p + 2:p + 4], "big")
        body = buf[p + 4:p + 4 + elen]
        p += 4 + elen
        if etype == 10:  # supported_groups
            glen = int.from_bytes(body[0:2], "big")
            groups = [int.from_bytes(body[2 + i:4 + i], "big") for i in range(0, glen, 2)]
        elif etype == 51:  # key_share
            slen = int.from_bytes(body[0:2], "big")
            q = 2
            while q + 4 <= 2 + slen:
                g = int.from_bytes(body[q:q + 2], "big")
                klen = int.from_bytes(body[q + 2:q + 4], "big")
                shares.append((g, klen))
                q += 4 + klen
    return groups, shares


def record_hello(port, captured, stop_evt):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    srv.settimeout(15)
    try:
        c, _ = srv.accept()
        c.settimeout(5)
        data = b""
        while len(data) < 200:
            try:
                chunk = c.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if len(data) >= 5 and data[0] == 0x16:
                rec_len = int.from_bytes(data[3:5], "big")
                if len(data) >= 5 + rec_len:
                    break
        captured["raw"] = data
        c.close()
    except OSError as e:
        captured["err"] = repr(e)
    finally:
        srv.close()
        stop_evt.set()


def run_case(curves, want_groups, want_shares):
    rec_port = free_port()
    in_port = free_port()
    captured = {}
    stop_evt = threading.Event()
    t = threading.Thread(target=record_hello, args=(rec_port, captured, stop_evt), daemon=True)
    t.start()

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in", "protocol": "http", "listen": "127.0.0.1", "port": in_port,
            "settings": {},
        }],
        "outbounds": [{
            "tag": "vl", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": rec_port,
                                    "users": [{"id": "11111111-1111-1111-1111-111111111111",
                                               "encryption": "none"}]}]},
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {"serverName": "example.com", "curvePreferences": curves},
            },
        }],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "vl"}]},
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    proc = subprocess.Popen([RXRAY, "run", "-c", f.name],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_tcp_listen(in_port, timeout=20.0):
            check(f"{curves} rxray 入站监听", False, "inbound not listening")
            return
        # 触发一次 http 入站 → vless+tls 出站，ClientHello 随即发到裸对端。
        try:
            s = socket.create_connection(("127.0.0.1", in_port), timeout=4)
            s.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            s.settimeout(2)
            try:
                s.recv(64)
            except OSError:
                pass
            s.close()
        except OSError:
            pass
        stop_evt.wait(timeout=12)
        t.join(timeout=3)
        raw = captured.get("raw", b"")
        if not raw:
            check(f"{curves} 抓到 ClientHello", False, captured.get("err", "no bytes"))
            return
        groups, shares = parse_client_hello(raw)
        check(f"{curves} supported_groups={[f'0x{g:04x}' for g in groups]}",
              groups == want_groups, f"want={[f'0x{g:04x}' for g in want_groups]}")
        check(f"{curves} key_share={[(f'0x{g:04x}', n) for g, n in shares]}",
              shares == want_shares, f"want={want_shares}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        try:
            os.unlink(f.name)
        except OSError:
            pass


def main():
    if not os.path.exists(RXRAY):
        print(f"  FAIL 找不到 rxray 二进制: {RXRAY}")
        return 1
    run_case(["curvep256"], [0x0017], [(0x0017, 65)])
    run_case(["x25519"], [0x001d], [(0x001d, 32)])
    run_case(["curvep256", "x25519"], [0x0017, 0x001d], [(0x0017, 65), (0x001d, 32)])
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
