#!/usr/bin/env python3
"""出站 TLS 默认 ClientHello 必须是 Chrome 形态（对齐官方 uTLS 默认）。

抓包实测官方 26.11.9：**所有** TLS 出站的 `ClientHello` 都是 uTLS
`HelloChrome_Auto` —— 不配 `fingerprint`、不配 `tlsSettings.curvePreferences`、
pin 与否都长一样，`tlsSettings.curvePreferences` 对**客户端**完全无效
（官方只对服务端生效，见 `inbound_tls_curve_preferences_e2e.py`）。

rxray 早期默认发的是「标准 hello」：`supported_groups` 只有
`X25519MLKEM768 + X25519`、`key_share` 两段、没有 GREASE 扩展。这在链路上是
一个可识别的指纹差异。现在默认主路径（`vless`/`trojan` 的 tcp+tls，走
`tls13::connect_policy`）改用 Chrome 形态，本用例把它锁住：

  1. `supported_groups` = GREASE + 0x11ec + 0x001d + 0x0017 + 0x0018；
  2. `key_share` = GREASE(1B) + 0x11ec(1216B) + 0x001d(32B)，且 GREASE 份额的组号
     与 `supported_groups` 里那个 GREASE 相同（RFC 8701 要求）；
  3. 套件表 = GREASE + 官方 15 项固定顺序；
  4. 扩展集合含 0x44cd(ALPS) / 0xca34(186B) / 0xfe0d(假 ECH) / 0x0000 / 0x0010 等；
  5. **头尾两个 GREASE 扩展是两个不同的值**（官方每处独立随机，早期这里复用同一个
     值，等于少一个 GREASE 扩展类型）。

只依赖 rxray 与一个记录 hello 的裸 TCP 对端，不需要官方二进制，可并行。

# E2E_PORTS: 12850-12854
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading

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


def is_grease(v):
    return (v & 0x0F0F) == 0x0A0A


def parse_hello(buf):
    p = 5 + 4
    p += 2 + 32  # client_version + random
    sid_len = buf[p]
    p += 1 + sid_len
    cs_len = int.from_bytes(buf[p:p + 2], "big")
    suites = [
        int.from_bytes(buf[p + 2 + i:p + 4 + i], "big") for i in range(0, cs_len, 2)
    ]
    p += 2 + cs_len
    comp_len = buf[p]
    p += 1 + comp_len
    ext_total = int.from_bytes(buf[p:p + 2], "big")
    p += 2
    end = p + ext_total
    groups, shares, ext_types = [], [], []
    while p + 4 <= end:
        etype = int.from_bytes(buf[p:p + 2], "big")
        elen = int.from_bytes(buf[p + 2:p + 4], "big")
        body = buf[p + 4:p + 4 + elen]
        p += 4 + elen
        ext_types.append((etype, elen))
        if etype == 10:
            glen = int.from_bytes(body[0:2], "big")
            groups = [int.from_bytes(body[2 + i:4 + i], "big") for i in range(0, glen, 2)]
        elif etype == 51:
            slen = int.from_bytes(body[0:2], "big")
            q = 2
            while q + 4 <= 2 + slen:
                g = int.from_bytes(body[q:q + 2], "big")
                klen = int.from_bytes(body[q + 2:q + 4], "big")
                shares.append((g, klen))
                q += 4 + klen
    return suites, groups, shares, ext_types


def grab_hello(port, captured, evt):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    srv.settimeout(20)
    try:
        c, _ = srv.accept()
        c.settimeout(6)
        data = b""
        while True:
            chunk = c.recv(8192)
            if not chunk:
                break
            data += chunk
            if len(data) >= 5 and data[0] == 0x16:
                need = 5 + int.from_bytes(data[3:5], "big")
                if len(data) >= need:
                    break
        captured["raw"] = data
        c.close()
    except OSError as e:
        captured["err"] = repr(e)
    finally:
        srv.close()
        evt.set()


def run_case(name, tls_settings, want_groups):
    rec_port, in_port = free_port(), free_port()
    captured, evt = {}, threading.Event()
    threading.Thread(target=grab_hello, args=(rec_port, captured, evt), daemon=True).start()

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
            "streamSettings": {"network": "tcp", "security": "tls",
                               "tlsSettings": tls_settings},
        }],
        "routing": {"rules": [{"type": "field", "inboundTag": ["in"],
                               "outboundTag": "vl"}]},
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    proc = subprocess.Popen([RXRAY, "run", "-c", f.name],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_tcp_listen(in_port, timeout=20.0):
            check(f"{name} 入站监听", False, "inbound not listening")
            return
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
        evt.wait(timeout=15)
        raw = captured.get("raw", b"")
        if not raw:
            check(f"{name} 抓到 ClientHello", False, captured.get("err", "no bytes"))
            return
        suites, groups, shares, exts = parse_hello(raw)

        check(f"{name} supported_groups={[hex(g) for g in groups]}",
              len(groups) == len(want_groups)
              and groups[1:] == want_groups[1:]
              and is_grease(groups[0]),
              f"want={[hex(g) for g in want_groups]}")

        # key_share：GREASE(1B) + 混合(1216B) + 裸 x25519(32B)，GREASE 组号与组表一致。
        want_shares = [("grease", 1), (0x11EC, 1216), (0x001D, 32)]
        got = [("grease" if is_grease(g) else g, n) for g, n in shares]
        check(f"{name} key_share={got}", got == want_shares, f"want={want_shares}")
        check(f"{name} key_share 的 GREASE 与 supported_groups 同一个组",
              shares and is_grease(shares[0][0]) and shares[0][0] == groups[0])

        # 套件表：GREASE + 官方 15 项固定顺序（去掉 GREASE 值后逐项相同）。
        want_suites = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
                       0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
        check(f"{name} 套件表（去 GREASE）", is_grease(suites[0]) and suites[1:] == want_suites,
              f"got={[hex(s) for s in suites]}")

        types = [t for t, _ in exts]
        need = [0x0000, 0x000A, 0x000B, 0x000D, 0x0010, 0x0012, 0x0017, 0x001B, 0x0023,
                0x002B, 0x002D, 0x0033, 0x44CD, 0xCA34, 0xFE0D, 0xFF01]
        missing = [hex(t) for t in need if t not in types]
        check(f"{name} 扩展集合齐全（缺 {missing}）", not missing, f"got={[hex(t) for t in types]}")

        grease_exts = [t for t in types if is_grease(t)]
        check(f"{name} 两个 GREASE 扩展是两个不同的值 greased={[hex(t) for t in grease_exts]}",
              len(grease_exts) == 2 and grease_exts[0] != grease_exts[1],
              f"got={[hex(t) for t in grease_exts]}")

        ca34 = [ln for t, ln in exts if t == 0xCA34]
        check(f"{name} 0xca34 扩展 186 字节", ca34 == [186], f"got={ca34}")
        ech = [ln for t, ln in exts if t == 0xFE0D]
        check(f"{name} 假 ECH 长度在官方四个取值里 {ech}", ech and ech[0] in (186, 218, 250, 282),
              f"got={ech}")
        alps = [ln for t, ln in exts if t == 0x44CD]
        check(f"{name} ALPS(0x44cd) 5 字节", alps == [5], f"got={alps}")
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

    # 默认形态：不配 fingerprint、不配 curvePreferences。
    print("[默认 tlsSettings]")
    run_case("默认", {"serverName": "example.com"}, [0x0A0A, 0x11EC, 0x001D, 0x0017, 0x0018])

    # 带 pin（pinnedPeerCertSha256）也是同一形态：官方 pin 与否不改变 hello。
    print("[pinnedPeerCertSha256]")
    run_case("pin", {"serverName": "example.com",
                     "pinnedPeerCertSha256":
                     "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"},
             [0x0A0A, 0x11EC, 0x001D, 0x0017, 0x0018])

    # fingerprint 显式写 chrome 只改 UA 类参数，组表不变。
    print("[fingerprint=chrome]")
    run_case("chrome", {"serverName": "example.com", "fingerprint": "chrome"},
             [0x0A0A, 0x11EC, 0x001D, 0x0017, 0x0018])

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
