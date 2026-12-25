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

还会锁定 `fingerprint: firefox`／`safari`／`edge`／`qq`／`ios`／`hellogolang` 六套形态（官方会换整套套件表、组表
与 key_share，扩展顺序也不再打乱）：

  6. 17 个套件、无 GREASE；组表 `11ec 001d 0017 0018 0019 0100 0101`；
  7. `key_share` 三段且带 P-256：1216B + 32B + 65B，总长 1327B；
  8. 15 个扩展、顺序固定（不打乱），含 `0x0022`/`0x001c`/`0x001b`，无 `0x002d`；
  9. 假 ECH 固定 281 字节。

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


def capture_hello(tag, tls_settings):
    """跑一个 vless+tls 出站穿过裸 TCP 对端，返回解出来的 ClientHello 各部分。"""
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
            check(f"{tag} 入站监听", False, "inbound not listening")
            return None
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
            check(f"{tag} 抓到 ClientHello", False, captured.get("err", "no bytes"))
            return None
        return parse_hello(raw)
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


CHROME_SUITES = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
                 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
CHROME_EXTS = [0x0000, 0x000A, 0x000B, 0x000D, 0x0010, 0x0012, 0x0017, 0x001B, 0x0023,
               0x002B, 0x002D, 0x0033, 0x44CD, 0xCA34, 0xFE0D, 0xFF01]


def assert_chrome(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} supported_groups={[hex(g) for g in groups]}",
          len(groups) == 5 and groups[1:] == [0x11EC, 0x001D, 0x0017, 0x0018]
          and is_grease(groups[0]), f"got={[hex(g) for g in groups]}")

    want_shares = [("grease", 1), (0x11EC, 1216), (0x001D, 32)]
    got = [("grease" if is_grease(g) else g, n) for g, n in shares]
    check(f"{tag} key_share={got}", got == want_shares, f"want={want_shares}")
    check(f"{tag} key_share 的 GREASE 与 supported_groups 同一个组",
          shares and is_grease(shares[0][0]) and shares[0][0] == groups[0])

    check(f"{tag} 套件表（去 GREASE）", is_grease(suites[0]) and suites[1:] == CHROME_SUITES,
          f"got={[hex(s) for s in suites]}")

    types = [t for t, _ in exts]
    missing = [hex(t) for t in CHROME_EXTS if t not in types]
    check(f"{tag} 扩展集合齐全（缺 {missing}）", not missing, f"got={[hex(t) for t in types]}")

    grease_exts = [t for t in types if is_grease(t)]
    check(f"{tag} 两个 GREASE 扩展是两个不同的值 greased={[hex(t) for t in grease_exts]}",
          len(grease_exts) == 2 and grease_exts[0] != grease_exts[1],
          f"got={[hex(t) for t in grease_exts]}")

    ca34 = [ln for t, ln in exts if t == 0xCA34]
    check(f"{tag} 0xca34 扩展 186 字节", ca34 == [186], f"got={ca34}")
    ech = [ln for t, ln in exts if t == 0xFE0D]
    check(f"{tag} 假 ECH 长度在官方四个取值里 {ech}", ech and ech[0] in (186, 218, 250, 282),
          f"got={ech}")
    alps = [ln for t, ln in exts if t == 0x44CD]
    check(f"{tag} ALPS(0x44cd) 5 字节", alps == [5], f"got={alps}")


FIREFOX_SUITES = [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030,
                  0xC00A, 0xC009, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
FIREFOX_EXTS = [0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005, 0x0022, 0x0012,
                0x0033, 0x002B, 0x000D, 0x001C, 0x001B, 0xFE0D]


def assert_firefox(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} 套件表 17 项无 GREASE", suites == FIREFOX_SUITES,
          f"got={[hex(s) for s in suites]}")
    check(f"{tag} supported_groups={[hex(g) for g in groups]}",
          groups == [0x11EC, 0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101],
          f"got={[hex(g) for g in groups]}")
    check(f"{tag} key_share=[{[(hex(g), n) for g, n in shares]}]",
          shares == [(0x11EC, 1216), (0x001D, 32), (0x0017, 65)],
          f"got={[(hex(g), n) for g, n in shares]}")
    types = [t for t, _ in exts]
    check(f"{tag} 扩展顺序固定（15 项）", types == FIREFOX_EXTS,
          f"got={[hex(t) for t in types]}")
    ech = [ln for t, ln in exts if t == 0xFE0D]
    check(f"{tag} 假 ECH 固定 281 字节 {ech}", ech == [281], f"got={ech}")
    ks = [ln for t, ln in exts if t == 0x0033]
    check(f"{tag} key_share 扩展体 1327 字节 {ks}", ks == [1327], f"got={ks}")


SAFARI_SUITES = [0x1302, 0x1303, 0x1301, 0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8,
                 0xC00A, 0xC009, 0xC014, 0xC013, 0x009D, 0x009C, 0x0035, 0x002F, 0xC008,
                 0xC012, 0x000A]
SAFARI_EXTS = [0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005, 0x000D, 0x0012,
               0x0033, 0x002D, 0x002B, 0x001B]


def assert_safari(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} 套件 21 项（GREASE + 20 且 1.3 三件 1302 在前）",
          len(suites) == 21 and is_grease(suites[0]) and suites[1:] == SAFARI_SUITES,
          f"got={[hex(s) for s in suites]}")
    check(f"{tag} supported_groups={[hex(g) for g in groups]}",
          len(groups) == 6 and groups[1:] == [0x11EC, 0x001D, 0x0017, 0x0018, 0x0019]
          and is_grease(groups[0]), f"got={[hex(g) for g in groups]}")
    got = [("grease" if is_grease(g) else g, n) for g, n in shares]
    check(f"{tag} key_share={got}（无 P-256 份额）",
          got == [("grease", 1), (0x11EC, 1216), (0x001D, 32)], f"got={got}")
    ks = [ln for t, ln in exts if t == 0x0033]
    check(f"{tag} key_share 扩展体 1263 字节 {ks}", ks == [1263], f"got={ks}")
    types = [t for t, _ in exts]
    check(f"{tag} 扩展 15 项、顺序固定、中间不打乱",
          len(types) == 15 and is_grease(types[0]) and is_grease(types[-1])
          and types[1:-1] == SAFARI_EXTS, f"got={[hex(t) for t in types]}")
    check(f"{tag} 无假 ECH / 无 ALPS / 无 0xca34",
          not [t for t in types if t in (0xFE0D, 0x44CD, 0xCA34)],
          f"got={[hex(t) for t in types]}")
    sig = [ln for t, ln in exts if t == 0x000D]
    check(f"{tag} signature_algorithms 22 字节（10 项含连续两个 0805）{sig}", sig == [22])
    ver = [ln for t, ln in exts if t == 0x002B]
    check(f"{tag} supported_versions 7 字节 {ver}", ver == [7])


EDGE_SUITES = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
               0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
EDGE_EXTS = [0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005, 0x000D,
             0x0012, 0x0033, 0x002D, 0x002B, 0x001B]


def assert_edge(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} 套件 16 项（GREASE + 15）",
          len(suites) == 16 and is_grease(suites[0]) and suites[1:] == EDGE_SUITES,
          f"got={[hex(s) for s in suites]}")
    check(f"{tag} supported_groups 无 11ec 混合组 {[hex(g) for g in groups]}",
          len(groups) == 4 and groups[1:] == [0x001D, 0x0017, 0x0018] and is_grease(groups[0]),
          f"got={[hex(g) for g in groups]}")
    got = [("grease" if is_grease(g) else g, n) for g, n in shares]
    check(f"{tag} key_share={got}", got == [("grease", 1), (0x001D, 32)], f"got={got}")
    ks = [ln for t, ln in exts if t == 0x0033]
    check(f"{tag} key_share 扩展体 43 字节 {ks}", ks == [43], f"got={ks}")
    types = [t for t, _ in exts]
    check(f"{tag} 扩展 17 项、顺序固定、中间不打乱",
          len(types) == 17 and is_grease(types[0]) and is_grease(types[-2])
          and types[1:-2] == EDGE_EXTS and types[-1] == 0x0015,
          f"got={[hex(t) for t in types]}")
    pad = [ln for t, ln in exts if t == 0x0015]
    check(f"{tag} 尾部 padding 固定 209 字节 {pad}", pad == [209], f"got={pad}")
    ver = [ln for t, ln in exts if t == 0x002B]
    check(f"{tag} supported_versions 11 字节（GREASE+0304 0303 0302 0301）{ver}",
          ver == [11], f"got={ver}")
    check(f"{tag} 无假 ECH / 无 ALPS / 无 0xca34",
          not [t for t in types if t in (0xFE0D, 0x44CD, 0xCA34)],
          f"got={[hex(t) for t in types]}")


QQ_EXTS = EDGE_EXTS[:14] + [0x4469]


def assert_qq(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} 套件 16 项（GREASE + 15，与 edge 同表）",
          len(suites) == 16 and is_grease(suites[0]) and suites[1:] == EDGE_SUITES,
          f"got={[hex(s) for s in suites]}")
    check(f"{tag} supported_groups 无 11ec {[hex(g) for g in groups]}",
          len(groups) == 4 and groups[1:] == [0x001D, 0x0017, 0x0018] and is_grease(groups[0]),
          f"got={[hex(g) for g in groups]}")
    got = [("grease" if is_grease(g) else g, n) for g, n in shares]
    check(f"{tag} key_share={got}", got == [("grease", 1), (0x001D, 32)], f"got={got}")
    types = [t for t, _ in exts]
    check(f"{tag} 扩展 18 项：edge 骨架多一个 0x4469 ALPS",
          len(types) == 18 and is_grease(types[0]) and is_grease(types[-2])
          and types[1:-2] == QQ_EXTS and types[-1] == 0x0015,
          f"got={[hex(t) for t in types]}")
    alps = [ln for t, ln in exts if t == 0x4469]
    check(f"{tag} ALPS(0x4469) 5 字节（内容 0003026832，与 Chrome 的 0x44cd 同形不同 id）",
          alps == [5], f"got={alps}")
    pad = [ln for t, ln in exts if t == 0x0015]
    check(f"{tag} 尾部 padding 固定 200 字节（edge 是 209）{pad}", pad == [200], f"got={pad}")


IOS_SUITES = [0x1301, 0x1302, 0x1303, 0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8,
              0xC024, 0xC023, 0xC00A, 0xC009, 0xC028, 0xC027, 0xC014, 0xC013, 0x009D,
              0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0xC008, 0xC012, 0x000A]
IOS_EXTS = [0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005, 0x000D, 0x0012,
            0x0033, 0x002D, 0x002B]


def assert_ios(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} 套件 27 项（GREASE + 26）",
          len(suites) == 27 and is_grease(suites[0]) and suites[1:] == IOS_SUITES,
          f"got={[hex(s) for s in suites]}")
    check(f"{tag} supported_groups 5 项（GREASE + 1d/17/18/19，无 11ec）{len(groups)}",
          len(groups) == 5 and groups[1:] == [0x001D, 0x0017, 0x0018, 0x0019]
          and is_grease(groups[0]), f"got={[hex(g) for g in groups]}")
    got = [("grease" if is_grease(g) else g, n) for g, n in shares]
    check(f"{tag} key_share={got}", got == [("grease", 1), (0x001D, 32)], f"got={got}")
    types = [t for t, _ in exts]
    check(f"{tag} 扩展 15 项、顺序固定",
          len(types) == 15 and is_grease(types[0]) and is_grease(types[-2])
          and types[1:-2] == IOS_EXTS and types[-1] == 0x0015,
          f"got={[hex(t) for t in types]}")
    check(f"{tag} 没有 0x23 / 0x1b / ALPS / 假 ECH",
          not [t for t in types if t in (0x0023, 0x001B, 0x44CD, 0x4469, 0xFE0D, 0xCA34)],
          f"got={[hex(t) for t in types]}")
    sig = [ln for t, ln in exts if t == 0x000D]
    check(f"{tag} signature_algorithms 24 字节（11 项）{sig}", sig == [24], f"got={sig}")
    pad = [ln for t, ln in exts if t == 0x0015]
    check(f"{tag} 尾部 padding 固定 190 字节（edge 209 / qq 200）{pad}", pad == [190],
          f"got={pad}")


GOLANG_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013,
                 0xC00A, 0xC014, 0x1301, 0x1302, 0x1303]
GOLANG_EXTS = [0x0000, 0x000B, 0xFF01, 0x0017, 0x0012, 0x0005, 0x000A, 0x000D, 0x0032,
               0x0010, 0x002B, 0x0033]


def assert_golang(tag, parsed):
    suites, groups, shares, exts = parsed
    check(f"{tag} 套件 13 项、无 GREASE、TLS1.3 三件排最后",
          suites == GOLANG_SUITES, f"got={[hex(s) for s in suites]}")
    check(f"{tag} supported_groups 7 项三个混合组齐全",
          groups == [0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017, 0x0018, 0x0019],
          f"got={[hex(g) for g in groups]}")
    check(f"{tag} key_share 两段 {[(hex(g), n) for g, n in shares]}",
          shares == [(0x11EC, 1216), (0x001D, 32)], f"got={shares}")
    types = [t for t, _ in exts]
    check(f"{tag} 扩展 12 项、顺序按 Go 源码", types == GOLANG_EXTS,
          f"got={[hex(t) for t in types]}")
    check(f"{tag} 完全没有 GREASE", not [t for t in types if is_grease(t)],
          f"got={[hex(t) for t in types]}")
    sig_cert = [ln for t, ln in exts if t == 0x0032]
    check(f"{tag} signature_algorithms_cert 32 字节 {sig_cert}", sig_cert == [32],
          f"got={sig_cert}")
    check(f"{tag} 没有 padding", not [t for t in types if t == 0x0015])


def main():
    if not os.path.exists(RXRAY):
        print(f"  FAIL 找不到 rxray 二进制: {RXRAY}")
        return 1

    print("[默认 tlsSettings]")
    p = capture_hello("默认", {"serverName": "example.com"})
    if p:
        assert_chrome("默认", p)

    print("[pinnedPeerCertSha256]")
    p = capture_hello("pin", {"serverName": "example.com",
                              "pinnedPeerCertSha256":
                              "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"})
    if p:
        assert_chrome("pin", p)

    print("[fingerprint=chrome]")
    p = capture_hello("chrome", {"serverName": "example.com", "fingerprint": "chrome"})
    if p:
        assert_chrome("chrome", p)

    print("[fingerprint=firefox]")
    p = capture_hello("firefox", {"serverName": "example.com", "fingerprint": "firefox"})
    if p:
        assert_firefox("firefox", p)

    print("[fingerprint=safari]")
    p = capture_hello("safari", {"serverName": "example.com", "fingerprint": "safari"})
    if p:
        assert_safari("safari", p)

    print("[fingerprint=edge]")
    p = capture_hello("edge", {"serverName": "example.com", "fingerprint": "edge"})
    if p:
        assert_edge("edge", p)

    print("[fingerprint=qq]")
    p = capture_hello("qq", {"serverName": "example.com", "fingerprint": "qq"})
    if p:
        assert_qq("qq", p)

    print("[fingerprint=ios]")
    p = capture_hello("ios", {"serverName": "example.com", "fingerprint": "ios"})
    if p:
        assert_ios("ios", p)

    print("[fingerprint=hellogolang]")
    p = capture_hello("hellogolang", {"serverName": "example.com", "fingerprint": "hellogolang"})
    if p:
        assert_golang("hellogolang", p)

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
