#!/usr/bin/env python3
"""26.12.22 起 Vision（`flow: xtls-rprx-vision`）承载 UDP 的对拍。

官方源码行为：
- `proxy/vless/outbound:334` 的 `singleXUDP` 把 Vision 纳入「走载波」判定，只要目标
  端口不是 53/443，UDP 请求就改写成 `v1.mux.cool` 的 xudp 子流，回包正常。
- `proxy/vless/outbound:186-188`：`!native && UDP && Port == 443 && Flow == XRV` 时走
  `proxy.DropUDP`——不拨号，排空入站数据报后打
  `failed to process outbound traffic > proxy/vless/outbound: XTLS rejected UDP/443 traffic`。
- 载波下行是 `XtlsPadding` 块流：先 2 字节 VLESS 响应头，再是带 uuid 的填充块，
  客户端必须「先剥 2 字节、再解填充」，否则 uuid 会被当成 ack 消化。

四组盘点：
A rxray 服务端 + rxray 客户端
B 官方服务端 + rxray 客户端（验证官方真实 `XtlsPadding` 下行能剥干净）
C rxray 服务端 + 官方客户端
D udp/443：rxray 客户端拒绝该行且不 `dialing TCP`；官方客户端同文案，rxray 服务端不收到请求

# E2E_PORTS: 12490-12499
"""
import hashlib
import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
CERT = os.path.join(ROOT, "ossl", "c.pem")
KEY = os.path.join(ROOT, "ossl", "k.pem")
UU = "11111111-1111-1111-1111-111111111111"

ok = 0
fail = 0
procs = []

from _local_ip import local_ip

IP = local_ip()


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def pin():
    der = ssl.PEM_cert_to_DER_cert(open(CERT).read())
    return hashlib.sha256(der).hexdigest()


PIN = pin()


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    s.settimeout(0.2)

    def loop():
        while True:
            try:
                d, a = s.recvfrom(4096)
            except OSError:
                if getattr(s, "_stop", False):
                    break
                continue
            s.sendto(b"echo:" + d, a)

    import threading

    threading.Thread(target=loop, daemon=True).start()
    return s


def srv_cfg(port):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "vin", "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UU, "flow": "xtls-rprx-vision"}], "decryption": "none"},
            "streamSettings": {"security": "tls", "tlsSettings": {"certificates": [
                {"certificateFile": CERT, "keyFile": KEY}]}},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def cli_cfg(port, sport):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [{"tag": "sin", "listen": "127.0.0.1", "port": sport,
                      "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [{
            "tag": "v", "protocol": "vless",
            "settings": {"address": "127.0.0.1", "port": port, "id": UU,
                         "encryption": "none", "flow": "xtls-rprx-vision"},
            "streamSettings": {"security": "tls", "tlsSettings": {
                "serverName": "localhost", "pinnedPeerCertSha256": PIN}},
        }],
    }


def start(binary, cfg):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    logf = f.name + ".log"
    p = subprocess.Popen([binary, "run", "-c", f.name],
                         stdout=open(logf, "w"), stderr=subprocess.STDOUT,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    procs.append(p)
    return logf


def read(path):
    try:
        return open(path, errors="replace").read()
    except OSError:
        return ""


def wait_log(path, needle, timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        if needle in read(path):
            return True
        time.sleep(0.1)
    return False


def udp_exchange(socks_port, dest_port, timeout=3.0, hold=0.0):
    t = socket.create_connection(("127.0.0.1", socks_port), timeout=6)
    try:
        t.sendall(b"\x05\x01\x00")
        if t.recv(2) != b"\x05\x00":
            return None
        t.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + b"\x00\x00")
        rep = t.recv(10)
        if len(rep) < 10:
            return None
        rport = struct.unpack(">H", rep[8:10])[0]
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton(IP) + struct.pack(">H", dest_port) + b"hello"
        u.sendto(pkt, ("127.0.0.1", rport))
        try:
            rsp, _ = u.recvfrom(2048)
        except OSError:
            rsp = None
            if hold:
                time.sleep(hold)
        u.close()
        return rsp
    finally:
        t.close()


def run_pair(srv_bin, cli_bin, srv_port, socks_port, tag, srv_needles, cli_needles):
    slog = start(srv_bin, srv_cfg(srv_port))
    clog = start(cli_bin, cli_cfg(srv_port, socks_port))
    time.sleep(1.6)
    rsp = udp_exchange(socks_port, ECHO)
    check(f"{tag} UDP 回包", rsp is not None and rsp.endswith(b"echo:hello"), repr(rsp))
    check(f"{tag} 服务端收到载波请求", wait_log(slog, "received request for tcp:v1.mux.cool:0"),
          read(slog)[-300:])
    check(f"{tag} 服务端收到 xudp 子流", wait_log(slog, f"received request for udp:{IP}:{ECHO}"),
          read(slog)[-300:])
    check(f"{tag} 客户端 tunneling 文案", wait_log(clog, f"tunneling request to udp:{IP}:{ECHO}"),
          read(clog)[-300:])
    for needle in srv_needles + cli_needles:
        check(f"{tag} 含 {needle}", wait_log(clog if needle[0] == "c" else slog, needle[1:]))
    return slog, clog


ECHO = 12489


def main():
    udp_echo(ECHO)

    # A：本仓两端
    run_pair(RXRAY, RXRAY, 12490, 12491, "rxray-rxray", [], [])
    # B：官方服务端 + 本仓客户端（官方下行真带 XtlsPadding）
    run_pair(OFFICIAL, RXRAY, 12492, 12493, "official-rxray", [], [])
    # C：本仓服务端 + 官方客户端
    slog_c, clog_c = run_pair(RXRAY, OFFICIAL, 12494, 12495, "rxray-official", [], [])

    # D1：本仓客户端对 udp/443 的拒绝
    clog_d = start(RXRAY, cli_cfg(12494, 12496))
    time.sleep(1.6)
    rsp = udp_exchange(12496, 443, timeout=2.0, hold=1.5)
    check("rxray 客户端 udp/443 无回包", rsp is None, repr(rsp))
    check("rxray 客户端拒绝文案",
          wait_log(clog_d, "failed to process outbound traffic > proxy/vless/outbound: XTLS rejected UDP/443 traffic"),
          read(clog_d)[-400:])
    # 官方这一支根本不建连：既没有 `dialing TCP`，也没有 `tunneling request`。
    stray = [l for l in read(clog_d).splitlines() if ":443" in l and ("dialing" in l or "tunneling" in l)]
    check("rxray 客户端没有为 443 拨号", not stray, str(stray))

    # D2：官方客户端对 udp/443 的拒绝，本仓服务端不应收到请求
    clog_o = start(OFFICIAL, cli_cfg(12494, 12497))
    time.sleep(1.6)
    rsp = udp_exchange(12497, 443, timeout=2.0, hold=1.5)
    check("official 客户端 udp/443 无回包", rsp is None, repr(rsp))
    check("official 客户端拒绝文案",
          wait_log(clog_o, "failed to process outbound traffic > proxy/vless/outbound: XTLS rejected UDP/443 traffic"),
          read(clog_o)[-400:])
    check("rxray 服务端没有收到 443 请求",
          f"received request for udp:{IP}:443" not in read(slog_c), read(slog_c)[-300:])

    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


try:
    main()
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
