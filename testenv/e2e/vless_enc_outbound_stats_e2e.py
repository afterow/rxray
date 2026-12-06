#!/usr/bin/env python3
"""VLESS Encryption 出站的流量统计口径：官方 26.11.9 与 rxray 对拍。

VLESS Encryption（`mlkem768x25519plus.*`）把记录层放在后台 pump 里跑，
对外只暴露一条明文 duplex。官方统计挂在 dispatcher 的 `getLink` 上（transport
层），所以握手（ML-KEM 768 的公钥/密文，级别 4KB）与每条记录的 `5 字节头 +
16 字节 tag` 都会计入 uplink/downlink；rxray 早先按明文 payload + 26 字节请求头
记账，一条 5 字节回环只记到 31/7，而服务端实际看到 3KB 级。

判据同样是「客户端出站计数 == 服务端入站计数」的守恒关系：rxray 侧的
出站计量必须发生在 encrypt 之后的 transport 上，否则两侧对不上。

注意两边的绝对值不必相等（密钥参数、padding 分布不同），只要求各自守恒。
"""
import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.path.join(TESTENV, "bin", "xray")
RXRAY = os.path.join(ROOT, "target", "debug", "rxray")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PAYLOAD = b"hello"


def echo():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    port = s.getsockname()[1]

    def h(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=h, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


STATS = {
    "stats": {},
    "api": {"tag": "api", "services": ["StatsService"]},
    "policy": {
        "system": {
            "statsInboundUplink": True,
            "statsInboundDownlink": True,
            "statsOutboundUplink": True,
            "statsOutboundDownlink": True,
        }
    },
}


def server_cfg(tport, aport, dec):
    c = dict(STATS)
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
        {"tag": "api", "listen": "127.0.0.1", "port": aport,
         "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
        {"tag": "p-in", "listen": "127.0.0.1", "port": tport, "protocol": "vless",
         "settings": {"clients": [{"id": UUID}], "decryption": dec}},
    ]
    c["outbounds"] = [
        {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
        {"tag": "api", "protocol": "blackhole"},
    ]
    c["routing"] = {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    return c


def client_cfg(sport, tport, aport, enc):
    c = dict(STATS)
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
        {"tag": "api", "listen": "127.0.0.1", "port": aport,
         "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
        {"tag": "socks-in", "listen": "127.0.0.1", "port": sport,
         "protocol": "socks", "settings": {"auth": "noauth"}},
    ]
    c["outbounds"] = [
        {"tag": "proxy", "protocol": "vless",
         "settings": {"vnext": [{"address": "127.0.0.1", "port": tport,
                                 "users": [{"id": UUID, "encryption": enc}]}]}},
        {"tag": "api", "protocol": "blackhole"},
    ]
    c["routing"] = {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    return c


def start(b, conf):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(conf, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen([b, "run", "-c", f.name], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env)
    p.cfg = f.name
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    try:
        os.unlink(p.cfg)
    except OSError:
        pass


def wait_port(port, t=15):
    end = time.time() + t
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def statsq(b, aport, pat=""):
    out = subprocess.run([b, "api", "statsquery", f"--server=127.0.0.1:{aport}",
                          f"-pattern={pat}"], capture_output=True, text=True, timeout=25)
    t = out.stdout.strip()
    if not t:
        return {}
    try:
        d = json.loads(t)
    except json.JSONDecodeError:
        return {}
    return {r["name"]: r.get("value", 0) for r in d.get("stat") or []}


def roundtrip(sport, dport):
    s = socket.create_connection(("127.0.0.1", sport), timeout=8)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dport))
    rep = s.recv(10)
    assert len(rep) >= 2 and rep[1] == 0, rep
    s.sendall(PAYLOAD)
    buf = b""
    end = time.time() + 8
    while len(buf) < len(PAYLOAD) and time.time() < end:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    s.close()
    return buf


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


def pair(label, client_bin, ports, dec, enc, echo_port, strict=True):
    tport, saport, sport, caport = ports
    sp = start(OFFICIAL, server_cfg(tport, saport, dec))
    cp = start(client_bin, client_cfg(sport, tport, caport, enc))
    try:
        wait_port(tport)
        wait_port(sport)
        got = roundtrip(sport, echo_port)
        time.sleep(1.0)
        out = statsq(client_bin, caport, "outbound>>>proxy")
        srv = statsq(OFFICIAL, saport, "inbound>>>p-in")
        up = out.get("outbound>>>proxy>>>traffic>>>uplink", -1)
        dn = out.get("outbound>>>proxy>>>traffic>>>downlink", -1)
        sup = srv.get("inbound>>>p-in>>>traffic>>>uplink", -1)
        sdn = srv.get("inbound>>>p-in>>>traffic>>>downlink", -1)
        print(f"    {label}: out={up}/{dn} server_in={sup}/{sdn}")
        check(f"{label} 回显 payload 正确", got.endswith(PAYLOAD), f"got={got[:16]!r}")
        if strict:
            # 握手就有几 KB，payload 层的 31 字节说明没算到 transport 上。
            check(
                f"{label} 出站 uplink 含 ML-KEM 握手（> 1000）",
                up > 1000,
                f"got={up}",
            )
            check(
                f"{label} 出站 uplink 与服务端入站守恒",
                up == sup and up > 0,
                f"out={up} server_in={sup}",
            )
            check(
                f"{label} 出站 downlink 与服务端入站守恒",
                dn == sdn and dn > 0,
                f"out={dn} server_in={sdn}",
            )
    finally:
        stop(cp)
        stop(sp)


def main():
    print("VLESS Encryption 出站统计（服务端统一官方 26.11.9）")
    text = subprocess.check_output([OFFICIAL, "vlessenc"],
                                   env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}).decode()
    decs = re.findall(r'"decryption":\s*"([^"]+)"', text)
    encs = re.findall(r'"encryption":\s*"([^"]+)"', text)
    dec, enc = decs[-1], encs[-1]
    ep = echo()
    pair("官方", OFFICIAL, (12370, 12371, 12372, 12373), dec, enc, ep, strict=False)
    pair("rxray", RXRAY, (12374, 12375, 12376, 12377), dec, enc, ep, strict=True)
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())