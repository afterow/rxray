#!/usr/bin/env python3
"""批次 451 e2e：observatory 对代理出站（vless/vmess/ss）的 dead 行逐字对齐。

三个代理出站都指向一个没人监听的端口，probeURL 也指向不可达的 127.0.0.1:1。
官方文案以 `proxy/vless/outbound:` / `proxy/vmess/outbound:` / `proxy/shadowsocks:` 的
`failed to find an available destination` 链出现；本脚本对官方与 rxray 各跑一遍并整行比对。
"""
import os, concurrent.futures

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import json
import os
import socket
import subprocess
import tempfile
import time

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET") or os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

ok = 0
fail = 0
FAILS = []


def check(label, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        FAILS.append(f"{label}: {detail}")
        print(f"FAIL {label}: {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def outbound(kind, port):
    if kind == "vless":
        return {"protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": port,
             "users": [{"id": UUID, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp"}}
    if kind == "vmess":
        return {"protocol": "vmess", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": port,
             "users": [{"id": UUID, "security": "auto"}]}]},
            "streamSettings": {"network": "tcp"}}
    if kind == "masque":
        return {"protocol": "masque",
                "settings": {"address": "127.0.0.1", "port": port, "host": "localhost",
                             "path": "/.well-known/masque/ip/*/*/"},
                "streamSettings": {"network": "masque", "security": "tls",
                                   "tlsSettings": {"alpn": ["h2"]},
                                   "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": "p1"}}}
    if kind == "wireguard":
        return {"protocol": "wireguard",
                "settings": {"secretKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                             "address": ["10.7.0.1/32"],
                             "peers": [{"publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                                        "endpoint": f"127.0.0.1:{port}"}]}}
    if kind == "hysteria_badauth":
        # 客户端 auth 与服务端（hysecret）不一致：官方立刻回 `auth failed code 404`，不是超时。
        return {"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port},
                "streamSettings": {"network": "hysteria", "security": "tls",
                                   "tlsSettings": {"serverName": "localhost",
                                                   "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                                   "hysteriaSettings": {"version": 2, "auth": "badauth"}}}
    if kind == "hysteria_expired":
        # 证书已过期（2020-2021），名字对得上：官方报 expired 文案，时间戳每次不同。
        return {"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port},
                "streamSettings": {"network": "hysteria", "security": "tls",
                                   "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                                   "hysteriaSettings": {"version": 2, "auth": "hysecret"}}}
    if kind == "hysteria_badsni":
        # auth 正确、pcs 为空、serverName 与证书 SAN 不一致：官方报 x509 名字不匹配。
        return {"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port},
                "streamSettings": {"network": "hysteria", "security": "tls",
                                   "tlsSettings": {"serverName": "wronghost", "alpn": ["h3"]},
                                   "hysteriaSettings": {"version": 2, "auth": "hysecret"}}}
    if kind == "hysteria_badpin":
        # auth 正确、pinnedPeerCertSha256 写错：官方回 INTERNAL_ERROR (local) 的 TLS 文案。
        return {"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port},
                "streamSettings": {"network": "hysteria", "security": "tls",
                                   "tlsSettings": {"serverName": "localhost",
                                                   "pinnedPeerCertSha256": "00" * 32, "alpn": ["h3"]},
                                   "hysteriaSettings": {"version": 2, "auth": "hysecret"}}}
    if kind == "hysteria":
        return {"protocol": "hysteria",
                "settings": {"version": 2, "address": "127.0.0.1", "port": port},
                "streamSettings": {"network": "hysteria", "security": "tls",
                                   "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                                   "hysteriaSettings": {"version": 2, "auth": "x"}}}
    if kind == "trojan":
        return {"protocol": "trojan", "settings": {"servers": [
            {"address": "127.0.0.1", "port": port, "password": "pw"}]},
            "streamSettings": {"network": "tcp"}}
    return {"protocol": "shadowsocks", "settings": {"servers": [
        {"address": "127.0.0.1", "port": port, "method": "aes-128-gcm", "password": "pw"}]}}


def run(binary, kind, port):
    # dead 行出现即 break，所以这个上限只在「真的没出现」时才耗满。并行时 2 核抢 CPU，
    # 首次探测可能被推迟到 5s 之后，把窗口放到 20s（run 48472104698 的 `off=1 rx=0`）。
    wait = 20 if kind in ("hysteria", "wireguard") else 15
    d = tempfile.mkdtemp()
    log = os.path.join(d, "e.log")
    cfg = {
        "log": {"loglevel": "info", "access": "none", "error": log},
        "observatory": {"subjectSelector": ["p1"], "probeURL": "http://127.0.0.1:1/",
                        "probeInterval": "2s"},
        "inbounds": [{"protocol": "socks", "port": free_port(), "listen": "127.0.0.1"}],
        "outbounds": [dict(outbound(kind, port), tag="p1")],
    }
    f = os.path.join(d, "c.json")
    open(f, "w").write(json.dumps(cfg))
    p = subprocess.Popen([binary, "run", "-c", f], env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # dead 行一旦落盘即可收工，用轮询替代死等固定窗口（上限仍是 wait，语义不变）。
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(0.1)
        try:
            with open(log) as _lf:
                if " is dead" in _lf.read():
                    break
        except OSError:
            continue
    p.terminate()
    try:
        p.wait(6)
    except subprocess.TimeoutExpired:
        p.kill()
    lines = []
    for l in open(log).read().splitlines():
        if "app/observatory:" in l:
            lines.append(l[l.index("app/observatory:"):])
    return lines


def make_expired_cert(d):
    """生成一张 2020-01-01 ~ 2021-01-01 的自签 localhost 证书，返回 (crt, key)。"""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2020, 1, 1))
            .not_valid_after(datetime.datetime(2021, 1, 1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    crt = os.path.join(d, "e.crt")
    kp = os.path.join(d, "e.key")
    open(crt, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return crt, kp


def start_hysteria_server(port, cert=None, key=None):
    """官方 hysteria 入站（auth=hysecret），给 bad-auth 用例当服务端。"""
    d = tempfile.mkdtemp()
    cfg = {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [{"tag": "hy-in", "protocol": "hysteria", "listen": "127.0.0.1", "port": port,
                      "settings": {"version": 2, "clients": [{"auth": "hysecret", "email": "u1"}]},
                      "streamSettings": {"network": "hysteria", "security": "tls",
                                         "tlsSettings": {"certificates": [{"certificateFile": cert or CERT,
                                                                           "keyFile": key or KEY}]},
                                         "hysteriaSettings": {"version": 2, "auth": "hysecret"}}}],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }
    f = os.path.join(d, "s.json")
    open(f, "w").write(json.dumps(cfg))
    p = subprocess.Popen([OFFICIAL, "run", "-c", f], env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    return p


def time_to_dead(binary, kind, port):
    """从进程启动到第一条 dead 行落盘的耗时（官方 wireguard 要等满 HTTP 客户端 5s）。"""
    d = tempfile.mkdtemp()
    log = os.path.join(d, "e.log")
    cfg = {
        "log": {"loglevel": "info", "access": "none", "error": log},
        "observatory": {"subjectSelector": ["p1"], "probeURL": "http://127.0.0.1:1/",
                        "probeInterval": "2s"},
        "inbounds": [{"protocol": "socks", "port": free_port(), "listen": "127.0.0.1"}],
        "outbounds": [dict(outbound(kind, port), tag="p1")],
    }
    f = os.path.join(d, "c.json")
    open(f, "w").write(json.dumps(cfg))
    t0 = time.time()
    p = subprocess.Popen([binary, "run", "-c", f], env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elapsed = None
    try:
        while time.time() - t0 < 12:
            if os.path.exists(log) and " is dead" in open(log).read():
                elapsed = time.time() - t0
                break
            time.sleep(0.1)
    finally:
        p.terminate()
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    return elapsed


def main():
    for kind, pkg in (("vless", "proxy/vless/outbound"), ("vmess", "proxy/vmess/outbound"),
                      ("trojan", "proxy/trojan"), ("ss", "proxy/shadowsocks"),
                      ("masque", "proxy/masque"), ("wireguard", "proxy/wireguard"),
                      ("hysteria", "proxy/hysteria"), ("hysteria_badauth", "proxy/hysteria"),
                      ("hysteria_badpin", "proxy/hysteria"), ("hysteria_badsni", "proxy/hysteria"),
                      ("hysteria_expired", "proxy/hysteria")):
        port = free_port()
        hy = None
        if kind in ("hysteria_badauth", "hysteria_badpin", "hysteria_badsni", "hysteria_expired"):
            if kind == "hysteria_expired":
                ec, ek = make_expired_cert(tempfile.mkdtemp())
                hy = start_hysteria_server(port, ec, ek)
            else:
                hy = start_hysteria_server(port)
        # 两侧使用独立配置、日志和入站端口，死等窗口可并行；同一被测服务端只增加
        # 一次并发探测，不改变任何时间窗口或断言。
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            off_future = pool.submit(run, OFFICIAL, kind, port)
            rx_future = pool.submit(run, RXRAY, kind, port)
            off = off_future.result()
            rx = rx_future.result()
        odead = [l for l in off if " is dead" in l]
        rdead = [l for l in rx if " is dead" in l]
        check(f"{kind} 双端 dead 行", bool(odead) and bool(rdead), f"off={len(odead)} rx={len(rdead)}")
        if odead and rdead:
            import re as _re

            def norm(x):
                # 过期文案里的 current time 每次不同，抹掉时间戳。
                x = _re.sub(r"current time \S+ is (after|before) \S+", r"current time <t> is \1 <cert>", x)
                # Go 的 `net/http` 在这条链上是竞态：请求一个字节都没写出去时报裸的
                # `io: read/write on closed pipe`（写失败路径），请求写出去之后才断则多一层
                # `net/http: HTTP/1.x transport connection broken: `（readLoop 的包装）。
                # 同一台机器上官方自己两种都出现过（本地 hysteria/ss 裸，CI 的 masque 带前缀），
                # 故比对时把这层抹掉，只校验其余部分逐字一致。
                return x.replace("net/http: HTTP/1.x transport connection broken: ", "")

            check(f"{kind} 整行逐字一致", norm(odead[-1]) == norm(rdead[-1]),
                  f"\noff={odead[-1][:400]}\nrx ={rdead[-1][:400]}")
            # hysteria 的 dead 是 HTTP 客户端 5s 超时（官方同样没有 outbound 包名前缀）。
            if kind in ("hysteria", "wireguard"):
                check(f"{kind} 超时文案", "context deadline exceeded (Client.Timeout exceeded while awaiting headers)" in rdead[-1])
            elif kind == "hysteria_badsni":
                check("hysteria_badsni x509 文案",
                      "INTERNAL_ERROR (local): tls: failed to verify certificate: x509: certificate is valid for localhost, not wronghost" in rdead[-1],
                      rdead[-1][:300])
            elif kind == "hysteria_badpin":
                check("hysteria_badpin TLS 文案",
                      "INTERNAL_ERROR (local): transport/internet/tls: peer cert is unrecognized (against pinnedPeerCertSha256)" in rdead[-1],
                      rdead[-1][:300])
            elif kind == "hysteria_badauth":
                check("hysteria_badauth 非超时文案",
                      "failed to find an available destination > transport/internet/hysteria: auth failed code 404" in rdead[-1],
                      rdead[-1][:300])
            else:
                check(f"{kind} 包名", f"> {pkg}: " in rdead[-1], rdead[-1][:300])
        if hy is not None:
            hy.terminate()
            hy.wait()
        check(f"{kind} 无误判 alive", not any(" is alive" in l for l in rx))
        if kind == "wireguard":
            # 批次 457：官方等满 5s 才判 dead；rxray 也要占满这个等待窗口。
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                off_elapsed = pool.submit(time_to_dead, OFFICIAL, kind, port)
                rx_elapsed = pool.submit(time_to_dead, RXRAY, kind, port)
                oel = off_elapsed.result()
                rel = rx_elapsed.result()
            check("wireguard 官方 dead 耗时约 5s", oel is not None and 4.5 <= oel <= 7.5, str(oel))
            check("wireguard rxray dead 耗时约 5s", rel is not None and 4.5 <= rel <= 7.5, str(rel))
    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
