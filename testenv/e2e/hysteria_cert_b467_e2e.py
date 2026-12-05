#!/usr/bin/env python3
"""批次 b467 ④⑤ hysteria 证书场景实跑取证 + 断言（主仓交付，自包含）。

两个场景，每个场景都「官方 oracle 先跑取整行原文，再跑 rxray 同场景对照」：

  ④ notBefore 在未来（证书未生效）
     复刻 b461 `observatory_proxy_dead_e2e.make_expired_cert` 的 EC 自签 localhost 证书，
     仅把 notBefore 从 2020 挪到 now+1d（notAfter=now+30d）。客户端不 pin、走默认系统根，
     官方期望整行（2026-12-04 实测，外层时间戳/sid/内嵌 current time 每轮变化）：
       <ts> [Info] [<sid>] app/proxyman/outbound: app/proxyman/outbound: failed to process
       outbound traffic > proxy/hysteria: failed to find an available destination >
       INTERNAL_ERROR (local): tls: failed to verify certificate: x509: certificate has
       expired or is not yet valid: current time <RFC3339 本地> is before <RFC3339 UTC>

  ⑤ 未知 CA
     自签 CA-A 签发 localhost 叶证书（有效期正常），客户端通过 SSL_CERT_FILE 只信任
     另一张 CA-B（即不信任服务端 CA-A）。官方期望整行：
       <ts> [Info] [<sid>] app/proxyman/outbound: app/proxyman/outbound: failed to process
       outbound traffic > proxy/hysteria: failed to find an available destination >
       INTERNAL_ERROR (local): tls: failed to verify certificate: x509: certificate signed
       by unknown authority

门禁：
  - 官方轮整行必须匹配下方 ORACLE_* 正则模板（禁止只断言关键词包含）；
  - rxray 轮取同场景整行，去外层时间戳/sid/内嵌 current time 后与官方归一化逐字比对；
  - 若 rxray 文案不一致，脚本 FAIL 并原样打印两行，**不擅自改 src**；
  - 触发证据：客户端日志必须有 socks TCP Connect request 与 dialing to udp，
    证明 QUIC/TLS 握手确实发起（避免「没跑通所以没报错」的假绿）。

约束：
  - 端口只用 24650-24799，动态 bind 探测空闲，不硬编码；
  - 官方 oracle 固定 testenv/bin/xray；rxray 用 RXRAY_BIN 覆盖（默认 target/release/rxray，
    实跑时建议指向 release 二进制的独立副本，避免构建中途被替换）；
  - 绝不 cargo build；进程用完 terminate/kill 干净。
"""
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
_release = os.path.join(ROOT, "..", "target", "release", "rxray")
_debug = os.path.join(ROOT, "..", "target", "debug", "rxray")
RXRAY = os.environ.get("RXRAY_BIN") or (_release if os.path.exists(_release) else _debug)
ASSET = os.path.join(ROOT, "bin")

PORT_LO, PORT_HI = 24650, 24799
_used = set()

TS = re.compile(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+")
SID = re.compile(r"\[(\d+)\]")
NOW_EMBED = re.compile(r"current time \S+")

# 官方 oracle 整行模板（外层 ts/sid 与④内嵌 current time 用 \S+ 占位，其余逐字）。
ORACLE_PREFIX = (
    r"\S+ \S+ \[Info\] \[\d+\] app/proxyman/outbound: app/proxyman/outbound: "
    r"failed to process outbound traffic > proxy/hysteria: "
    r"failed to find an available destination > INTERNAL_ERROR \(local\): "
    r"tls: failed to verify certificate: "
)
ORACLE_4 = re.compile(
    "^" + ORACLE_PREFIX +
    r"x509: certificate has expired or is not yet valid: "
    r"current time \S+ is before \S+$"
)
ORACLE_5 = re.compile(
    "^" + ORACLE_PREFIX + r"x509: certificate signed by unknown authority$"
)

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


def alloc_port():
    """在 24650-24799 内动态 bind 探测空闲端口，不硬编码。"""
    for p in range(PORT_LO, PORT_HI + 1):
        if p in _used:
            continue
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            _used.add(p)
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError(f"{PORT_LO}-{PORT_HI} 无空闲端口")


def preflight():
    out = subprocess.run(["ss", "-ltun"], capture_output=True, text=True).stdout
    busy = []
    for ln in out.splitlines()[1:]:
        m = re.search(r":(\d+)\s", ln)
        if m and PORT_LO <= int(m.group(1)) <= PORT_HI:
            busy.append(m.group(1))
    if busy:
        print(f"  [预检] 段内已被占用端口（alloc 会自动跳过）: {sorted(set(busy))}")


# ---------------------------------------------------------------- 证书夹具（运行时生成）

def _ec_key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1())


def _write_pem(path, data):
    with open(path, "wb") as fh:
        fh.write(data)


def make_future_cert(d):
    """复刻 b461 make_expired_cert：EC 自签 CN=localhost/SAN=DNS:localhost，
    但 notBefore=now+1d（未来），notAfter=now+30d。返回 (crt, key, not_before_utc)。"""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    now = datetime.datetime.now(datetime.timezone.utc)
    nb = now + datetime.timedelta(days=1)
    na = nb + datetime.timedelta(days=30)
    key = _ec_key()
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj).issuer_name(subj)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(nb).not_valid_after(na)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    crt = os.path.join(d, "future.crt")
    kp = os.path.join(d, "future.key")
    _write_pem(crt, cert.public_bytes(serialization.Encoding.PEM))
    _write_pem(kp, key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return crt, kp, nb.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_unknown_ca_chain(d):
    """CA-A 自签并签发 localhost 叶证书（有效期正常）；另生成 CA-B 作为客户端唯一信任锚。
    返回 (leaf_crt, leaf_key, ca_b_pem)。"""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    import ipaddress
    now = datetime.datetime.now(datetime.timezone.utc)

    def make_ca(cn):
        key = _ec_key()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        return key, cert

    ca_a_key, ca_a_cert = make_ca("b467-ca-a")
    ca_b_key, ca_b_cert = make_ca("b467-ca-b")

    leaf_key = _ec_key()
    leaf_subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_subj).issuer_name(ca_a_cert.subject)
        .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_a_key, hashes.SHA256())
    )
    leaf_crt = os.path.join(d, "leaf.crt")
    leaf_key_p = os.path.join(d, "leaf.key")
    ca_b_pem = os.path.join(d, "ca-b.pem")
    _write_pem(leaf_crt, leaf.public_bytes(serialization.Encoding.PEM))
    _write_pem(leaf_key_p, leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    _write_pem(ca_b_pem, ca_b_cert.public_bytes(serialization.Encoding.PEM))
    return leaf_crt, leaf_key_p, ca_b_pem


# ---------------------------------------------------------------- 进程/链路

def wait_tcp(port, timeout=20):
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            c = socket.create_connection(("127.0.0.1", port), 0.4)
            c.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_udp(port, timeout=20):
    dl = time.time() + timeout
    while time.time() < dl:
        out = subprocess.run(["ss", "-lun"], capture_output=True, text=True).stdout
        if any(f":{port}" in ln for ln in out.splitlines()):
            return True
        time.sleep(0.3)
    return False


def tcp_echo(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except OSError:
            continue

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

        threading.Thread(target=h, args=(c,), daemon=True).start()
    s.close()


def socks_trigger(port, target_port, timeout=8):
    """发起一次 SOCKS5 CONNECT 到 target_port，触发 hysteria 懒拨号；不关心回包成败。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return "socks 握手被拒"
        req = b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big")
        s.sendall(req)
        rep = s.recv(10)
        return f"reply={rep.hex()}"
    finally:
        try:
            s.close()
        except OSError:
            pass


def server_cfg(hy_port, crt, key):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "inbounds": [{
            "tag": "hy-in", "protocol": "hysteria", "listen": "127.0.0.1", "port": hy_port,
            "settings": {"version": 2, "clients": [{"auth": "hysecret", "email": "u1"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": crt, "keyFile": key}]},
                "hysteriaSettings": {"version": 2, "auth": "hysecret"},
            },
        }],
        "outbounds": [{"protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }


def client_cfg(hy_port, socks_port):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": socks_port, "settings": {"udp": True}}],
        "outbounds": [{
            "tag": "hy-out", "protocol": "hysteria",
            "settings": {"version": 2, "address": "127.0.0.1", "port": hy_port},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                "hysteriaSettings": {"version": 2, "auth": "hysecret"},
            },
        }],
    }


def run_round(which, hy_port, socks_port, echo_port, crt, key, ca_file, trust_default_roots):
    """每轮独立：官方 hysteria 入站服务端 + 指定客户端（official/rxray）。"""
    bp = OFFICIAL if which == "official" else RXRAY
    d = tempfile.mkdtemp(prefix=f"b467-hy-{which}-")
    sj = os.path.join(d, "s.json")
    cj = os.path.join(d, "c.json")
    json.dump(server_cfg(hy_port, crt, key), open(sj, "w"))
    json.dump(client_cfg(hy_port, socks_port), open(cj, "w"))
    srv_env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    cli_env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    if trust_default_roots:
        cli_env.pop("SSL_CERT_FILE", None)  # ④：复刻 b461，走默认系统根
    else:
        cli_env["SSL_CERT_FILE"] = ca_file  # ⑤：只信 CA-B
    srv = subprocess.Popen([OFFICIAL, "run", "-c", sj], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, env=srv_env)
    srv_lines = []
    threading.Thread(target=lambda: [srv_lines.append(x.rstrip()) for x in srv.stdout],
                     daemon=True).start()
    if not wait_udp(hy_port):
        srv.kill()
        raise RuntimeError("官方 hysteria 服务端 UDP 未监听")
    cli = subprocess.Popen([bp, "run", "-c", cj], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=cli_env)
    cli_lines = []
    threading.Thread(target=lambda: [cli_lines.append(x.rstrip()) for x in cli.stdout],
                     daemon=True).start()
    if not wait_tcp(socks_port):
        cli.kill(); srv.kill()
        raise RuntimeError(f"{which} 客户端 socks 未监听")
    time.sleep(0.8)
    trigger = socks_trigger(socks_port, echo_port)
    time.sleep(3.5)
    for q in (cli, srv):
        q.terminate()
    for q in (cli, srv):
        try:
            q.wait(timeout=6)
        except subprocess.TimeoutExpired:
            q.kill()
            q.wait(timeout=4)
    return cli_lines, srv_lines, trigger


def extract_error(lines):
    hits = [l for l in lines if "failed to verify certificate" in l and "x509:" in l]
    return hits[-1] if hits else None


def norm(line):
    line = TS.sub("<ts>", line)
    line = SID.sub("[<id>]", line)
    line = NOW_EMBED.sub("current time <now>", line)
    return line.strip()


def main():
    preflight()
    print("== b467 ④⑤ hysteria 证书场景（官方 oracle 先跑，rxray 对照；端口 24650-24799） ==")
    print(f"  official={OFFICIAL}")
    print(f"  rxray   ={RXRAY}")

    scenarios = [
        ("④ notBefore 未来", "future", ORACLE_4, "before"),
        ("⑤ 未知 CA", "unknown", ORACLE_5, "authority"),
    ]

    for title, kind, oracle_re, flavor in scenarios:
        print(f"\n{'#' * 88}\n# 场景 {title}\n{'#' * 88}")
        cert_d = tempfile.mkdtemp(prefix="b467-certs-")
        if kind == "future":
            crt, key, nb_utc = make_future_cert(cert_d)
            ca_file, trust_default = None, True
        else:
            crt, key, ca_file = make_unknown_ca_chain(cert_d)
            nb_utc = None
            trust_default = False

        hy_port = alloc_port()
        echo_port = alloc_port()
        stop = threading.Event()
        threading.Thread(target=tcp_echo, args=(echo_port, stop), daemon=True).start()
        time.sleep(0.3)

        rounds = {}
        for which in ("official", "rxray"):
            socks_port = alloc_port()
            print(f"\n-- {title} / {which} --")
            try:
                lines, srv_lines, trigger = run_round(
                    which, hy_port, socks_port, echo_port, crt, key, ca_file, trust_default)
            except Exception as e:
                check(f"{which} 轮次启动", False, repr(e))
                rounds[which] = []
                continue
            rounds[which] = lines
            time.sleep(0.6)
            print(f"  触发: {trigger}")
            dial = [l for l in lines if "proxy/socks: TCP Connect request" in l]
            udp_dial = [l for l in lines if "transport/internet: dialing to udp:" in l]
            check(f"{which} 发起 socks CONNECT（触发证据）", len(dial) >= 1, str(dial[:1]))
            check(f"{which} 发起 hysteria UDP 拨号（握手证据）", len(udp_dial) >= 1, str(udp_dial[:1]))
            err = extract_error(lines)
            if err is None:
                check(f"{which} 抓到 x509 校验失败整行", False,
                      "客户端日志无 failed to verify certificate 行；尾部:\n" + "\n".join(lines[-15:]))
                continue
            print(f"  【{which} 整行原文】\n    {err}")
            if which == "official":
                check("官方 oracle 整行匹配模板（逐字，非关键词包含）",
                      bool(oracle_re.match(err)), err)
                if flavor == "before":
                    m = re.search(r"is before (\S+)$", err)
                    check("④ 内嵌 notBefore 与生成证书一致（UTC）",
                          m is not None and m.group(1) == nb_utc,
                          f"line={m.group(1) if m else None} cert={nb_utc}")
            else:
                if flavor == "before":
                    check("rxray ④ 含完整 is before 文案",
                          "x509: certificate has expired or is not yet valid:" in err
                          and "is before " in err, err)
                else:
                    check("rxray ⑤ 含完整 unknown authority 文案",
                          err.rstrip().endswith("x509: certificate signed by unknown authority"), err)

        # 跨端归一化逐字比对 + 差异表
        o_err = extract_error(rounds.get("official", []))
        r_err = extract_error(rounds.get("rxray", []))
        print("\n  ---- 差异表（归一化：外层 ts/sid、内嵌 current time 占位） ----")
        if o_err and r_err:
            no, nr = norm(o_err), norm(r_err)
            print(f"  official: {no}")
            print(f"  rxray   : {nr}")
            same = no == nr
            print(f"  结论: {'MATCH（逐字一致）' if same else 'MISMATCH（不一致，未改 src，待人工确认）'}")
            check(f"{title} 官方 vs rxray 归一化整行逐字一致", same,
                  f"\n  official={no}\n  rxray   ={nr}")
        else:
            print(f"  official={o_err!r} rxray={r_err!r}")
            check(f"{title} 官方 vs rxray 归一化整行逐字一致", False, "缺整行")

        stop.set()
        time.sleep(0.3)

    print(f"\nRESULT ok={ok} fail={fail}")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
