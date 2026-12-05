#!/usr/bin/env python3
"""trojan fallbacks 的「选择失败 / 拨号失败」路径（批次 387）。

官方 `proxy/trojan/server.go::fallback` 用 `retry.ExponentialBackoff(5, 100)` 拨号
（0/100/200/300/400ms，共约 1s），失败后返回
`failed to dial to <dest> > common/retry: [<err>] > common/retry: all retry attempts failed`，
并由入站层打 `app/proxyman/inbound: connection ends > proxy/trojan: <err>`（info 级）。
选择失败的分支报 `failed to find the default "name"/"alpn"/"path" config`。
本脚本把同一条连接的多行 info 用 `[<id>]` 串起来，断言文本与耗时。
"""
import json, os, re, socket, ssl, subprocess, sys, tempfile, time

BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")
CERT = os.path.abspath("testenv/certs/h3.crt")
KEY = os.path.abspath("testenv/certs/h3.key")


def start(cfg_body, err_path):
    cfg = {"log": {"loglevel": "info", "error": err_path},
           "inbounds": cfg_body,
           "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]}
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.abspath("testenv/bin"))
    p = subprocess.Popen([BIN, "run", "-c", f.name], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.3)
    return p, f.name


def tls_inbound(port, fallbacks):
    return [{"tag": "trojan-in", "listen": "127.0.0.1", "port": port, "protocol": "trojan",
             "streamSettings": {"network": "tcp", "security": "tls",
                                "tlsSettings": {"certificates": [
                                    {"certificateFile": CERT, "keyFile": KEY}]}},
             "settings": {"clients": [{"password": "p", "email": "t1"}],
                          "fallbacks": fallbacks}}]


def raw_inbound(port, fallbacks):
    return [{"tag": "trojan-in", "listen": "127.0.0.1", "port": port, "protocol": "trojan",
             "settings": {"clients": [{"password": "p", "email": "t1"}],
                          "fallbacks": fallbacks}}]


def probe(port, tls, sni="x.com"):
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10),
                            server_hostname=sni)
    else:
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.settimeout(8)
    t0 = time.time()
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    try:
        r = s.recv(64)
    except OSError:
        r = b"<timeout>"
    elapsed = time.time() - t0
    s.close()
    return elapsed, r


def info_lines(path):
    out = []
    if not os.path.exists(path):
        return out
    for line in open(path):
        m = re.match(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} \[Info\] (?:\[\d+\] )?(.*)$", line)
        if m:
            out.append(m.group(1))
    return out


def main():
    fails = 0

    def check(name, ok, extra=""):
        nonlocal fails
        print(("  PASS " if ok else "  FAIL ") + name + ("" if ok else "  " + str(extra)))
        if not ok:
            fails += 1

    errs = [tempfile.NamedTemporaryFile(suffix=".err", delete=False).name for _ in range(3)]
    for e in errs:
        os.unlink(e)
    procs = []
    try:
        # 1) TLS 入站 + 死端口：约 1s 后 EOF，五行 info 与官方逐字一致。
        p, cf = start(tls_inbound(18893, [{"dest": "127.0.0.1:18895"}]), errs[0])
        procs.append((p, cf))
        time.sleep(0.3)
        el, r = probe(18893, True)
        check("tls-elapsed-about-1s", 0.9 <= el <= 1.9, el)
        check("tls-client-eof", r == b"", r)
        time.sleep(0.6)
        lines = [l for l in info_lines(errs[0]) if "proxy/trojan" in l or "proxyman" in l]
        want = [
            "proxy/trojan: firstLen = 27",
            "proxy/trojan: fallback starts > proxy/trojan: not trojan protocol",
            "proxy/trojan: realName = x.com",
            "proxy/trojan: realAlpn = ",
            "app/proxyman/inbound: connection ends > proxy/trojan: failed to dial to "
            "127.0.0.1:18895 > common/retry: [dial tcp 127.0.0.1:18895: connect: "
            "connection refused] > common/retry: all retry attempts failed",
        ]
        check("tls-info-lines", lines == want, lines)

        # 2) 明文入站：不打印 realName/realAlpn。
        p, cf = start(raw_inbound(18894, [{"dest": "127.0.0.1:18895"}]), errs[1])
        procs.append((p, cf))
        time.sleep(0.3)
        el, r = probe(18894, False)
        check("raw-elapsed-about-1s", 0.9 <= el <= 1.9, el)
        check("raw-client-eof", r == b"", r)
        time.sleep(0.6)
        lines = [l for l in info_lines(errs[1]) if "proxy/trojan" in l or "proxyman" in l]
        check("raw-no-realname", not any("realName" in l for l in lines), lines)
        check("raw-fallback-lines", len(lines) == 3, lines)

        # 3) 只有 name 项（无默认）：SNI 不匹配 → 立即报 name 错误，无退避。
        p, cf = start(tls_inbound(18896, [{"dest": "127.0.0.1:18895", "name": "a.com"}]), errs[2])
        procs.append((p, cf))
        time.sleep(0.3)
        el, r = probe(18896, True, sni="other.com")
        check("name-miss-fast", el < 0.9, el)
        check("name-miss-eof", r == b"", r)
        time.sleep(0.6)
        lines = [l for l in info_lines(errs[2]) if "connection ends" in l]
        check("name-miss-text",
              lines == ['app/proxyman/inbound: connection ends > proxy/trojan: '
                        'failed to find the default "name" config'], lines)
    finally:
        for p, cf in procs:
            p.terminate()
            p.wait(timeout=5)
            os.unlink(cf)
        for e in errs:
            try:
                os.unlink(e)
            except OSError:
                pass
    print(f"RESULT ok={10 - fails} fail={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
