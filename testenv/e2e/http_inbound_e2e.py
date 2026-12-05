#!/usr/bin/env python3
"""HTTP 入站的握手与上游失败语义（批次 388）。

官方 `proxy/http`：
- 解析失败（含 CONNECT 缺端口）**不回任何报文**，只关连接并打
  `app/proxyman/inbound: connection ends > proxy/http: failed to read http request > malformed HTTP request "<line>"`；
- 认证失败回 `407 Proxy Authentication Required` + `Proxy-Authenticate: Basic realm="proxy"`（无 Content-Length）；
- CONNECT 在拨号前就回 `200 Connection established`（拨号失败也只关连接）；
- absolute-form 请求拨号失败回完整 503（Connection / Proxy-Connection / Content-Length 三行头）；
- 解析成功打 `proxy/http: request to Method [..] Host [..] with URL [..]`。
"""
import base64, json, os, re, socket, subprocess, sys, tempfile, threading, time

BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")
LIVE = 18907


def start(port, users, err_path):
    inbound = {"tag": "http-in", "listen": "127.0.0.1", "port": port, "protocol": "http"}
    if users:
        inbound["settings"] = {"accounts": [{"user": u, "pass": p} for u, p in users]}
    cfg = {"log": {"loglevel": "info", "error": err_path}, "inbounds": [inbound],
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


def send(port, raw, wait=0.4):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.settimeout(4)
    t0 = time.time()
    s.sendall(raw)
    try:
        r = s.recv(300)
    except OSError:
        r = b"<timeout>"
    el = time.time() - t0
    try:
        s.close()
    except OSError:
        pass
    time.sleep(wait)
    return el, r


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
        print(("  PASS " if ok else "  FAIL ") + name + ("" if ok else "  " + repr(extra)))
        if not ok:
            fails += 1

    # 目标服务：回一个固定 200。
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", LIVE))
    srv.listen(8)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.recv(500)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nHI")
                c.close()
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()

    errs = [tempfile.NamedTemporaryFile(suffix=".err", delete=False).name for _ in range(2)]
    for e in errs:
        os.unlink(e)
    procs = []
    try:
        p, cf = start(18905, [], errs[0])
        procs.append((p, cf))
        p2, cf2 = start(18906, [("u1", "p1")], errs[1])
        procs.append((p2, cf2))
        good = base64.b64encode(b"u1:p1").decode()
        bad = base64.b64encode(b"u1:zz").decode()

        check("forward-ok", send(18905, ("GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n" % (LIVE, LIVE)).encode())[1]
              .startswith(b"HTTP/1.1 200 OK"), "forward")
        check("forward-503", send(18905, b"GET http://127.0.0.1:18999/ HTTP/1.1\r\nHost: 127.0.0.1:18999\r\n\r\n")[1] ==
              b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\n"
              b"Content-Length: 0\r\n\r\n", "503")
        check("garbage-silent", send(18905, b"GARBAGE\r\n\r\n")[1] == b"", "garbage")
        check("empty-silent", send(18905, b"\r\n\r\n")[1] == b"", "empty")
        check("connect-noport-silent", send(18905, b"CONNECT 1.2.3.4\r\n\r\n")[1] == b"", "connect-noport")
        check("connect-200-fast", send(18905, b"CONNECT 127.0.0.1:18999 HTTP/1.1\r\nHost: x\r\n\r\n")[1] ==
              b"HTTP/1.1 200 Connection established\r\n\r\n", "connect-200")
        check("connect-ok", send(18905, ("CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: x\r\n\r\n" % LIVE).encode())[1] ==
              b"HTTP/1.1 200 Connection established\r\n\r\n", "connect-ok")

        d407 = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n"
        check("407-missing", send(18906, b"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\n\r\n")[1] == d407, "407-missing")
        check("407-bad", send(18906, b"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: Basic " +
                              bad.encode() + b"\r\n\r\n")[1] == d407, "407-bad")
        check("auth-ok", send(18906, ("GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                                      "Proxy-Authorization: Basic %s\r\n\r\n" % (LIVE, LIVE, good)).encode())[1]
              .startswith(b"HTTP/1.1 200 OK"), "auth-ok")

        lines = info_lines(errs[0])
        mal = [l for l in lines if "malformed HTTP request" in l]
        want_mal = [
            'app/proxyman/inbound: connection ends > proxy/http: failed to read http request > malformed HTTP request "GARBAGE"',
            'app/proxyman/inbound: connection ends > proxy/http: failed to read http request > malformed HTTP request ""',
            'app/proxyman/inbound: connection ends > proxy/http: failed to read http request > malformed HTTP request "CONNECT 1.2.3.4"',
        ]
        check("malformed-lines", mal == want_mal, mal)
        req = [l for l in lines if l.startswith("proxy/http: request to Method")]
        check("request-info", req == [
            "proxy/http: request to Method [GET] Host [127.0.0.1:%d] with URL [http://127.0.0.1:%d/]" % (LIVE, LIVE),
            "proxy/http: request to Method [GET] Host [127.0.0.1:18999] with URL [http://127.0.0.1:18999/]",
            "proxy/http: request to Method [CONNECT] Host [127.0.0.1:18999] with URL [//127.0.0.1:18999]",
            "proxy/http: request to Method [CONNECT] Host [127.0.0.1:%d] with URL [//127.0.0.1:%d]" % (LIVE, LIVE),
        ], req)
    finally:
        srv.close()
        for p, cf in procs:
            p.terminate()
            p.wait(timeout=5)
            os.unlink(cf)
        for e in errs:
            try:
                os.unlink(e)
            except OSError:
                pass
    print(f"RESULT ok={13 - fails} fail={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
