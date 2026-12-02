#!/usr/bin/env python3
"""trojan + TLS 的 fallbacks：按 SNI（name）、ALPN、path 三级选择 fallback（官方
`proxy/trojan/server.go:370 fallback()`）。批次 386 补齐：name 是「子串包含 + 最长优先」，
path 是从首包请求行精确提取后做精确 key 匹配（不是前缀），且只有该层有多项时才启用。"""
import json, os, socket, ssl, subprocess, sys, tempfile, threading, time

BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")


def main():
    acc = tempfile.NamedTemporaryFile(suffix=".acc", delete=False).name
    os.unlink(acc)
    cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [{
            "tag": "trojan-in", "listen": "127.0.0.1", "port": 18721, "protocol": "trojan",
            "streamSettings": {
                "network": "tcp", "security": "tls",
                # 绝对路径：官方按 XRAY_LOCATION_ASSET 解析相对证书路径。
                "tlsSettings": {"certificates": [{"certificateFile": os.path.abspath("testenv/certs/h3.crt"),
                                                  "keyFile": os.path.abspath("testenv/certs/h3.key")}],
                                "alpn": ["http/1.1", "h2"]},
            },
            "settings": {"clients": [{"password": "p", "email": "t1"}],
                         "fallbacks": [
                             {"dest": "127.0.0.1:18722", "name": "www.example.com"},
                             {"dest": "127.0.0.1:18725", "name": "example.com"},
                             {"dest": "127.0.0.1:18724", "alpn": "h2"},
                             {"dest": "127.0.0.1:18726", "path": "/api"},
                             {"dest": "127.0.0.1:18723"},
                         ]},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", os.path.abspath("testenv/bin"))
    p = subprocess.Popen([BIN, "run", "-c", f.name], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.5)
    servers = []
    for port, mark in ((18722, b"FB-NAME"), (18725, b"FB-SUB"), (18724, b"FB-ALPN"),
                       (18726, b"FB-PATH"), (18723, b"FB-DEFAULT")):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", port))
        srv.listen(5)
        servers.append(srv)

        def serve(srv=srv, mark=mark):
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                try:
                    c.recv(200)
                    c.sendall(mark)
                    c.close()
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()
    fails = 0

    def check(name, ok):
        nonlocal fails
        print(("  PASS " if ok else "  FAIL ") + name)
        if not ok:
            fails += 1

    def probe(sni, alpn, req=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols([alpn])
        raw = socket.create_connection(("127.0.0.1", 18721), timeout=5)
        s = ctx.wrap_socket(raw, server_hostname=sni)
        s.settimeout(4)
        s.sendall(req)
        try:
            r = s.recv(64)
        except OSError:
            r = b""
        s.close()
        time.sleep(0.3)
        return r

    try:
        check("name-exact", probe("www.example.com", "http/1.1") == b"FB-NAME")
        # 子串匹配：SNI 只在中间包含配置的 name 也算命中。
        check("name-substring", probe("a.example.com", "http/1.1") == b"FB-SUB")
        # 多个 name 都命中子串时取最长的那条。
        check("name-longest", probe("a.www.example.com", "http/1.1") == b"FB-NAME")
        check("alpn-match", probe("other.com", "h2") == b"FB-ALPN")
        # path 从请求行精确提取（截到 ? 为止）后做精确 key 匹配。
        check("path-match", probe("other.com", "http/1.1",
                                  b"GET /api?x=1 HTTP/1.1\r\nHost: x\r\n\r\n") == b"FB-PATH")
        # path 不是前缀匹配：/api/v1 不命中 /api。
        check("path-not-prefix", probe("other.com", "http/1.1",
                                       b"GET /api/v1 HTTP/1.1\r\nHost: x\r\n\r\n") == b"FB-DEFAULT")
        check("default-match", probe("other.com", "http/1.1") == b"FB-DEFAULT")
        time.sleep(0.5)
        text = open(acc).read() if os.path.exists(acc) else ""
        check("rejected-lines", text.count("rejected  proxy/trojan: not trojan protocol") == 7)
    finally:
        p.terminate()
        p.wait(timeout=5)
        for srv in servers:
            srv.close()
        for path in (f.name, acc):
            try:
                os.unlink(path)
            except OSError:
                pass
    print(f"RESULT ok={8 - fails} fail={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
