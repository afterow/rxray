#!/usr/bin/env python3
"""trojan + TLS 的 fallbacks：按 SNI（name）与 ALPN 选择 fallback（官方
`proxy/trojan/server.go:370 fallback()`：先 name、再 alpn、最后 path）。"""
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
                             {"dest": "127.0.0.1:18724", "alpn": "h2"},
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
    for port, mark in ((18722, b"FB-NAME"), (18724, b"FB-ALPN"), (18723, b"FB-DEFAULT")):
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

    def probe(sni, alpn):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols([alpn])
        raw = socket.create_connection(("127.0.0.1", 18721), timeout=5)
        s = ctx.wrap_socket(raw, server_hostname=sni)
        s.settimeout(4)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            r = s.recv(64)
        except OSError:
            r = b""
        s.close()
        time.sleep(0.3)
        return r

    try:
        check("name-match", probe("www.example.com", "http/1.1") == b"FB-NAME")
        check("alpn-match", probe("other.com", "h2") == b"FB-ALPN")
        check("default-match", probe("other.com", "http/1.1") == b"FB-DEFAULT")
        time.sleep(0.5)
        text = open(acc).read() if os.path.exists(acc) else ""
        check("rejected-lines", text.count("rejected  proxy/trojan: not trojan protocol") == 3)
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
    print(f"RESULT ok={4 - fails} fail={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
