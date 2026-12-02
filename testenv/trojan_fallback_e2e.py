#!/usr/bin/env python3
"""trojan 入站 `settings.fallbacks`：首包不是 trojan 协议时记录 rejected 行并把首包
回放给 fallback（官方 `proxy/trojan/server.go:206` → `fallback()`）。"""
import json, os, socket, subprocess, sys, tempfile, threading, time

BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")


def main():
    acc = tempfile.NamedTemporaryFile(suffix=".acc", delete=False).name
    os.unlink(acc)
    cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [{
            "tag": "trojan-in", "listen": "127.0.0.1", "port": 18641, "protocol": "trojan",
            "settings": {"clients": [{"password": "p", "email": "t1"}],
                         "fallbacks": [{"dest": "127.0.0.1:18642", "xver": 0}]},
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
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 18642))
    srv.listen(5)
    got = []

    def fb():
        try:
            c, _ = srv.accept()
            got.append(c.recv(200))
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nFB-OK")
            c.close()
        except OSError:
            pass

    threading.Thread(target=fb, daemon=True).start()
    fails = 0

    def check(name, ok):
        nonlocal fails
        print(("  PASS " if ok else "  FAIL ") + name)
        if not ok:
            fails += 1

    try:
        s = socket.create_connection(("127.0.0.1", 18641), timeout=5)
        s.settimeout(4)
        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            resp = s.recv(200)
        except OSError:
            resp = b""
        s.close()
        time.sleep(0.6)
        text = open(acc).read() if os.path.exists(acc) else ""
        check("fallback-gets-first-packet", got and got[0] == b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        check("client-gets-fallback-response", resp.endswith(b"FB-OK"))
        check("rejected-line-written",
              any(x.endswith("rejected  proxy/trojan: not trojan protocol") for x in text.splitlines()))
    finally:
        p.terminate()
        p.wait(timeout=5)
        srv.close()
        for path in (f.name, acc):
            try:
                os.unlink(path)
            except OSError:
                pass
    print(f"RESULT ok={3 - fails} fail={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
