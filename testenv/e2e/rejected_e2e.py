#!/usr/bin/env python3
"""vless / trojan 入站 rejected access 行（官方 proxy/vless/inbound/inbound.go:517、
proxy/trojan/server.go:174/189）：Reason 文本固定，From 用 conn.RemoteAddr()（无 tcp: 前缀）。"""
import hashlib, json, os, socket, subprocess, sys, tempfile, time

BIN = os.environ.get("RXRAY_BIN", "target/debug/rxray")
U = "11111111-1111-1111-1111-111111111111"


def main():
    acc = tempfile.NamedTemporaryFile(suffix=".acc", delete=False).name
    os.unlink(acc)
    cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [
            {"tag": "vless-in", "listen": "127.0.0.1", "port": 18611, "protocol": "vless",
             "settings": {"clients": [{"id": U, "email": "v1"}], "decryption": "none"}},
            {"tag": "trojan-in", "listen": "127.0.0.1", "port": 18612, "protocol": "trojan",
             "settings": {"clients": [{"password": "p", "email": "t1"}]}},
            {"tag": "vmess-in", "listen": "127.0.0.1", "port": 18613, "protocol": "vmess",
             "settings": {"clients": [{"id": U, "email": "m1"}]}},
        ],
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

    def send(port, data):
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.settimeout(2)
        c.sendall(data)
        try:
            c.recv(64)
        except OSError:
            pass
        c.close()
        time.sleep(0.3)

    fails = 0
    ph = hashlib.sha224(b"p").hexdigest().encode()
    try:
        send(18611, b"\x01\x02")
        send(18611, b"\x00" + bytes(range(16)) + b"\x00")
        send(18612, b"wrongpass\r\n\x01\x02\x03")
        send(18612, b"0" * 56 + b"\r\n\x01")
        # 正确密码 + cmd 后无地址 → failed to read address and port > EOF（批次 379）
        sc = socket.create_connection(("127.0.0.1", 18612), timeout=5)
        sc.sendall(ph + b"\r\n\x01")
        sc.shutdown(socket.SHUT_WR)
        try:
            sc.recv(16)
        except OSError:
            pass
        sc.close()
        time.sleep(0.4)
        # vmess 请求头读到 3 字节后关闭 → failed to read request header > unexpected EOF（批次 380）
        sv = socket.create_connection(("127.0.0.1", 18613), timeout=5)
        sv.sendall(b"\x01\x02\x03")
        sv.shutdown(socket.SHUT_WR)
        try:
            sv.recv(16)
        except OSError:
            pass
        sv.close()
        time.sleep(0.4)
        time.sleep(0.8)
        text = open(acc).read() if os.path.exists(acc) else ""

        def check(name, ok):
            nonlocal fails
            print(("  PASS " if ok else "  FAIL ") + name)
            if not ok:
                fails += 1

        lines = text.splitlines()
        check("vless-bad-version", any(
            x.endswith("rejected  proxy/vless/encoding: invalid request version") for x in lines))
        check("trojan-not-protocol", any(x.endswith("rejected  proxy/trojan: not trojan protocol") for x in lines))
        check("trojan-not-valid-user", any(x.endswith("rejected  proxy/trojan: not a valid user") for x in lines))
        check("trojan-header-parse-eof", any(
            x.endswith("rejected  proxy/trojan: failed to read address and port > EOF") for x in lines))
        check("vmess-header-unexpected-eof", any(
            x.endswith("rejected  proxy/vmess/encoding: failed to read request header > unexpected EOF")
            and "from 127.0.0.1:" in x for x in lines))
        check("no-tcp-prefix", not any("from tcp:127.0.0.1" in x for x in lines))
    finally:
        p.terminate()
        p.wait(timeout=5)
        for path in (f.name, acc):
            try:
                os.unlink(path)
            except OSError:
                pass
    print(f"RESULT ok={7 - fails} fail={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
