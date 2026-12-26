#!/usr/bin/env python3
"""`log` 配置的运行期落地（批次 365）：access / error / RestartLogger。

断言：
  1. `-test` 也初始化 logger：`log.error` / `log.access` 真的以 0600 建空文件
     （官方 `-test` 走 `core.New` 的 `app/log`），`loglevel: none` 才不建；
  2. `run`：`log.error` 改写到文件（`core: Xray ... started` 在文件里、不在 stdout），
     `log.access` 目标文件被创建；
  3. access 行只在官方会创建 `AccessMessage` 的入站上出现：dokodemo-door 有
     `from <ip:port> accepted tcp:<dst> [<in >> out>]`，socks 没有；
  4. `api restartlogger` 重开文件句柄：旧文件保留、后续 access 行写进新文件。
"""

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET", os.path.join(ROOT, "bin"))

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start(cfg_path):
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    p = subprocess.Popen(
        [BIN, "run", "-c", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        text=True,
    )
    time.sleep(1.2)
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()


def http_get(port):
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3).read(10)
        return True
    except Exception:
        return False


def main():
    tmp = tempfile.mkdtemp(prefix="rxray-log-")
    # 1) -test 不建文件
    cfg = {
        "log": {"loglevel": "warning", "error": os.path.join(tmp, "t.log"),
                "access": os.path.join(tmp, "tacc.log")},
        "inbounds": [{"port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    p = os.path.join(tmp, "t.json")
    open(p, "w").write(json.dumps(cfg))
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    r = subprocess.run([BIN, "run", "-test", "-c", p], capture_output=True, text=True, env=env)
    # 官方 `-test` 真的建 access/error 文件（0 字节、0600），见批次 470 实测。
    for key in ("error", "access"):
        path = cfg["log"][key]
        check(f"test-creates-{key}", os.path.exists(path), r.stdout[-200:])
        check(f"test-empty-{key}", os.path.getsize(path) == 0, r.stdout[-200:])
        check(f"test-mode-{key}", (os.stat(path).st_mode & 0o777) == 0o600, r.stdout[-200:])
    check("test-ok", r.stdout.strip().endswith("Configuration OK."), r.stdout[-100:])
    # `loglevel: none` 跳过日志初始化，不建文件。
    cfg_none = json.loads(json.dumps(cfg))
    cfg_none["log"]["loglevel"] = "none"
    cfg_none["log"]["error"] = os.path.join(tmp, "n.log")
    cfg_none["log"]["access"] = os.path.join(tmp, "nacc.log")
    pn = os.path.join(tmp, "n.json")
    open(pn, "w").write(json.dumps(cfg_none))
    r = subprocess.run([BIN, "run", "-test", "-c", pn], capture_output=True, text=True, env=env)
    check("test-none-no-file",
          not os.path.exists(cfg_none["log"]["error"])
          and not os.path.exists(cfg_none["log"]["access"]), r.stdout[-200:])

    # 2) run：error/access 文件
    web = free_port()
    doko = free_port()
    socks = free_port()
    hport = free_port()
    os.makedirs(os.path.join(tmp, "site"), exist_ok=True)
    open(os.path.join(tmp, "site", "index.html"), "w").write("hi")
    srv = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(web), "--bind", "127.0.0.1"],
        cwd=os.path.join(tmp, "site"),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.6)
    cfg = {
        "log": {"loglevel": "warning", "error": os.path.join(tmp, "e.log"),
                "access": os.path.join(tmp, "acc.log")},
        "api": {"tag": "api", "listen": f"127.0.0.1:{free_port()}",
                "services": ["HandlerService", "LoggerService"]},
        "inbounds": [
            {"tag": "doko", "listen": "127.0.0.1", "port": doko,
             "protocol": "dokodemo-door",
             "settings": {"address": "127.0.0.1", "port": web, "network": "tcp"}},
            {"tag": "in", "listen": "127.0.0.1", "port": socks, "protocol": "socks",
             "settings": {"udp": False}},
            {"tag": "httpin", "listen": "127.0.0.1", "port": hport, "protocol": "http",
             "settings": {}},
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }
    p = os.path.join(tmp, "c.json")
    open(p, "w").write(json.dumps(cfg))
    proc = start(p)
    try:
        check("started-in-error-log",
              "started" in open(cfg["log"]["error"]).read(),
              open(cfg["log"]["error"]).read())
        check("dokodemo-reachable", http_get(doko))
        # socks 请求：官方 socks 入站同样创建 access 消息（批次 384 实测，
        # `proxy/socks/server.go:147` 在 `DispatchLink` 前挂 AccessMessage）
        s = socket.create_connection(("127.0.0.1", socks), timeout=3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        host = b"127.0.0.1"
        s.sendall(b"\x05\x01\x00\x01" + bytes([127, 0, 0, 1]) + web.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        try:
            s.recv(20)
        except Exception:
            pass
        s.close()
        time.sleep(0.5)
        acc = open(cfg["log"]["access"]).read()
        pat = re.compile(
            r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} from 127\.0\.0\.1:\d+ "
            r"accepted tcp:127\.0\.0\.1:%d \[doko >> direct\]$" % web
        )
        check("access-line-format", any(pat.match(l) for l in acc.splitlines()), acc)
        pat_socks = re.compile(
            r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} from tcp:127\.0\.0\.1:\d+ "
            r"accepted tcp:127\.0\.0\.1:%d \[in >> direct\]$" % web
        )
        check("access-socks-line", any(pat_socks.match(l) for l in acc.splitlines()), acc)

        # 官方 http 入站的 To 是 request.URL：plain 是绝对 URI，CONNECT 是 authority form。
        c0 = socket.create_connection(("127.0.0.1", hport), timeout=3)
        c0.sendall(
            b"GET http://127.0.0.1:%d/ HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n"
            % (web, web))
        try:
            c0.recv(64)
        except Exception:
            pass
        c0.close()
        c = socket.create_connection(("127.0.0.1", hport), timeout=3)
        c.sendall(
            b"CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n"
            % (web, web))
        c.recv(64)
        c.sendall(b"GET / HTTP/1.0\r\n\r\n")
        try:
            c.recv(20)
        except Exception:
            pass
        c.close()
        time.sleep(0.5)
        acc = open(cfg["log"]["access"]).read()
        check("access-http-plain",
              any(re.search(r"accepted http://127\.0\.0\.1:%d/ \[httpin >> direct\]$" % web, l)
                  for l in acc.splitlines()), acc)
        check("access-http-connect",
              any(re.search(r"accepted //127\.0\.0\.1:%d \[httpin >> direct\]$" % web, l)
                  for l in acc.splitlines()), acc)

        # 3) RestartLogger 轮转
        old = cfg["log"]["access"]
        rotated = old + ".old"
        os.rename(old, rotated)
        r = subprocess.run(
            [BIN, "api", "restartlogger", "-s", cfg["api"]["listen"]],
            capture_output=True, text=True, env=env)
        check("restartlogger-rc", r.returncode == 0, r.stdout + r.stderr)
        check("dokodemo-reachable-2", http_get(doko))
        time.sleep(0.5)
        check("rotated-old-kept", os.path.exists(rotated) and os.path.getsize(rotated) > 0)
        check("rotated-new-written",
              os.path.exists(old) and pat.match(open(old).read().strip().splitlines()[-1]) is not None,
              open(old).read() if os.path.exists(old) else "MISSING")

        hysteria_access(tmp)
        socks_rejected(tmp)
    finally:
        stop(proc)
        srv.terminate()


PIN = "0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"


def socks_rejected(tmp):
    """官方 socks 入站认证失败：`from tcp:<peer> rejected  proxy/socks: invalid username or password`。"""
    sock_port = free_port()
    acc = os.path.join(tmp, "rej-acc.log")
    cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": sock_port, "protocol": "socks",
                      "settings": {"auth": "password", "accounts": [{"user": "u", "pass": "p"}]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }
    cp = os.path.join(tmp, "rej.json")
    open(cp, "w").write(json.dumps(cfg))
    proc = start(cp)
    try:
        c = socket.create_connection(("127.0.0.1", sock_port), timeout=5)
        c.sendall(b"\x05\x02\x00\x02")
        c.recv(2)
        c.sendall(b"\x01\x01u\x01x")
        c.recv(2)
        c.close()
        time.sleep(0.6)
        text = open(acc).read() if os.path.exists(acc) else ""
        pat = (r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} from tcp:127\.0\.0\.1:\d+ "
               r"rejected  proxy/socks: invalid username or password$")
        check("socks-rejected-line", re.search(pat, text, re.M) is not None, text)
    finally:
        stop(proc)


def hysteria_access(tmp):
    """官方 hysteria 入站：`accepted <dst>` 无 Detour，但带 `email: <user>`。"""
    cert = os.path.join(ROOT, "certs", "h3.crt")
    key = os.path.join(ROOT, "certs", "h3.key")
    hy = free_port()
    socks = free_port()
    echo = free_port()
    acc = os.path.join(tmp, "hy-acc.log")
    srv_cfg = {
        "log": {"loglevel": "warning", "access": acc},
        "inbounds": [{
            "tag": "hy-in", "protocol": "hysteria", "listen": "127.0.0.1", "port": hy,
            "settings": {"version": 2, "clients": [{"auth": "hysecret", "email": "u1"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": cert, "keyFile": key}]},
                "hysteriaSettings": {"version": 2, "auth": "hysecret"},
            },
        }],
        "outbounds": [{"protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}],
    }
    cli_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": socks, "settings": {"udp": False}}],
        "outbounds": [{"tag": "hy-out", "protocol": "hysteria",
                       "settings": {"version": 2, "address": "127.0.0.1", "port": hy},
                       "streamSettings": {
                           "network": "hysteria", "security": "tls",
                           "tlsSettings": {"serverName": "localhost",
                                           "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                           "hysteriaSettings": {"version": 2, "auth": "hysecret"},
                       }}],
    }
    echo_srv = socket.socket()
    echo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo_srv.bind(("127.0.0.1", echo))
    echo_srv.listen(5)

    def echo_loop():
        while True:
            try:
                c, _ = echo_srv.accept()
            except OSError:
                return
            try:
                d = c.recv(4096)
                c.sendall(d)
            finally:
                c.close()

    import threading
    threading.Thread(target=echo_loop, daemon=True).start()

    p1 = os.path.join(tmp, "hy-srv.json")
    p2 = os.path.join(tmp, "hy-cli.json")
    open(p1, "w").write(json.dumps(srv_cfg))
    open(p2, "w").write(json.dumps(cli_cfg))
    sp = start(p1)
    cp = start(p2)
    try:
        got = b""
        try:
            s = socket.create_connection(("127.0.0.1", socks), timeout=3)
            s.sendall(b"\x05\x01\x00")
            s.recv(2)
            s.sendall(b"\x05\x01\x00\x01" + bytes([127, 0, 0, 1]) + echo.to_bytes(2, "big"))
            s.recv(10)
            s.sendall(b"hello")
            got = s.recv(5)
            s.close()
        except Exception as e:
            print("  hysteria tunnel failed:", e)
        time.sleep(0.5)
        check("hysteria-echo", got == b"hello", got)
        body = open(acc).read() if os.path.exists(acc) else ""
        pat = re.compile(
            r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6} from 127\.0\.0\.1:\d+ "
            r"accepted tcp:127\.0\.0\.1:%d email: u1$" % echo
        )
        check("hysteria-access-email", any(pat.match(l) for l in body.splitlines()), body)
        check("hysteria-access-no-detour", ">>" not in body and "[" not in body, body)
    finally:
        stop(cp)
        stop(sp)
        echo_srv.close()


if __name__ == "__main__":
    main()
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(0 if fail == 0 else 1)
