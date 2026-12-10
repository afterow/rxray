#!/usr/bin/env python3
"""批次 352：routing `attrs`（属性匹配）落地。

官方语义：
- 配置 `routing.rules[].attrs` 是 `map[string]string`，`app/router/config.go` 把键 `ToLower`、
  把值 `regexp.MustCompile`（部分匹配）；
- `AttributeMatcher`：上下文属性键全部小写后，配置里**每个**键都必须存在且正则命中其值；
  上下文没有属性时整条规则不命中；
- 属性来源：HTTP 入站 plain-http（`:method` 大写、`:path`=URL.Path、其余请求头小写，去掉
  hop-by-hop 头）与 HTTP 嗅探（`SniffHTTP` 把请求头 + `:method`/`:path` 写进 content）。

本脚本用「命中 block 则拿不到状态行、不命中走 freedom 则回 200」来观测，两种入口各跑一遍：
- `http` 入站（plain-http 属性）；
- `socks` 入站 + `sniffing.destOverride=["http"]`（嗅探属性）。

端口：http 入站 12488、socks 入站 12489、源站 12490。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
HTTP_PORT, SOCKS_PORT, ORIGIN_PORT = 12488, 12489, 12490

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def origin_server(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(20)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    c.recv(4096)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                except OSError:
                    pass
                finally:
                    try:
                        c.close()
                    except OSError:
                        pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def wait_port_closed(port, timeout=6):
    """等端口真的没人听。

    每个子用例都复用同一组 HTTP/SOCKS 端口。进程 `wait()` 返回只代表它自己退了，
    内核里那个监听 socket 不一定已经关干净（并行时更慢）；下一个子用例的 `wait_port`
    只判「端口能连」，于是可能连到**上一个子用例还没退干净的实例**——它的路由规则
    是上一档的，表现就是「官方却回了 503」。
    """
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
        except OSError:
            return True
        time.sleep(0.05)
    return False


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()
    wait_port_closed(HTTP_PORT)
    wait_port_closed(SOCKS_PORT)


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def read_status(s, timeout=6):
    s.settimeout(timeout)
    buf = b""
    try:
        while b"\r\n" not in buf:
            d = s.recv(4096)
            if not d:
                break
            buf += d
    except OSError:
        pass
    line = buf.split(b"\r\n", 1)[0]
    return line


def http_through_proxy(port, path, method="GET", ua="curl/8.5.0"):
    """经 HTTP 入站发绝对形式请求，返回状态行（被 block 时为空）。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=8)
    try:
        req = (
            f"{method} http://127.0.0.1:{ORIGIN_PORT}{path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{ORIGIN_PORT}\r\nUser-Agent: {ua}\r\n\r\n"
        ).encode()
        s.sendall(req)
        return read_status(s)
    finally:
        s.close()


def socks_through_proxy(port, path, method="GET", ua="curl/8.5.0"):
    """socks5 CONNECT 到源站，再发 origin-form 请求（走嗅探属性）。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=8)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b""
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + bytes([ORIGIN_PORT >> 8, ORIGIN_PORT & 255]))
        head = s.recv(4)
        if len(head) < 4:
            return b""
        ln = 4 if head[3] == 1 else (16 if head[3] == 4 else 0)
        if ln:
            s.recv(ln + 2)
        if head[1] != 0:
            return b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{ORIGIN_PORT}\r\nUser-Agent: {ua}\r\n\r\n"
        ).encode()
        s.sendall(req)
        return read_status(s)
    finally:
        s.close()


def mode_config(mode, rules):
    routing = {"rules": [dict(r, type="field", outboundTag="block") for r in rules]}
    if mode == "http":
        inbounds = [{"protocol": "http", "port": HTTP_PORT, "listen": "127.0.0.1"}]
    else:
        inbounds = [{
            "protocol": "socks",
            "port": SOCKS_PORT,
            "listen": "127.0.0.1",
            "sniffing": {"enabled": True, "destOverride": ["http"]},
        }]
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
        "routing": routing,
    }


# 每个场景：名称、规则表、被拦请求、放行请求、期望（拦/放）
SCENARIOS = [
    (
        'attrs {":path":"^/blocked"}',
        [{"attrs": {":path": "^/blocked"}}],
        dict(path="/blocked"),
        dict(path="/ok"),
        (False, True),
    ),
    (
        'attrs {":method":"^POST$"}',
        [{"attrs": {":method": "^POST$"}}],
        dict(path="/any", method="POST"),
        dict(path="/any", method="GET"),
        (False, True),
    ),
    (
        'attrs {"User-Agent":"^curl"}（配置键大小写不敏感）',
        [{"attrs": {"User-Agent": "^curl"}}],
        dict(path="/x", ua="curl/8.5.0"),
        dict(path="/x", ua="Wget/1.21"),
        (False, True),
    ),
    (
        'attrs 多键必须同时命中',
        [{"attrs": {":path": "^/blocked", "user-agent": "^curl"}}],
        dict(path="/blocked", ua="curl/8.5.0"),
        dict(path="/blocked", ua="Wget/1.21"),
        (False, True),
    ),
    (
        'attrs {":path":"^/blocked$"} 锚定后 /blocked/x 不命中',
        [{"attrs": {":path": "^/blocked$"}}],
        dict(path="/blocked"),
        dict(path="/blocked/x"),
        (False, True),
    ),
]


def run_mode(mode, binary, cfg, reqs):
    p = subprocess.Popen(
        [binary, "run", "-c", write_cfg(cfg)],
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    procs.append(p)
    port = HTTP_PORT if mode == "http" else SOCKS_PORT
    up = wait_port(port)
    fn = http_through_proxy if mode == "http" else socks_through_proxy
    out = {}
    if up:
        for key in ("blocked", "allowed"):
            req = reqs[key]
            try:
                out[key] = fn(port, req["path"], req.get("method", "GET"), req.get("ua", "curl/8.5.0"))
            except OSError as e:
                out[key] = b""
                print(f"    (probe error {key}: {e})")
    else:
        out["blocked"] = out["allowed"] = b""
        print("    (port not up)")
    p.terminate()
    try:
        log = p.communicate(timeout=8)[0] or ""
    except subprocess.TimeoutExpired:
        p.kill()
        log = (p.communicate()[0] or "")
    procs.remove(p)
    if not up or os.environ.get("RXRAY_E2E_DEBUG"):
        print("    child log:", " | ".join(log.strip().splitlines()[-4:]))
    return out


def status_ok(line):
    return line.startswith(b"HTTP/1.1 200")


def main():
    origin = origin_server(ORIGIN_PORT)
    try:
        for mode in ("http", "socks"):
            print(f"== {mode} 入站 ==")
            for name, rules, blocked_req, allowed_req, expect in SCENARIOS:
                cfg = mode_config(mode, rules)
                reqs = {"blocked": blocked_req, "allowed": allowed_req}
                got = run_mode(mode, BIN, cfg, reqs)
                off = run_mode(mode, OFFICIAL, cfg, reqs)
                for key, want in (("blocked", expect[0]), ("allowed", expect[1])):
                    for who, res in (("rxray", got), ("官方", off)):
                        check(
                            f"[{mode}] {who}：{name} 的 {key} 请求 → {'通' if want else '拦'}",
                            status_ok(res[key]) == want,
                            f"status={res[key]!r}",
                        )
                    check(
                        f"[{mode}] {name} 的 {key} 请求 rxray 与官方一致",
                        status_ok(got[key]) == status_ok(off[key]),
                        f"rxray={got[key]!r} official={off[key]!r}",
                    )
    finally:
        killall()
        origin.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
