#!/usr/bin/env python3
"""leastLoad 的 `maxRTT` 过滤（官方 `strategy_leastload.go` 的 `shouldSelectNode`）。

官方 `shouldSelectNode`：`Settings.MaxRTT > 0` 且成员观测时延（`time.Duration` 毫秒口径）
超过它时直接排除；候选被全部排除 → 策略返回空集合 → `Balancer.PickOutbound` 走
`fallbackTag`（日志 `app/router: fallback to [<tag>], due to empty tag returned`）。

做法：成员 `p1` 的出站指向一个 **慢中继**（转发前后各 `time.sleep(0.06)`），观测到的
往返时延被抬到 120ms 以上。

- A：`maxRTT: 50` → p1 被过滤 → 空集合 → 回落 `direct`，日志出现 fallback 行；
- B：不给 `maxRTT`（0 = 不设上限）→ p1 正常选中，日志**没有** fallback 行。

两组都要求 echo 往返通（A 走 direct，B 走 p1）。

# E2E_PORTS: 12711-12716

端口：中游 vless 12711、下游 vless 12712、慢中继 12713、TCP echo 12714、
客户端 socks 12715。
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
UUID = "c1d2e3f4-5555-6666-7777-888899990000"
MID_PORT, DOWN_PORT, SLOW_PORT, ECHO_PORT, SOCKS_PORT = 12711, 12712, 12713, 12714, 12715
PROBE_PORT = 12716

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


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(20)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(b"echo:" + d)
                except OSError:
                    pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def slow_relay(listen_port, target_port, delay=0.02):
    """TCP 中继：两个方向都在转发前 sleep，把观测时延抬到 2*delay 以上。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", listen_port))
    srv.listen(20)

    def pump(src, dst):
        try:
            while True:
                d = src.recv(4096)
                if not d:
                    break
                time.sleep(delay)
                dst.sendall(d)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.close()
                except OSError:
                    pass

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                u = socket.create_connection(("127.0.0.1", target_port))
            except OSError:
                c.close()
                continue
            threading.Thread(target=pump, args=(c, u), daemon=True).start()
            threading.Thread(target=pump, args=(u, c), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def http_slow(port, delay=0.10):
    """探活用后端：收完请求先睡 `delay` 再回 200，让观测时延高但状态仍 alive。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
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
                    time.sleep(delay)
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                              b"Connection: close\r\n\r\n")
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


def vless_out(port, addr="127.0.0.1", tag=None):
    o = {
        "protocol": "vless",
        "settings": {"address": addr, "port": port, "id": UUID, "encryption": "none"},
        "streamSettings": {"network": "tcp"},
    }
    if tag:
        o["tag"] = tag
    return o


def mid_cfg(max_rtt):
    strategy = {"type": "leastLoad"}
    if max_rtt is not None:
        strategy["settings"] = {"maxRTT": f"{max_rtt}ms"}
    return {
        "log": {"loglevel": "debug"},
        "observatory": {"subjectSelector": ["p1"],
                        "probeURL": f"http://127.0.0.1:{PROBE_PORT}/",
                        "probeInterval": "1s"},
        "inbounds": [{"protocol": "vless", "port": MID_PORT, "listen": "0.0.0.0",
                      "tag": "vin",
                      "settings": {"clients": [{"id": UUID, "email": "a@b"}],
                                   "decryption": "none"}}],
        "outbounds": [
            vless_out(SLOW_PORT, tag="p1"),
            {"protocol": "freedom", "tag": "direct",
             "settings": {"finalRules": [{"action": "allow"}]}},
        ],
        "routing": {
            "balancers": [{"tag": "b1", "selector": ["p1"], "fallbackTag": "direct",
                           "strategy": strategy}],
            "rules": [{"type": "field", "inboundTag": ["vin"], "balancerTag": "b1"}],
        },
    }


DOWN = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "vless", "port": DOWN_PORT, "listen": "0.0.0.0", "tag": "din",
                  "settings": {"clients": [{"id": UUID, "email": "a@b"}],
                               "decryption": "none"}}],
    "outbounds": [{"protocol": "freedom", "tag": "direct",
                   "settings": {"finalRules": [{"action": "allow"}]}}],
}

CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [vless_out(MID_PORT)],
}


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.4).close()
            return True
        except OSError:
            time.sleep(0.15)
    return False


def start(cfg, log):
    f = write_cfg(cfg)
    lf = open(log, "w")
    p = subprocess.Popen(
        [BIN, "run", "-c", f],
        stdout=lf, stderr=subprocess.STDOUT,
        env=dict(os.environ, XRAY_LOCATION_ASSET=ASSET),
    )
    procs.append((p, lf))
    return p


def killall():
    for p, lf in procs:
        p.terminate()
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
        lf.close()
    procs.clear()
    time.sleep(1.0)


def run_case(tag, max_rtt):
    """返回 (echo 是否通, 日志是否出现 fallback 行)。"""
    mid_log = f"/tmp/ll-maxrtt-{tag}.log"
    start(mid_cfg(max_rtt), mid_log)
    start(DOWN, f"/tmp/ll-maxrtt-{tag}-down.log")
    wait_port(MID_PORT)
    wait_port(DOWN_PORT)
    cli_log = f"/tmp/ll-maxrtt-{tag}-cli.log"
    start(CLI, cli_log)
    wait_port(SOCKS_PORT)
    # 等一轮探活（probeInterval 1s）。
    time.sleep(3.0)

    sent = b"maxrtt-" + tag.encode()
    got = b""
    try:
        s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=8)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        host = b"127.0.0.1"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host.decode())
                  + ECHO_PORT.to_bytes(2, "big"))
        rep = s.recv(10)
        assert rep[1] == 0, rep
        s.sendall(sent)
        got = s.recv(4096)
        s.close()
    except (OSError, AssertionError):
        pass
    time.sleep(0.5)
    logtxt = open(mid_log, errors="replace").read()
    killall()
    return got == b"echo:" + sent, "fallback to [direct]" in logtxt


def main():
    tcp_echo(ECHO_PORT)
    slow_relay(SLOW_PORT, DOWN_PORT)
    http_slow(PROBE_PORT)
    if not os.path.exists(BIN):
        print(f"SKIP 缺少二进制 {BIN}")
        return 0
    okay_a, fb_a = run_case("a", 40)
    check("[A] maxRTT=50 过滤掉慢成员后回落 direct，echo 仍通", okay_a)
    check("[A] 日志出现 fallback to [direct]", fb_a)
    okay_b, fb_b = run_case("b", None)
    check("[B] 不给 maxRTT 时慢成员正常选中，echo 通", okay_b)
    check("[B] 日志没有 fallback 行", not fb_b)
    print(f"RESULT ok={ok} fail={fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    finally:
        killall()
