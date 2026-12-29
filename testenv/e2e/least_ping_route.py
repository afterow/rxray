#!/usr/bin/env python3
"""9-312 observatory + balancer `leastPing` / `fallbackTag`（对齐 Xray 26.12.22）。

官方 `Balancer.PickOutbound`（`app/router/balancing.go`）：

- `strategy.PickOutbound(candidates)` 返回空串时只有两条出路：
  - 配了 `fallbackTag` → `errors.LogInfo(context.Background(), "fallback to [<tag>], due to
    empty tag returned")`（**不带** session id），随后照常算「命中规则」→ access 尾巴 `->`；
  - 没配 → `errors.New("balancing strategy returns empty tag")`，dispatcher 先打
    `failed to pick route for <dest> > app/router: balancing strategy returns empty tag`（Error），
    再打 `default route for <dest>`（Info），改用**默认出站**（`outbounds[0]`），access 尾巴 `>>`。
- `leastPing` 只从 `Alive && Delay < 99999999` 的成员里挑最小；一个都没有就是空串
  （本仓用 `rtt_ms == u32::MAX` 表示「未观测 / 已死」，探活失败会把 rtt 写成 MAX）。

四个场景，rxray 与官方二进制各跑一遍做对照：

A 不可达 probeURL（`http://127.0.0.1:1/`，两成员都 dead）→ 空 tag → 默认出站，
  access `[vin >> p1]`，`failed to pick route` 与 `default route` 两行齐全。
B 可达 probeURL（本地 HTTP 200）+ p2 不可达 → `leastPing` 选 p1，access `[vin -> p1]`，
  没有 `failed to pick route`。
C 同 B 但出站顺序对调（默认出站变成不可达的 p2）→ 仍按 alive 选 p1（证明不是靠默认出站兜底）。
D 不可达 probeURL + `fallbackTag: direct` → 回落 direct，`[vin -> direct]`，
  日志 `app/router: fallback to [direct], due to empty tag returned`。

# E2E_PORTS: 12673-12677

端口：中游 vless 12673、下游 vless 12674、客户端 socks 12675、TCP echo 12676、
探活 HTTP 200 后端 12677。
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"
MID_PORT, DOWN_PORT, SOCKS_PORT, ECHO_PORT, PROBE_PORT = 12673, 12674, 12675, 12676, 12677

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


from _local_ip import local_ip


IP = local_ip()


def tcp_echo(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(20)

    def loop():
        while True:
            c, _ = srv.accept()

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


def http_ok(port):
    """探活用的 HTTP 200 后端（官方 observatory 的 GET 只关心状态码与耗时）。"""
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
                    c.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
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


def vless_out(port, addr="127.0.0.1"):
    return {"protocol": "vless", "settings": {
    "address": addr,
    "port": port,
    "id": UUID,
    "encryption": "none"
},
        "streamSettings": {"network": "tcp"}}


def mid_cfg(probe_url, swap=False, fallback=None):
    p1 = dict(vless_out(DOWN_PORT), tag="p1")
    p2 = dict(vless_out(12708, "10.255.255.1"), tag="p2")
    outs = [p2, p1] if swap else [p1, p2]
    balancer = {"tag": "b1", "selector": ["p1", "p2"], "strategy": {"type": "leastPing"}}
    if fallback:
        balancer["fallbackTag"] = fallback
    return {
        "log": {"loglevel": "debug"},
        "observatory": {"subjectSelector": ["p1", "p2"], "probeURL": probe_url,
                        "probeInterval": "2s"},
        "inbounds": [{"protocol": "vless", "port": MID_PORT, "listen": "0.0.0.0", "tag": "vin",
                      "settings": {"clients": [{"id": UUID, "email": "a@b"}],
                                   "decryption": "none"}}],
        "outbounds": outs + [
            {"protocol": "freedom", "tag": "direct",
             "settings": {"finalRules": [{"action": "allow"}]}},
        ],
        "routing": {
            "balancers": [balancer],
            "rules": [{"type": "field", "inboundTag": ["vin"], "balancerTag": "b1"}],
        },
    }


DOWN = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "vless", "port": DOWN_PORT, "listen": "0.0.0.0", "tag": "din",
                  "settings": {"clients": [{"id": UUID, "email": "a@b"}], "decryption": "none"}}],
    "outbounds": [{"protocol": "freedom", "tag": "direct",
                   "settings": {"finalRules": [{"action": "allow"}]}}],
    "routing": {"rules": [{"type": "field", "inboundTag": ["din"], "outboundTag": "direct"}]},
}

CLI = {
    "log": {"loglevel": "warning"},
    "inbounds": [{"protocol": "socks", "port": SOCKS_PORT, "listen": "127.0.0.1"}],
    "outbounds": [dict(vless_out(MID_PORT))],
}

DEAD_PROBE = "http://127.0.0.1:1/"
LIVE_PROBE = f"http://127.0.0.1:{PROBE_PORT}/"
DEST = f"tcp:{IP}:{ECHO_PORT}"


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f)
    f.close()
    return f.name


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()
    time.sleep(1.5)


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


def trial(timeout=8):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return b"", "socks auth"
        s.sendall(b"\x05\x01\x00\x01" + bytes(map(int, IP.split("."))) + bytes([ECHO_PORT >> 8, ECHO_PORT & 255]))
        h = s.recv(4)
        if len(h) < 4:
            return b"", "short reply"
        ln = 4 if h[3] == 1 else (16 if h[3] == 4 else 0)
        if ln:
            s.recv(ln + 2)
        if h[1] != 0:
            return b"", f"rep={h!r}"
        s.sendall(b"hi")
        s.settimeout(timeout)
        try:
            return s.recv(64), ""
        except OSError as e:
            return b"", f"recv {e}"
    finally:
        s.close()


def run_case(tag, name, mid_bin, mid_cfg_obj):
    """起三进程跑 5 次请求，断言 5/5 通过，返回中游日志文本。"""
    log_path = tempfile.mktemp(prefix="leastping-", suffix=".log")
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    procs.append(subprocess.Popen([OFFICIAL, "run", "-c", write_cfg(DOWN)], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    with open(log_path, "w") as mid_log:
        procs.append(subprocess.Popen([mid_bin, "run", "-c", write_cfg(mid_cfg_obj)], env=env,
                                      stdout=mid_log, stderr=subprocess.STDOUT))
        procs.append(subprocess.Popen([OFFICIAL, "run", "-c", write_cfg(CLI)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        up = wait_port(SOCKS_PORT) and wait_port(MID_PORT) and wait_port(DOWN_PORT)
        # 首轮探活：p2 要等 3s 超时才判死，留足时间让 leastPing 拿到健康数据。
        time.sleep(5)
        hits = 0
        detail = ""
        if up:
            for _ in range(5):
                data, err = trial()
                if b"echo:" in data:
                    hits += 1
                else:
                    detail = f"data={data[:32]!r} {err}"
        else:
            detail = "port not up"
        killall()
    log = open(log_path, encoding="utf-8", errors="replace").read()
    os.unlink(log_path)
    check(f"[{tag}] {name}", hits == 5, f"hits={hits}/5 {detail}")
    return log


def contains(log, needle):
    return needle in log


def main():
    echo = tcp_echo(ECHO_PORT)
    probe_srv = http_ok(PROBE_PORT)
    try:
        # ---------------- A：两成员全 dead → 空 tag → 默认出站 ----------------
        for tag, binary in (("rxray", BIN), ("official", OFFICIAL)):
            log = run_case(tag, "A 全 dead：空 tag 落默认出站 5/5", binary, mid_cfg(DEAD_PROBE))
            check(f"[{tag}] A 打 failed to pick route 行",
                  contains(log, f"failed to pick route for {DEST} > "
                                "app/router: balancing strategy returns empty tag"), log[-800:])
            check(f"[{tag}] A 打 default route 行",
                  contains(log, f"app/dispatcher: default route for {DEST}"))
            check(f"[{tag}] A access 尾巴是 >>", contains(log, "[vin >> p1]"))
            check(f"[{tag}] A 没有把流量投给死成员 p2",
                  not contains(log, "taking detour [p2] for ["))

        # ---------------- B：可达 probeURL → leastPing 选 p1 ----------------
        for tag, binary in (("rxray", BIN), ("official", OFFICIAL)):
            log = run_case(tag, "B 探活可达：leastPing 选 p1 5/5", binary, mid_cfg(LIVE_PROBE))
            check(f"[{tag}] B p1 探活 alive",
                  contains(log, "app/observatory: the outbound p1 is alive:"))
            check(f"[{tag}] B access 尾巴是 -> 且走 p1", contains(log, "[vin -> p1]"))
            check(f"[{tag}] B 没有选路失败", not contains(log, "failed to pick route"))

        # ---------------- C：出站顺序对调，默认出站是死成员 ----------------
        for tag, binary in (("rxray", BIN), ("official", OFFICIAL)):
            log = run_case(tag, "C 默认出站不可达：仍按 alive 选 p1 5/5", binary,
                           mid_cfg(LIVE_PROBE, swap=True))
            check(f"[{tag}] C access 走 p1 而不是默认出站 p2", contains(log, "[vin -> p1]"))
            check(f"[{tag}] C 没有把流量投给死成员 p2",
                  not contains(log, "taking detour [p2] for ["))

        # ---------------- D：fallbackTag 回落 ----------------
        for tag, binary in (("rxray", BIN), ("official", OFFICIAL)):
            log = run_case(tag, "D 空 tag 回落 fallbackTag=direct 5/5", binary,
                           mid_cfg(DEAD_PROBE, fallback="direct"))
            check(f"[{tag}] D 打 fallback Info 行（无 session id）",
                  contains(log, "app/router: fallback to [direct], due to empty tag returned"))
            check(f"[{tag}] D 打 taking detour [direct]",
                  contains(log, f"app/dispatcher: taking detour [direct] for [{DEST}]"))
            check(f"[{tag}] D access 尾巴是 ->", contains(log, "[vin -> direct]"))
            check(f"[{tag}] D 没有选路失败", not contains(log, "failed to pick route"))
    finally:
        killall()
        echo.close()
        probe_srv.close()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
