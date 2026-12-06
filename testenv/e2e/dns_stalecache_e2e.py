#!/usr/bin/env python3
"""批次 348 验收：`dns.serveStale` / `dns.serveExpiredTTL` 与 server 级覆盖。

官方 `app/dns/nameserver_cached.go` 的 `queryIP`：
- 缓存记录未过期 → 直接把剩余 TTL（`ceil(time.Until(Expire))`）回给客户端；
- 记录已过期、且 `cache.serveStale && (serveExpiredTTL == 0 || serveExpiredTTL < ttl)` → 回旧地址、TTL 固定 1，
  同时 `go pull(...)` 在后台重查（`cache_controller.go` 把 `serveExpiredTTL` 存成负数再比，等价「过期不超过 N 秒」）。
`app/dns/dns.go` 的取值顺序：server 写了就用 server 的，否则用顶层。

本脚本自带的 UDP DNS 可以在「应答」和「丢弃」之间切换，用丢弃来证明 stale 应答没有走上游。

用法：python3 testenv/dns_stalecache_e2e.py [binary]
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_outbound as base  # noqa: E402
import dns_hosts_domains_e2e as hd  # noqa: E402

BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 12438
DNS_A = 15383
DNS_B = 15384

results = []
counts = {DNS_A: 0, DNS_B: 0}
state = {DNS_A: {"ttl": 30, "mode": "answer"}, DNS_B: {"ttl": 30, "mode": "answer"}}


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def serve(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    while True:
        data, peer = sock.recvfrom(2048)
        counts[port] += 1
        st = state[port]
        if st["mode"] == "drop":
            continue
        off = question_end(data, 12)
        question = data[12:off + 4]
        hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, st["ttl"], 4) + socket.inet_aton("127.0.0.1")
        sock.sendto(hdr + question + ans, peer)


def config(dns):
    return {
        "log": {"loglevel": "warning"},
        "dns": dns,
        "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "dns-out", "protocol": "dns",
                       "settings": {"address": "127.0.0.1", "port": DNS_A},
                       "streamSettings": {"sockopt": {"dialerProxy": "direct"}}}],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "network": "udp", "port": "53",
                               "outboundTag": "dns-out"}]},
    }


def ask(name, qid, timeout=2.0):
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        rep = base.udp_query(relay, ("8.8.8.8", 53), base.build_query(name, 1, qid), timeout=timeout)
    except Exception:  # noqa: BLE001
        return None
    finally:
        ctl.close()
    _q, rcode, answers, ttl = hd.parse_reply_ttl(rep)
    return rcode, answers, ttl


def start(workdir, tag, dns):
    path = os.path.join(workdir, f"{tag}.json")
    with open(path, "w") as f:
        json.dump(config(dns), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{tag}] -test 通过", p.returncode == 0,
          f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:100]}")
    if p.returncode != 0:
        return None
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    check(f"[{tag}] socks 起监听", base.wait_port(SOCKS_PORT))
    return proc


def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def reset(port, ttl=30, mode="answer"):
    counts[port] = 0
    state[port] = {"ttl": ttl, "mode": mode}


def run_case(workdir, tag, dns, steps):
    """steps: [(说明, 动作 lambda -> 结果, 校验 lambda(结果) -> (ok, detail))]。"""
    reset(DNS_A)
    reset(DNS_B)
    proc = start(workdir, tag, dns)
    if proc is None:
        return
    try:
        for label, action, verify in steps:
            if action is None:
                time.sleep(0.6)  # 等后台刷新真正发出
                got = None
            else:
                got = action()
            ok, detail = verify(got)
            check(f"[{tag}] {label}", ok, detail)
    finally:
        stop(proc)


def main():
    for port in (DNS_A, DNS_B):
        threading.Thread(target=serve, args=(port,), daemon=True).start()
    time.sleep(0.3)
    workdir = tempfile.mkdtemp(prefix="dns-stale-")
    print(f"== rxray: {BIN}")

    one = [{"address": "127.0.0.1", "port": DNS_A}]

    def answered(expected_ttl=None, name="a.test", qid=0x5101):
        def verify(got):
            if got is None:
                return False, "没有应答"
            rcode, answers, ttl = got
            ok = rcode == 0 and answers == ["127.0.0.1"]
            if expected_ttl is not None:
                ok = ok and ttl == expected_ttl
            return ok, f"rcode={rcode} answers={answers} ttl={ttl}"
        return verify

    def dropped(_got):
        return _got is None, "超时（符合预期）" if _got is None else f"竟然有应答 {_got}"

    def count_is(port, want):
        def verify(_got):
            got = counts[port]
            return got == want, f"got={got}"
        return verify

    # 1) 缺省（不 serveStale）：过期后上游丢弃 → 没有应答，说明确实重新查了上游。
    def step_expire_default():
        state[DNS_A].update({"ttl": 1, "mode": "answer"})
        ask("a.test", 0x5100)
        time.sleep(1.3)
        state[DNS_A]["mode"] = "drop"
        return ask("a.test", 0x5101)

    run_case(workdir, "default-no-stale", {"servers": one}, [
        ("过期后重查上游（丢弃即无应答）", step_expire_default, dropped),
        ("上游共 2 次", None, count_is(DNS_A, 2)),
    ])

    # 2) serveStale：过期后先回旧地址（TTL 1），后台照旧发起刷新（被丢弃）。
    def step_stale():
        state[DNS_A].update({"ttl": 1, "mode": "answer"})
        ask("a.test", 0x5102)
        time.sleep(1.3)
        state[DNS_A]["mode"] = "drop"
        return ask("a.test", 0x5103)

    run_case(workdir, "serve-stale", {"servers": one, "serveStale": True}, [
        ("过期后回旧地址 TTL=1", step_stale, answered(1)),
        ("后台刷新也发了上游（共 2 次）", None, count_is(DNS_A, 2)),
    ])

    # 3) 未过期命中回「剩余 TTL」，不是原始 TTL。
    def step_remaining():
        state[DNS_A].update({"ttl": 5, "mode": "answer"})
        first = ask("a.test", 0x5104)
        time.sleep(2.1)
        second = ask("a.test", 0x5105)
        return (first, second)

    def verify_remaining(got):
        first, second = got
        if first is None or second is None:
            return False, f"first={first} second={second}"
        ttl1, ttl2 = first[2], second[2]
        return (ttl1 == 5 and 1 <= ttl2 <= 4), f"ttl1={ttl1} ttl2={ttl2}"

    run_case(workdir, "remaining-ttl", {"servers": one}, [
        ("首次 5、二次为剩余值", step_remaining, verify_remaining),
        ("只问了一次上游", None, count_is(DNS_A, 1)),
    ])

    # 4) serveExpiredTTL 窗口内可 stale，窗口外不行。
    def step_window_in():
        state[DNS_A].update({"ttl": 1, "mode": "answer"})
        ask("a.test", 0x5106)
        time.sleep(2.2)
        state[DNS_A]["mode"] = "drop"
        return ask("a.test", 0x5107)

    run_case(workdir, "stale-window-in", {"servers": one, "serveStale": True,
                                          "serveExpiredTTL": 5}, [
        ("过期 2 秒、窗口 5 秒：仍回旧地址", step_window_in, answered(1)),
    ])

    def step_window_out():
        state[DNS_A].update({"ttl": 1, "mode": "answer"})
        ask("a.test", 0x5108)
        time.sleep(3.2)
        state[DNS_A]["mode"] = "drop"
        return ask("a.test", 0x5109)

    run_case(workdir, "stale-window-out", {"servers": one, "serveStale": True,
                                           "serveExpiredTTL": 1}, [
        ("过期 3 秒、窗口 1 秒：不 stale，重查失败", step_window_out, dropped),
    ])

    # 5) server 级 serveStale=false 覆盖顶层 true。
    def step_server_off():
        state[DNS_A].update({"ttl": 1, "mode": "answer"})
        ask("a.test", 0x510a)
        time.sleep(1.3)
        state[DNS_A]["mode"] = "drop"
        return ask("a.test", 0x510b)

    run_case(workdir, "server-off", {"servers": [{"address": "127.0.0.1", "port": DNS_A,
                                                  "serveStale": False}],
                                     "serveStale": True}, [
        ("server 级 false 关掉 stale", step_server_off, dropped),
    ])

    # 6) server 级 serveExpiredTTL 覆盖顶层：顶层不限、server 限 1 秒。
    run_case(workdir, "server-ttl-override", {"servers": [{"address": "127.0.0.1", "port": DNS_A,
                                                           "serveExpiredTTL": 1}],
                                              "serveStale": True}, [
        ("server 的 1 秒窗口否掉 top 的不限", step_window_out, dropped),
    ])

    # 7) 类型错误：顶层 uint32 / server 级 *uint32。
    path = os.path.join(workdir, "bad-top.json")
    with open(path, "w") as f:
        json.dump(config({"servers": one, "serveExpiredTTL": "30"}), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    out = (p.stdout + p.stderr).strip()
    check("[bad-top] 启动被拒 rc=23", p.returncode == 23, f"rc={p.returncode}")
    check("[bad-top] 错误文案",
          "json: cannot unmarshal string into Go struct field Config.dns.serveExpiredTTL of type uint32" in out,
          out.splitlines()[-1][:160] if out else "")

    path = os.path.join(workdir, "bad-server.json")
    with open(path, "w") as f:
        json.dump(config({"servers": [{"address": "127.0.0.1", "port": DNS_A,
                                       "serveExpiredTTL": -1}]}), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    out = (p.stdout + p.stderr).strip()
    check("[bad-server] 启动被拒 rc=23", p.returncode == 23, f"rc={p.returncode}")
    check("[bad-server] 错误文案", "failed to parse name server:" in out,
          out.splitlines()[-1][:160] if out else "")

    ok = sum(1 for _n, o, _d in results if o)
    print(f"\nRESULT ok={ok} fail={len(results) - ok}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
