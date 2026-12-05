#!/usr/bin/env python3
"""批次 347 验收：`dns.disableCache`（顶层）与 `servers[].disableCache`（每服务器覆盖）。

官方 `app/dns/dns.go`：`disableCache := config.DisableCache; if ns.DisableCache != nil {
disableCache = *ns.DisableCache }`，再交给 `NewCacheController(name, disableCache, ...)`；
`cache_controller.go` 在 `disableCache` 时既不读该 client 的缓存也不写，而且缓存是**每个
client 一份**（`DnsServer` 各自持有一个 `CacheController`）。所以：
  1. 顶层 `disableCache: true` → 同名查询两次都打到上游；
  2. `servers[].disableCache: true`（顶层缺省）→ 同上；
  3. 顶层 true + 该 server 写 `false` → 覆盖回缓存，第二次不出网；
  4. 两个 server 各自的缓存互不共享：带 `disableCache` 的那个每次出网，另一个照常命中。

计数靠本脚本内置的 UDP DNS 服务（`TTL=30`、应答 `127.0.0.1`），每个端口一个计数器。

用法：python3 testenv/dns_disablecache_e2e.py [binary]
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

BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 39111
DNS_A = 15381
DNS_B = 15382

results = []
counts = {DNS_A: 0, DNS_B: 0}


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
        off = question_end(data, 12)
        question = data[12:off + 4]
        hdr = data[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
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


def ask(name, qid):
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        return base.udp_query(relay, ("8.8.8.8", 53),
                              base.build_query(name, 1, qid), timeout=6)
    finally:
        ctl.close()


def run_case(workdir, tag, dns, plan, expect_counts):
    """plan: [(qname, qid)] 依次发；expect_counts: {port: 期望出网次数}。"""
    counts[DNS_A] = 0
    counts[DNS_B] = 0
    path = os.path.join(workdir, f"{tag}.json")
    with open(path, "w") as f:
        json.dump(config(dns), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{tag}] -test 通过", p.returncode == 0,
          f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:100]}")
    if p.returncode != 0:
        return
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        check(f"[{tag}] socks 起监听", base.wait_port(SOCKS_PORT))
        for qname, qid in plan:
            try:
                rep = ask(qname, qid)
                _q, _f, rcode, answers = base.parse_reply(rep)
                check(f"[{tag}] {qname} 应答 127.0.0.1",
                      rcode == 0 and answers == ["127.0.0.1"],
                      f"rcode={rcode} answers={answers}")
            except Exception as e:  # noqa: BLE001
                check(f"[{tag}] {qname} 收到应答", False, repr(e))
        time.sleep(0.4)
        for port, want in expect_counts.items():
            got = counts[port]
            check(f"[{tag}] 端口 {port} 出网 {want} 次", got == want, f"got={got}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def run_reject(workdir, tag, dns, expect):
    path = os.path.join(workdir, f"{tag}.json")
    with open(path, "w") as f:
        json.dump(config(dns), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    out = (p.stdout + p.stderr).strip()
    check(f"[{tag}] 启动被拒 rc=23", p.returncode == 23, f"rc={p.returncode}")
    check(f"[{tag}] 错误文案", expect in out, out.splitlines()[-1][:160] if out else "")


def main():
    for port in (DNS_A, DNS_B):
        threading.Thread(target=serve, args=(port,), daemon=True).start()
    time.sleep(0.3)
    workdir = tempfile.mkdtemp(prefix="dns-disablecache-")
    print(f"== rxray: {BIN}")

    one = [{"address": "127.0.0.1", "port": DNS_A}]
    two = [("a.test", 0x5001), ("a.test", 0x5002)]

    # 1) 缺省不关缓存：同名两次 → 上游 1 次。
    run_case(workdir, "default", {"servers": one}, two, {DNS_A: 1})
    # 2) 顶层 disableCache：两次都出网。
    run_case(workdir, "top-true", {"servers": one, "disableCache": True}, two, {DNS_A: 2})
    # 3) 顶层缺省、server 自己关：两次都出网。
    run_case(workdir, "server-true",
             {"servers": [{"address": "127.0.0.1", "port": DNS_A, "disableCache": True}]},
             two, {DNS_A: 2})
    # 4) 顶层 true，server 写 false 覆盖回缓存：只出网 1 次。
    run_case(workdir, "server-false-overrides",
             {"servers": [{"address": "127.0.0.1", "port": DNS_A, "disableCache": False}],
              "disableCache": True}, two, {DNS_A: 1})
    # 5) 两个 server 各一份缓存：a.test 走 A（关缓存，2 次），b.test 走 B（缓存，1 次）。
    run_case(workdir, "per-server-cache",
             {"servers": [{"address": "127.0.0.1", "port": DNS_A, "domains": ["a.test"],
                           "skipFallback": True, "disableCache": True},
                          {"address": "127.0.0.1", "port": DNS_B}]},
             [("a.test", 0x5003), ("a.test", 0x5004), ("b.test", 0x5005), ("b.test", 0x5006)],
             {DNS_A: 2, DNS_B: 1})

    run_reject(workdir, "bad-top-type", {"servers": one, "disableCache": "yes"},
               "json: cannot unmarshal string into Go struct field Config.dns.disableCache of type bool")
    run_reject(workdir, "bad-server-type",
               {"servers": [{"address": "127.0.0.1", "port": DNS_A, "disableCache": "yes"}]},
               "infra/conf: failed to parse name server: "
               "{\"address\": \"127.0.0.1\", \"port\": 15381, \"disableCache\": \"yes\"}")

    ok = sum(1 for _n, o, _d in results if o)
    print(f"\nRESULT ok={ok} fail={len(results) - ok}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
