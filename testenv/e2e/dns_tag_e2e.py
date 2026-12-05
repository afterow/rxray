#!/usr/bin/env python3
"""批次 349 验收：`dns.tag` / `servers[].tag` 与 dns 出站的 `IsOwnLink` 自环检测。

官方 `app/dns/dns.go`：`defaultTag := config.Tag`，为空则 `generateRandomTag()`；每个 client 的
`tag := defaultTag`，`servers[].tag` 非空时覆盖。`DNS.IsOwnLink(ctx)` 拿 `session.InboundFromContext(ctx).Tag`
跟所有 client 的 tag 比，命中即真；`proxy/dns` 的 `Process` 里命中就把报文原样写给上游（不本地作答），
防止「dns 出站 → 自己的入站 → 又回到 dns 出站」的死循环。

本脚本的可观测差异：dns 服务器 A 回 `127.0.0.1`（本地作答路径），dns 出站 `settings.address` 指向上游 B 回
`9.9.9.9`（转发路径）。看到 `9.9.9.9` 就说明走了 IsOwnLink 转发。

用法：python3 testenv/dns_tag_e2e.py [binary]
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
SOCKS_PORT = 39113
DNS_A = 15385
DNS_B = 15386

results = []
counts = {DNS_A: 0, DNS_B: 0}
answers = {DNS_A: "127.0.0.1", DNS_B: "9.9.9.9"}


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
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(answers[port])
        sock.sendto(hdr + question + ans, peer)


def config(dns, socks_tag="socks"):
    return {
        "log": {"loglevel": "warning"},
        "dns": dns,
        "inbounds": [{"tag": socks_tag, "listen": "127.0.0.1", "port": SOCKS_PORT,
                      "protocol": "socks", "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}},
                      {"tag": "dns-out", "protocol": "dns",
                       "settings": {"address": "127.0.0.1", "port": DNS_B},
                       "streamSettings": {"sockopt": {"dialerProxy": "direct"}}}],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "network": "udp", "port": "53",
                               "outboundTag": "dns-out"}]},
    }


def ask(qid):
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        rep = base.udp_query(relay, ("8.8.8.8", 53), base.build_query("a.test", 1, qid), timeout=4)
    except Exception as e:  # noqa: BLE001
        return ("ERR", repr(e))
    finally:
        ctl.close()
    _q, rcode, ips, _ttl = hd.parse_reply_ttl(rep)
    return (rcode, ips)


def run_case(workdir, tag, dns, socks_tag, expect_ips, expect_counts):
    counts[DNS_A] = 0
    counts[DNS_B] = 0
    path = os.path.join(workdir, f"{tag}.json")
    with open(path, "w") as f:
        json.dump(config(dns, socks_tag), f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{tag}] -test 通过", p.returncode == 0,
          f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:100]}")
    if p.returncode != 0:
        return
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        check(f"[{tag}] socks 起监听", base.wait_port(SOCKS_PORT))
        got = ask(0x5201)
        check(f"[{tag}] 应答 {expect_ips}", got == (0, [expect_ips]), str(got))
        time.sleep(0.4)
        for port, want in expect_counts.items():
            check(f"[{tag}] 端口 {port} 收到 {want} 次", counts[port] == want, f"got={counts[port]}")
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
    workdir = tempfile.mkdtemp(prefix="dns-tag-")
    print(f"== rxray: {BIN}")

    # 1) 入站 tag 与 client tag 不同：照常本地作答。
    run_case(workdir, "not-own-link",
             {"servers": [{"address": "127.0.0.1", "port": DNS_A, "tag": "my-in"}]},
             "socks", "127.0.0.1", {DNS_A: 1, DNS_B: 0})

    # 2) 入站 tag == servers[].tag：原样转发给 settings.address（B 的 9.9.9.9）。
    run_case(workdir, "own-link",
             {"servers": [{"address": "127.0.0.1", "port": DNS_A, "tag": "my-in"}]},
             "my-in", "9.9.9.9", {DNS_A: 0, DNS_B: 1})

    # 3) servers[].tag 缺省 → 继承顶层 dns.tag。
    run_case(workdir, "top-tag",
             {"tag": "my-in", "servers": [{"address": "127.0.0.1", "port": DNS_A}]},
             "my-in", "9.9.9.9", {DNS_A: 0, DNS_B: 1})

    # 4) servers[].tag 非空时覆盖顶层：顶层命中也不转发。
    run_case(workdir, "server-tag-overrides-top",
             {"tag": "my-in", "servers": [{"address": "127.0.0.1", "port": DNS_A, "tag": "other"}]},
             "my-in", "127.0.0.1", {DNS_A: 1, DNS_B: 0})

    # 5) 任一 client 的 tag 命中即可（官方遍历所有 client）。
    run_case(workdir, "any-server-matches",
             {"servers": [{"address": "127.0.0.1", "port": DNS_A, "tag": "x"},
                          {"address": "127.0.0.1", "port": DNS_A, "tag": "my-in"}]},
             "my-in", "9.9.9.9", {DNS_A: 0, DNS_B: 1})

    run_reject(workdir, "bad-top-tag", {"tag": 123, "servers": ["1.1.1.1"]},
               "json: cannot unmarshal number into Go struct field Config.dns.tag of type string")
    run_reject(workdir, "bad-server-tag", {"servers": [{"address": "1.1.1.1", "tag": 5}]},
               "infra/conf: failed to parse name server: {\"address\": \"1.1.1.1\", \"tag\": 5}")

    ok = sum(1 for _n, o, _d in results if o)
    print(f"\nRESULT ok={ok} fail={len(results) - ok}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
