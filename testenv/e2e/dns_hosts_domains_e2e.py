#!/usr/bin/env python3
"""批次 338 验收：`dns.hosts` 静态映射与 `dns.servers[].domains` 选择（含 TTL）。

覆盖官方 `app/dns`：
- `hosts` 默认精确匹配（也可写 `full:`/`domain:`/`keyword:`），值可以是 IP、IP 数组、
  域名替换（`"b.test": "c.test"`）或 `"#3"` 这类 rCode；
- hosts 命中时不问上游，TTL 固定 10；上游记录用它自己的 TTL（测试里是 30）；
- `servers[].domains` 非空时该 server 只服务命中域名（`Domain_Substr` 语义），
  未命中的域名走「没有 domains 的」默认 server。

用法：python3 testenv/dns_hosts_domains_e2e.py [binary]
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_outbound as base  # noqa: E402

ROOT = base.ROOT
BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 12432
DNS_A = 15365
DNS_B = 15366

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def config(servers, hosts=None):
    dns = {"servers": servers, "queryStrategy": "UseIP"}
    if hosts is not None:
        dns["hosts"] = hosts
    return {
        "log": {"loglevel": "warning"},
        "dns": dns,
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": {"address": "127.0.0.1", "port": DNS_A}},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"},
                {"type": "field", "network": "tcp", "port": "53", "outboundTag": "dns-out"},
            ],
        },
    }


def skip_name(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def parse_reply_ttl(data):
    """返回 (id, rcode, answers[ip], ttl)。"""
    qid, flags = struct.unpack(">HH", data[0:4])
    rcode = flags & 0x0F
    qd, an = struct.unpack(">HH", data[4:8])
    off = 12
    for _ in range(qd):
        off = skip_name(data, off) + 4
    answers, ttl = [], None
    for _ in range(an):
        off = skip_name(data, off)
        rtype, _cls, rttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if ttl is None:
            ttl = rttl
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlen == 16:
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return qid, rcode, answers, ttl


def ask(name, qtype=1, qid=0x5001):
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        reply = base.udp_query(relay, ("8.8.8.8", 53), base.build_query(name, qtype, qid), timeout=6)
        return parse_reply_ttl(reply)
    finally:
        ctl.close()


def run_case(workdir, name, cfg, body):
    path = os.path.join(workdir, f"{name}.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{name}] config passes -test", p.returncode == 0,
          f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:80]}")
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        check(f"[{name}] socks inbound up", base.wait_port(SOCKS_PORT))
        body()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def case_hosts_ip():
    _qid, rcode, answers, ttl = ask("a.test", 1, 0x5002)
    check("hosts 命中 IP：a.test → 1.2.3.4", rcode == 0 and answers == ["1.2.3.4"], f"{answers}")
    check("hosts 命中 IP：TTL 固定 10", ttl == 10, f"ttl={ttl}")


def case_hosts_domain():
    _qid, rcode, answers, _ttl = ask("b.test", 1, 0x5003)
    check("hosts 域名替换：b.test → c.test → 5.6.7.8", rcode == 0 and answers == ["5.6.7.8"], f"{answers}")


def case_hosts_rcode():
    _qid, rcode, answers, _ttl = ask("blocked.test", 1, 0x5004)
    check("hosts `#3`：blocked.test → NXDOMAIN(3)", rcode == 3 and answers == [], f"rcode={rcode}")


def case_server_domains():
    _q, rcode, answers, ttl = ask("a.test", 1, 0x5005)
    check("servers[].domains 命中：a.test → 8.8.4.4", rcode == 0 and answers == ["8.8.4.4"], f"{answers}")
    check("servers[].domains：上游 TTL 原样带回（30）", ttl == 30, f"ttl={ttl}")
    _q, rcode, answers, _ttl = ask("other.test", 1, 0x5006)
    check("servers[].domains 未命中：other.test → 默认 server（127.0.0.1）",
          rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def main():
    workdir = tempfile.mkdtemp(prefix="b338-dns-")
    up_a = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                             str(DNS_A), "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up_b = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                             str(DNS_B), "8.8.4.4"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    default = [{"address": "127.0.0.1", "port": DNS_A}]
    try:
        time.sleep(0.6)
        run_case(workdir, "hosts-ip",
                 config(default, {"a.test": "1.2.3.4"}), case_hosts_ip)
        run_case(workdir, "hosts-domain",
                 config(default, {"b.test": "c.test", "c.test": "5.6.7.8"}), case_hosts_domain)
        run_case(workdir, "hosts-rcode",
                 config(default, {"blocked.test": "#3"}), case_hosts_rcode)
        # 顺序刻意让默认 server 在前：a.test 命中 `domains` 应当被提前，
        # other.test 走配置顺序里的第一个。
        run_case(workdir, "server-domains",
                 config(default + [{"address": "127.0.0.1", "port": DNS_B, "domains": ["a.test"]}],
                        None), case_server_domains)
    finally:
        for p in (up_a, up_b):
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
