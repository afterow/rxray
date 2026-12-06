#!/usr/bin/env python3
"""批次 339 验收：`dns.servers[]` 的 `sortClients` 语义与 IP 过滤。

覆盖官方 `app/dns`：
- `skipFallback`：只参与域名规则命中，不参与兜底；
- `expectedIPs`/`expectIPs`：命中之外的地址被过滤，过滤空了就去问下一个 server；
  列表里带 `*`（`actPrior`）时只做优先、不命中也保留原答案；
- `unexpectedIPs`：反过来，命中的地址被剔除；`*`（`actUnprior`）同理；
- `finalQuery`：被选中后不再往后看（这里用一个不可达的 finalQuery server 验证：
  它排第一时后面的正常 server 不会被问到）。

用法：python3 testenv/dns_sortclients_e2e.py [binary]
"""
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_outbound as base  # noqa: E402
import dns_hosts_domains_e2e as hd  # noqa: E402

ROOT = base.ROOT
BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 12433
DNS_A = 15367   # 127.0.0.1
DNS_B = 15368   # 8.8.4.4
DEAD = 15370    # 没人监听

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def config(servers, **extra):
    dns = {"servers": servers, "queryStrategy": "UseIP"}
    dns.update(extra)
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


def ask(name, qid, timeout=6):
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        try:
            reply = base.udp_query(relay, ("8.8.8.8", 53), base.build_query(name, 1, qid), timeout=timeout)
        except Exception:
            return None
        return hd.parse_reply_ttl(reply)
    finally:
        ctl.close()


def answers_of(name, qid, timeout=6):
    r = ask(name, qid, timeout)
    return ("timeout", []) if r is None else (r[1], r[2])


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


def case_skip_fallback():
    rcode, answers = answers_of("other.test", 0x5101)
    check("skipFallback：兜底跳过该 server → 8.8.4.4", rcode == 0 and answers == ["8.8.4.4"], f"{answers}")
    rcode, answers = answers_of("a.test", 0x5102)
    check("skipFallback：域名命中时仍用它 → 127.0.0.1", rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def case_expected_mismatch():
    rcode, answers = answers_of("other.test", 0x5103)
    check("expectedIPs 不命中被过滤 → 下一个 server（8.8.4.4）", rcode == 0 and answers == ["8.8.4.4"], f"{answers}")


def case_expected_match():
    rcode, answers = answers_of("other.test", 0x5104)
    check("expectedIPs 命中（127.0.0.0/8）→ 保留 127.0.0.1", rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def case_expected_prior():
    rcode, answers = answers_of("other.test", 0x5105)
    check("expectedIPs 带 `*`：不命中也保留原答案（127.0.0.1）",
          rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def case_unexpected():
    rcode, answers = answers_of("other.test", 0x5106)
    check("unexpectedIPs 命中被剔除 → 下一个 server（8.8.4.4）", rcode == 0 and answers == ["8.8.4.4"], f"{answers}")


def case_unexpected_prior():
    rcode, answers = answers_of("other.test", 0x5107)
    check("unexpectedIPs 带 `*`：剔完为空则保留原答案（127.0.0.1）",
          rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def case_final_query():
    rcode, answers = answers_of("other.test", 0x5108, timeout=8)
    check("finalQuery：不可达 server 排第一时不再问后面的 server（无应答）",
          rcode == "timeout" and answers == [], f"{rcode} {answers}")


def main():
    workdir = tempfile.mkdtemp(prefix="b339-dns-")
    up_a = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                             str(DNS_A), "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up_b = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                             str(DNS_B), "8.8.4.4"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    a = {"address": "127.0.0.1", "port": DNS_A}
    b = {"address": "127.0.0.1", "port": DNS_B}
    try:
        time.sleep(0.6)
        run_case(workdir, "skip-fallback",
                 config([dict(a, domains=["a.test"], skipFallback=True), b]), case_skip_fallback)
        run_case(workdir, "expected-mismatch",
                 config([dict(a, expectedIPs=["1.2.3.0/24"]), b]), case_expected_mismatch)
        run_case(workdir, "expected-match",
                 config([dict(a, expectedIPs=["127.0.0.0/8"]), b]), case_expected_match)
        run_case(workdir, "expected-prior",
                 config([dict(a, expectedIPs=["1.2.3.4", "*"]), b]), case_expected_prior)
        run_case(workdir, "unexpected",
                 config([dict(a, unexpectedIPs=["127.0.0.0/8"]), b]), case_unexpected)
        run_case(workdir, "unexpected-prior",
                 config([dict(a, unexpectedIPs=["1.2.3.4", "*"]), b]), case_unexpected_prior)
        run_case(workdir, "final-query",
                 config([{"address": "127.0.0.1", "port": DEAD, "finalQuery": True}, a]),
                 case_final_query)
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
