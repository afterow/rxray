#!/usr/bin/env python3
"""批次 342 验收：`expectedIPs`/`unexpectedIPs` 里的 `geoip:` / `ext:` 规则接真实数据。

覆盖官方 `common/geodata`：
- `geoip:<code>` 等价 `ext:geoip.dat:<code>`，Build 期就 `checkFile` 校验 code；
- 规则里的 CIDR 来自 `XRAY_LOCATION_ASSET` 下的 `geoip.dat`，实际参与 IP 过滤；
- `!geoip:` 反向、条目自身 `reverse_match`。

用法：python3 testenv/dns_geoip_e2e.py [binary]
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
import dns_sortclients_e2e as sc  # noqa: E402

ROOT = base.ROOT
BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 12440
DNS_A = 15378   # 1.2.4.8（CN）
DNS_B = 15379   # 8.8.4.4（非 CN）
DNS_P = 15380   # 127.0.0.1（PRIVATE）

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


sc.SOCKS_PORT = SOCKS_PORT


def config(servers):
    return sc.config(servers)


def answers_of(name, qid, timeout=6):
    r = sc.ask(name, qid, timeout)
    return ("timeout", []) if r is None else (r[1], r[2])


def case_expected_cn():
    rcode, answers = answers_of("other.test", 0x5201)
    check("expectedIPs geoip:cn 命中 1.2.4.8 → 保留", rcode == 0 and answers == ["1.2.4.8"], f"{answers}")


def case_expected_cn_miss():
    rcode, answers = answers_of("other.test", 0x5202)
    check("expectedIPs geoip:cn 过滤 8.8.4.4 → 下一个 server 127.0.0.1",
          rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def case_unexpected_cn():
    rcode, answers = answers_of("other.test", 0x5203)
    check("unexpectedIPs geoip:cn 剔除 1.2.4.8 → 下一个 server 8.8.4.4",
          rcode == 0 and answers == ["8.8.4.4"], f"{answers}")


def case_reverse():
    rcode, answers = answers_of("other.test", 0x5204)
    check("expectedIPs !geoip:cn（反向）保留 8.8.4.4", rcode == 0 and answers == ["8.8.4.4"], f"{answers}")


def case_private():
    rcode, answers = answers_of("other.test", 0x5205)
    check("expectedIPs ext:geoip.dat:private 命中 127.0.0.1",
          rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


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


def build_error(workdir, rule):
    cfg = config([{"address": "127.0.0.1", "port": DNS_A, "expectedIPs": [rule]}])
    path = os.path.join(workdir, "bad.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    out = (p.stdout + p.stderr)
    line = [l for l in out.splitlines() if "Failed to start" in l or "failed to" in l]
    return p.returncode, (line[0].strip() if line else "")


def case_build_errors(workdir):
    rc, msg = build_error(workdir, "geoip:zz")
    check("geoip:zz：Build 期 check code 失败",
          rc != 0 and "illegal ip rule: geoip:zz" in msg
          and "failed to check code ZZ from geoip.dat > EOF" in msg, msg[:120])
    rc, msg = build_error(workdir, "ext:geoip.dat:zz")
    check("ext:geoip.dat:zz：同样的 check code 失败",
          rc != 0 and "failed to check code ZZ from geoip.dat > EOF" in msg, msg[:120])
    rc, msg = build_error(workdir, "geoip:")
    check("geoip: 空 code → empty code", rc != 0 and "empty code" in msg, msg[:120])


def main():
    workdir = tempfile.mkdtemp(prefix="b342-dns-geoip-")
    procs = [subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                               str(port), ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for port, ip in ((DNS_A, "1.2.4.8"), (DNS_B, "8.8.4.4"), (DNS_P, "127.0.0.1"))]
    a = {"address": "127.0.0.1", "port": DNS_A}
    b = {"address": "127.0.0.1", "port": DNS_B}
    p = {"address": "127.0.0.1", "port": DNS_P}
    try:
        time.sleep(0.6)
        run_case(workdir, "expected-cn",
                 config([dict(a, expectedIPs=["geoip:cn"]), p]), case_expected_cn)
        run_case(workdir, "expected-cn-miss",
                 config([dict(b, expectedIPs=["geoip:cn"]), p]), case_expected_cn_miss)
        run_case(workdir, "unexpected-cn",
                 config([dict(a, unexpectedIPs=["geoip:CN"]), b]), case_unexpected_cn)
        run_case(workdir, "reverse",
                 config([dict(b, expectedIPs=["!geoip:cn"]), a]), case_reverse)
        run_case(workdir, "private",
                 config([dict(p, expectedIPs=["ext:geoip.dat:private"]), b]), case_private)
        case_build_errors(workdir)
    finally:
        for proc in procs:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
