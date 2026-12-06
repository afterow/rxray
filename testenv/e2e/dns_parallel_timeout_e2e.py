#!/usr/bin/env python3
"""批次 341 验收：`dns.enableParallelQuery` 与 `servers[].timeoutMs`。

覆盖官方 `app/dns`：
- 串行模式下按 `sortClients` 顺序逐个问，慢 server 先答就等它；
- `servers[].timeoutMs` 覆盖默认 4s 超时，超时按「无应答」换下一个 server；
- `enableParallelQuery` 同时发，谁先拿到地址就用谁（快 server 先行返回）。

用法：python3 testenv/dns_parallel_timeout_e2e.py [binary]
"""
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_outbound as base  # noqa: E402
import dns_strategy_e2e as st  # noqa: E402

ROOT = base.ROOT
BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 12435
st.SOCKS_PORT = SOCKS_PORT  # st.config / st.ask 都读这个模块级常量
DNS_SLOW = 15372   # 9.9.9.9，延迟 2s
DNS_FAST = 15373   # 8.8.4.4，立即答

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def config(dns):
    return st.config(dns, [])
# st.config 会把 servers 塞进 dns；这里直接用完整 dns 字典。


def run_case(workdir, name, dns, body):
    path = os.path.join(workdir, f"{name}.json")
    with open(path, "w") as f:
        json.dump(st.config(dns, []), f)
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


def ask_timed(name, qid):
    start = time.time()
    rcode, answers = st.ask(name, 1, qid)
    return rcode, answers, time.time() - start


def case_serial_waits_slow():
    rcode, answers, elapsed = ask_timed("x.test", 0x5301)
    check("串行：慢 server 先答就等它（9.9.9.9）", rcode == 0 and answers == ["9.9.9.9"], f"{answers}")
    check("串行：耗时 >= 1.8s", elapsed >= 1.8, f"{elapsed:.2f}s")


def case_timeout_ms():
    rcode, answers, elapsed = ask_timed("x.test", 0x5302)
    check("timeoutMs=300：慢 server 超时后换下一个（8.8.4.4）",
          rcode == 0 and answers == ["8.8.4.4"], f"{answers}")
    check("timeoutMs=300：耗时 < 1.5s", elapsed < 1.5, f"{elapsed:.2f}s")


def case_parallel():
    rcode, answers, elapsed = ask_timed("x.test", 0x5303)
    check("enableParallelQuery：快 server 先返回（8.8.4.4）",
          rcode == 0 and answers == ["8.8.4.4"], f"{answers}")
    check("enableParallelQuery：耗时 < 1.5s（不等慢 server）", elapsed < 1.5, f"{elapsed:.2f}s")


def main():
    workdir = tempfile.mkdtemp(prefix="b341-dns-")
    slow = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                             str(DNS_SLOW), "9.9.9.9", "2.0"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    fast = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                             str(DNS_FAST), "8.8.4.4"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    s = {"address": "127.0.0.1", "port": DNS_SLOW}
    f = {"address": "127.0.0.1", "port": DNS_FAST}
    try:
        time.sleep(0.6)
        run_case(workdir, "serial-slow", {"queryStrategy": "UseIP", "servers": [s, f]},
                 case_serial_waits_slow)
        run_case(workdir, "timeout-ms", {"queryStrategy": "UseIP", "servers": [dict(s, timeoutMs=300), f]},
                 case_timeout_ms)
        run_case(workdir, "parallel", {"queryStrategy": "UseIP", "enableParallelQuery": True, "servers": [s, f]},
                 case_parallel)
    finally:
        for p in (slow, fast):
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
