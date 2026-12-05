#!/usr/bin/env python3
"""批次 340 验收：`dns.queryStrategy`、`servers[].queryStrategy` 与 `useSystemHosts`。

覆盖官方 `app/dns`：
- 顶层 `queryStrategy`：`useip4` 关掉 AAAA、`useip6` 关掉 A（未开的那一族直接算
  NOERROR 空答，hosts 命中也要按族过滤）；
- `servers[].queryStrategy` 只能收窄（`useip4` 与 `useip6` 交叉时启动报
  `no QueryStrategy available for …`，这条在 `settingsbuild` 里比文案）；
- `useSystemHosts`：把 `/etc/hosts` 并进静态表，配置里的 `hosts` 仍然先命中。

用法：python3 testenv/dns_strategy_e2e.py [binary]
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
SOCKS_PORT = 39108
DNS_A = 15371   # 127.0.0.1
SYS_HOST = "accounts.feishu.cn"   # /etc/hosts 里固定是 127.0.0.2

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def config(dns, servers):
    dns = dict(dns)
    dns.setdefault("servers", servers)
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


def ask(name, qtype, qid):
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        try:
            reply = base.udp_query(relay, ("8.8.8.8", 53), base.build_query(name, qtype, qid), timeout=6)
        except Exception:
            return ("timeout", [])
        _q, rcode, answers, _ttl = hd.parse_reply_ttl(reply)
        return (rcode, answers)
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


def case_useip4():
    rcode, answers = ask("a.test", 1, 0x5201)
    check("useip4：A 查询正常 → 127.0.0.1", rcode == 0 and answers == ["127.0.0.1"], f"{answers}")
    rcode, answers = ask("a.test", 28, 0x5202)
    check("useip4：AAAA 查询 → NOERROR 空答", rcode == 0 and answers == [], f"rcode={rcode} {answers}")


def case_useip6_hosts():
    rcode, answers = ask("v6.test", 28, 0x5203)
    check("useip6 + hosts：AAAA → ::1", rcode == 0 and answers == ["::1"], f"{answers}")
    rcode, answers = ask("v6.test", 1, 0x5204)
    check("useip6 + hosts：A 查询 → NOERROR 空答", rcode == 0 and answers == [], f"rcode={rcode} {answers}")


def case_system_hosts():
    # 官方 `StaticHosts.lookup` 把命中条目 OR 起来：配置 hosts 与 /etc/hosts 的同名条目
    # 会合并成一条应答（配置的在前）。
    rcode, answers = ask(SYS_HOST, 1, 0x5205)
    check(f"useSystemHosts：{SYS_HOST} → 9.9.9.9 + 127.0.0.2（合并）",
          rcode == 0 and answers == ["9.9.9.9", "127.0.0.2"], f"{answers}")


def case_system_hosts_v6():
    rcode, answers = ask("ip6-localhost", 28, 0x5206)
    check("useSystemHosts：ip6-localhost 的 AAAA → ::1", rcode == 0 and answers == ["::1"], f"{answers}")


def case_no_system_hosts():
    rcode, answers = ask(SYS_HOST, 1, 0x5207)
    check("未开 useSystemHosts：走上游（127.0.0.1）", rcode == 0 and answers == ["127.0.0.1"], f"{answers}")


def main():
    workdir = tempfile.mkdtemp(prefix="b340-dns-")
    # 批次 340 `useSystemHosts` 依赖 /etc/hosts 有 `accounts.feishu.cn → 127.0.0.2`。
    # 本机可能是干净的 K8s 镜像，启动前注入一行、退出时恢复。
    HOSTS_PATH = "/etc/hosts"
    MARKER = f"# rxray-e2e-b340: {SYS_HOST}\n"
    old_hosts = open(HOSTS_PATH).read() if os.path.exists(HOSTS_PATH) else ""
    inject = False
    can_inject = True
    if f" {SYS_HOST}\n" not in old_hosts and f" {SYS_HOST} " not in old_hosts and f"\t{SYS_HOST}" not in old_hosts:
        try:
            with open(HOSTS_PATH, "a") as f:
                f.write(f"127.0.0.2\t{SYS_HOST}\t{MARKER}")
            inject = True
        except PermissionError:
            can_inject = False
            print("  [skip] 无法写 /etc/hosts（需要 root），system-hosts 用例整条跳过")

    up = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                           str(DNS_A), "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    a = {"address": "127.0.0.1", "port": DNS_A}
    try:
        time.sleep(0.6)
        run_case(workdir, "useip4",
                 config({"queryStrategy": "useip4"}, [a]), case_useip4)
        run_case(workdir, "useip6-hosts",
                 config({"queryStrategy": "useip6", "hosts": {"v6.test": "::1"}}, [a]),
                 case_useip6_hosts)
        if can_inject:
            run_case(workdir, "system-hosts",
                     config({"useSystemHosts": True, "hosts": {SYS_HOST: "9.9.9.9"}}, [a]),
                     case_system_hosts)
        run_case(workdir, "system-hosts-v6",
                 config({"useSystemHosts": True}, [a]), case_system_hosts_v6)
        run_case(workdir, "no-system-hosts",
                 config({}, [a]), case_no_system_hosts)
    finally:
        up.terminate()
        try:
            up.wait(timeout=3)
        except subprocess.TimeoutExpired:
            up.kill()
        if inject:
            # 恢复 /etc/hosts
            try:
                open(HOSTS_PATH, "w").write(old_hosts)
            except Exception:
                pass
    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
