#!/usr/bin/env python3
"""批次 336 验收：`dns` 出站 `rules[]` 的运行时决策。

覆盖官方 `proxy/dns` 的 `applyRules`：
- `drop`：命中即丢弃（客户端超时）；
- `return`：按 `rCode` 应答（例如 3 = NXDOMAIN）；
- `direct`：转给上游 DNS；
- `hijack`：A/AAAA 用 `dns.servers` 本地作答，其它类型回 `rCode` 空答；
- 没有命中任何规则时的默认：A/AAAA → hijack，其余 → `return` + rCode 0（NOERROR 空答）。

两条上游：`DNS_PORT`（`dns.servers`，答 127.0.0.1）与 `FWD_PORT`（`settings.address`，
答 8.8.4.4），用应答 IP 区分「本地解析」与「转发上游」。

用法：python3 testenv/dns_rules_e2e.py [binary]（缺省 target/debug/rxray）
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dns_outbound as base  # noqa: E402  复用报文构造/SOCKS 工具

ROOT = base.ROOT
BIN = sys.argv[1] if len(sys.argv) > 1 else base.BIN
SOCKS_PORT = 39105
DNS_PORT = 15363
FWD_PORT = 15364

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def config(rules=None):
    settings = {"address": "127.0.0.1", "port": FWD_PORT}
    if rules is not None:
        settings["rules"] = rules
    return {
        "log": {"loglevel": "warning"},
        # 官方 `dns.servers` 不接受 "1.1.1.1:5353" 这种带端口的字符串（会当 URL 解析并报
        # `first path segment in URL cannot contain colon`），要写对象形式。
        "dns": {"servers": [{"address": "127.0.0.1", "port": DNS_PORT}],
                "queryStrategy": "UseIP"},
        "inbounds": [{
            "tag": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": settings},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"},
                {"type": "field", "network": "tcp", "port": "53", "outboundTag": "dns-out"},
            ],
        },
    }


def ask(name, qtype, qid, timeout=4.0):
    """每条查询单独开一个 SOCKS UDP associate。

    官方 `dns` 出站应答一条 `return`/`hijack` 之后，再在同一个 associate 上发第二条查询
    就不会有回应（实测），所以逐条新建连接才能和官方对得上；rxray 本身支持复用。
    """
    ctl, relay = base.socks_udp(SOCKS_PORT)
    try:
        reply = base.udp_query(relay, ("8.8.8.8", 53), base.build_query(name, qtype, qid),
                               timeout=timeout)
        return base.parse_reply(reply)
    finally:
        ctl.close()


def run_case(workdir, name, rules, body, servers=None):
    path = os.path.join(workdir, f"rules-{name}.json")
    cfg = config(rules)
    if servers is not None:
        cfg["dns"]["servers"] = servers
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)
    check(f"[{name}] config passes -test", p.returncode == 0,
          f"rc={p.returncode} {(p.stdout + p.stderr).strip()[:80]}")
    proc = subprocess.Popen([BIN, "run", "-c", path], cwd=workdir,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        check(f"[{name}] socks inbound up", base.wait_port(SOCKS_PORT))
        body(proc)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def case_drop(_):
    try:
        qid, _flags, rcode, _a = ask("drop.test", 16, 0x1001)
        check("TXT 命中 drop → 无应答", False, f"got rcode={rcode}")
    except socket.timeout:
        check("TXT 命中 drop → 无应答", True)


def case_return(_):
    qid, _f, rcode, _a = ask("nx.test", 16, 0x1002)
    check("TXT nx.test → NXDOMAIN(3)", qid == 0x1002 and rcode == 3, f"rcode={rcode}")
    qid, _f, rcode, answers = ask("other.test", 16, 0x1003)
    check("TXT other.test → 默认 NOERROR(0) 空答", qid == 0x1003 and rcode == 0 and answers == [],
          f"rcode={rcode} {answers}")


def case_direct(_):
    qid, _f, rcode, answers = ask("up.test", 1, 0x1004)
    check("A up.test → 转发上游（8.8.4.4）", rcode == 0 and answers == ["8.8.4.4"], f"{answers}")


def case_hijack(_):
    qid, _f, rcode, answers = ask("local.test", 1, 0x1005)
    check("A local.test → 本地解析（127.0.0.1）", rcode == 0 and answers == ["127.0.0.1"], f"{answers}")
    qid, _f, rcode, answers = ask("local.test", 16, 0x1006)
    check("TXT local.test → hijack 非 A/AAAA 回空答", rcode == 0 and answers == [], f"rcode={rcode} {answers}")


def case_hijack_fail(_):
    # 上游没人监听：官方 `handleIPQuery` 拿到 rCode 0 + 空结果 + 非 EmptyResponse 错误时
    # 直接返回、不给客户端任何应答，所以这里期望超时。
    try:
        qid, _f, rcode, _a = ask("dead.test", 1, 0x1009)
        check("A 命中 hijack 但上游不可达 → 无应答", False, f"got rcode={rcode}")
    except socket.timeout:
        check("A 命中 hijack 但上游不可达 → 无应答", True)


def case_default(_):
    qid, _f, rcode, answers = ask("example.com", 1, 0x1007)
    check("无规则：A → 本地解析", rcode == 0 and answers == ["127.0.0.1"], f"{answers}")
    qid, _f, rcode, answers = ask("example.com", 16, 0x1008)
    check("无规则：TXT → NOERROR 空答（不是 REFUSED）", rcode == 0 and answers == [], f"rcode={rcode}")


def main():
    workdir = tempfile.mkdtemp(prefix="b336-dns-rules-")
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN}")
        return 2
    up1 = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                            str(DNS_PORT), "127.0.0.1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    up2 = subprocess.Popen([sys.executable, os.path.join(ROOT, "testenv", "e2e", "dns_server.py"),
                            str(FWD_PORT), "8.8.4.4"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.6)
        run_case(workdir, "drop", [{"action": "drop", "qType": 16}], case_drop)
        run_case(workdir, "return", [{"action": "return", "qType": 16, "rCode": 3,
                                      "domain": ["nx.test"]}], case_return)
        run_case(workdir, "direct", [{"action": "direct", "domain": ["up.test"]}], case_direct)
        run_case(workdir, "hijack", [{"action": "hijack", "domain": ["local.test"]}], case_hijack)
        run_case(workdir, "hijack-fail", [{"action": "hijack", "domain": ["dead.test"]}],
                 case_hijack_fail, servers=[{"address": "127.0.0.1", "port": 15999}])
        run_case(workdir, "default", None, case_default)
    finally:
        for p in (up1, up2):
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
