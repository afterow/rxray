#!/usr/bin/env python3
"""`log.dnsLog` 的运行期落地（批次 368）。

断言：
  1. DNSLog 写到 **access** 目标（不是 error）：access 文件里出现 DNSLog 行，error 文件没有；
  2. `got answer:` 行格式：`UDP:<addr> got answer: <domain>. -> [<ip>] <go-duration>`；
  3. 同一域名第二次查询命中缓存：`UDP:<addr> cache HIT: <domain>. -> [<ip>]`，不带耗时；
  4. `dnsLog: false` 时不写任何 DNSLog 行（access 文件为空）。
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET", os.path.join(ROOT, "bin"))
sys.path.insert(0, ROOT)
import dns_outbound as D  # noqa: E402

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def write_cfg(tmp, socks, dnsport, acc, err, dns_log, serve_stale=False):
    cfg = {
        "log": {"loglevel": "warning", "dnsLog": dns_log, "access": acc, "error": err},
        "dns": {
            "servers": [{"address": "127.0.0.1", "port": dnsport}],
            "queryStrategy": "UseIP",
            "serveStale": serve_stale,
        },
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": socks,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {
                "tag": "dns-out",
                "protocol": "dns",
                "settings": {"address": "127.0.0.1", "port": dnsport, "nonIPQuery": "skip"},
            },
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"}],
        },
    }
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, dir=tmp)
    json.dump(cfg, f)
    f.close()
    return f.name


def run_case(tmp, tag, socks, dnsport, dns_log, twice, serve_stale=False, gap=0.3, ttl=30):
    acc = os.path.join(tmp, f"{tag}-acc.log")
    err = os.path.join(tmp, f"{tag}-err.log")
    cfg = write_cfg(tmp, socks, dnsport, acc, err, dns_log, serve_stale)
    up = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "e2e", "dns_server.py"), str(dnsport), "127.0.0.1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=dict(os.environ, DNS_TTL=str(ttl)),
    )
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    p = subprocess.Popen([BIN, "run", "-c", cfg], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    try:
        time.sleep(1.5)
        ctl, relay = D.socks_udp(socks)
        D.udp_query(relay, ("8.8.8.8", 53), D.build_query("example.com", 1))
        ctl.close()
        if twice:
            time.sleep(gap)
            ctl2, relay2 = D.socks_udp(socks)
            D.udp_query(relay2, ("8.8.8.8", 53), D.build_query("example.com", 1))
            ctl2.close()
        time.sleep(0.6)
        return (open(acc).read() if os.path.exists(acc) else "", open(err).read() if os.path.exists(err) else "")
    finally:
        p.terminate()
        up.terminate()
        try:
            p.wait(timeout=5)
            up.wait(timeout=5)
        except Exception:
            p.kill()
            up.kill()


def main():
    tmp = tempfile.mkdtemp(prefix="dnslog-")
    acc, err = run_case(tmp, "on", 18531, 15371, True, True)
    m = re.search(r"^UDP:127\.0\.0\.1:15371 got answer: example\.com\. -> \[127\.0\.0\.1\] (\d+(?:\.\d+)?(?:ns|µs|ms|s))$", acc, re.M)
    check("got-answer-line", m is not None, acc)
    check("got-answer-go-duration", m is not None and re.match(r"^\d+(\.\d+)?(ns|µs|ms|s)$", m.group(1)), m.group(1) if m else "")
    check(
        "socks-udp-access-line",
        re.search(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} from udp:127\.0\.0\.1:\d+ accepted udp:8\.8\.8\.8:53 \[socks -> dns-out\]$", acc, re.M)
        is not None,
        acc,
    )
    check(
        "dns-client-access-line",
        re.search(
            r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} from DNS accepted udp:127\.0\.0\.1:15371 \[xray\.system\.[0-9a-f-]{36} >> direct\]$",
            acc,
            re.M,
        )
        is not None,
        acc,
    )
    hit = re.search(r"^UDP:127\.0\.0\.1:15371 cache HIT: example\.com\. -> \[127\.0\.0\.1\]$", acc, re.M)
    check("cache-hit-line", hit is not None, acc)
    check("dnslog-not-in-error", "cache HIT:" not in err and "got answer:" not in err, err)

    acc3, _ = run_case(tmp, "stale", 18533, 15373, True, True, serve_stale=True, gap=1.8, ttl=1)
    check(
        "cache-optimiste-line",
        re.search(r"^UDP:127\.0\.0\.1:15373 cache OPTIMISTE: example\.com\. -> \[127\.0\.0\.1\]$", acc3, re.M) is not None,
        acc3,
    )

    acc2, _ = run_case(tmp, "off", 18532, 15372, False, True)
    check("dnslog-off-writes-nothing", "got answer:" not in acc2 and "cache HIT:" not in acc2, acc2)

    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
