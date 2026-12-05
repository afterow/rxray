#!/usr/bin/env python3
"""`-dump` 解码期类型校验的 section 扩展端到端（批次 319/320）。

官方 `run -dump` 的 `serial.DecodeJSONConfig` 会解析整个 `conf.Config` 结构体树，
因此 dns / policy / observatory / burstObservatory / geodata / metrics / version /
reverse 这些 section 里的类型错同样在 dump 路径上 rc 23。本脚本逐条比较 rxray
与官方二进制的 rc / stdout / stderr，要求逐字节一致。

  1  `[sec-dns-clientip]`        dns.clientIp 传数字（*Address 的 invalid address 链，char 1）
  2  `[sec-dns-servers-obj]`     dns.servers 传对象（[]*conf.NameServerConfig）
  3  `[sec-dns-ns-port]`         servers[0].port 传浮点（failed to parse name server）
  4  `[sec-dns-ns-addr]`         servers[0].address 传整数（Address 只接受字符串）
  5  `[sec-dns-ns-domains-null]` servers[0].domains 元素传 null（[]string 解成空串）
  6  `[sec-dns-hosts-bad]`       dns.hosts 的值传对象（invalid DNS hosts）
  7  `[sec-dns-hosts-arr]`       dns.hosts 的值为数组，dump 里 HostAddress 落成 {}
  8  `[sec-policy-level]`        policy.levels.0 传数字（无 Go struct field 前缀）
  9  `[sec-policy-field]`        policy.levels.0.bufferSize 传字符串
  10 `[sec-obs-selector]`        observatory.subjectSelector 元素传数字（无前缀）
  11 `[sec-bobs-sampling]`       burstObservatory.pingConfig.sampling 传字符串（int）
  12 `[sec-bobs-interval]`       burstObservatory.pingConfig.interval 传数字
  13 `[sec-geodata-assets]`      geodata.assets 元素传数字
  14 `[sec-geodata-url]`         geodata.assets[0].url 传数字
  15 `[sec-metrics-listen]`      metrics.listen 传数组
  16 `[sec-version-min]`         version.min 传数字
  17 `[sec-reverse-bridges]`     reverse.bridges 元素传字符串
  18 `[sec-reverse-portal]`      reverse.portals[0].domain 传数字
  19 `[sec-routing-selector-null]` balancers[0].selector 元素传 null（先解成空串，再撞 strategy）
  20 `[sec-ok]`                  合法 section 组合照常 dump（两边 rc0 且输出一致）
  21 `[sec-api-not-obj]`         api 传数字（conf.APIConfig）
  22 `[sec-geodata-not-obj]`     geodata 传数组（conf.GeodataConfig）
  23 `[sec-metrics-not-obj]`     metrics 传字符串（conf.MetricsConfig）
  24 `[sec-version-not-obj]`     version 传布尔（conf.VersionConfig）
  25 `[sec-reverse-not-obj]`     reverse 传浮点（conf.ReverseConfig）
  26 `[sec-fakedns-bad]`         fakeDns.poolSize 传字符串（invalid fakedns config）
  27 `[sec-fakedns-num]`          fakeDns 传数字（invalid fakedns config）
  28 `[sec-fakedns-ok]`           fakeDns 两种合法形态（对象 / 数组）
  29 `[sec-log-null]`             log.dnsLog 传 null（bool 零值）
  30 `[sec-policy-null]`          policy.levels.0 与 system 传 null（nil 指针）
  31 `[sec-dns-hosts-null]`       dns.hosts 的值为 null（nil HostAddress，dump 丢弃）
  32 `[sec-reverse-null-el]`      reverse.bridges 元素传 null（值切片 → 零值对象）

全部用例走配置期路径，无网络依赖。
"""
import json
import os
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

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


def run(bin_path, args):
    return subprocess.run([bin_path] + args, env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                          capture_output=True, text=True, timeout=60)


CASES = [
    ("sec-dns-clientip", {"dns": {"clientIp": 5}}),
    ("sec-dns-servers-obj", {"dns": {"servers": {}}}),
    ("sec-dns-ns-port", {"dns": {"servers": [{"address": "1.1.1.1", "port": 1.5}]}}),
    ("sec-dns-ns-addr", {"dns": {"servers": [{"address": 5}]}}),
    ("sec-dns-ns-domains-null", {"dns": {"servers": [{"address": "1.1.1.1", "domains": [None]}]}}),
    ("sec-dns-hosts-bad", {"dns": {"hosts": {"a.com": {"x": 1}}}}),
    ("sec-dns-hosts-arr", {"dns": {"hosts": {"a.com": ["1.2.3.4"]}}}),
    ("sec-policy-level", {"policy": {"levels": {"0": 5}}}),
    ("sec-policy-field", {"policy": {"levels": {"0": {"bufferSize": "4"}}}}),
    ("sec-obs-selector", {"observatory": {"subjectSelector": [1]}}),
    ("sec-bobs-sampling", {"burstObservatory": {"pingConfig": {"sampling": "5"}}}),
    ("sec-bobs-interval", {"burstObservatory": {"pingConfig": {"interval": 5}}}),
    ("sec-geodata-assets", {"geodata": {"assets": [5]}}),
    ("sec-geodata-url", {"geodata": {"assets": [{"url": 5}]}}),
    ("sec-metrics-listen", {"metrics": {"listen": []}}),
    ("sec-version-min", {"version": {"min": 5}}),
    ("sec-reverse-bridges", {"reverse": {"bridges": ["x"]}}),
    ("sec-reverse-portal", {"reverse": {"portals": [{"domain": 5}]}}),
    ("sec-routing-selector-null",
     {"routing": {"balancers": [{"tag": "b", "selector": [None], "strategy": "leastPing"}]}}),
    ("sec-api-not-obj", {"api": 1}),
    ("sec-geodata-not-obj", {"geodata": []}),
    ("sec-metrics-not-obj", {"metrics": "x"}),
    ("sec-version-not-obj", {"version": True}),
    ("sec-reverse-not-obj", {"reverse": 1.5}),
    ("sec-fakedns-bad", {"fakeDns": {"ipPool": "10.0.0.0/8", "poolSize": "5"}}),
    ("sec-fakedns-num", {"fakeDns": 5}),
    ("sec-fakedns-ok", {"fakeDns": [{"ipPool": "10.0.0.0/8", "poolSize": 10},
                                    {"ipPool": "10.1.0.0/16", "poolSize": 1}]}),
    ("sec-log-null", {"log": {"logLevel": "warning", "dnsLog": None}}),
    ("sec-policy-null", {"policy": {"levels": {"0": None}, "system": None}}),
    ("sec-dns-hosts-null", {"dns": {"hosts": {"a.com": None, "b.com": "1.2.3.4"}}}),
    ("sec-reverse-null-el", {"reverse": {"bridges": [None, {"tag": "b", "domain": "d.com"}]}}),
    ("sec-ok", {
        "dns": {"servers": [{"address": "1.1.1.1", "domains": ["a.com"]}, "8.8.8.8"],
                "hosts": {"a.com": ["1.2.3.4"]}},
        "policy": {"levels": {"0": {"handshake": 5, "bufferSize": 4}}},
        "observatory": {"subjectSelector": ["a"], "probeURL": "https://gstatic.com/generate_204",
                        "probeInterval": "10s"},
        "burstObservatory": {"subjectSelector": ["a"],
                             "pingConfig": {"destination": "https://x", "connectivity": "http",
                                            "sampling": 5, "interval": "1m", "timeout": "5s"}},
        "geodata": {"cron": "0 0 3 * * *", "outbound": "direct",
                    "assets": [{"url": "https://x/a.dat", "file": "a.dat"}]},
        "metrics": {"tag": "m", "listen": "127.0.0.1:8080"},
        "version": {"min": "24.1.1", "max": "26.1.1"},
        "reverse": {"bridges": [{"tag": "b", "domain": "d.com"}],
                    "portals": [{"tag": "p", "domain": "p.com"}]},
        "outbounds": [{"tag": "d", "protocol": "freedom"}],
    }),
]


def main():
    tmp = tempfile.mkdtemp(prefix="sec-e2e-")
    for name, cfg in CASES:
        path = os.path.join(tmp, "c.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        rx = run(BIN, ["run", "-c", path, "-dump"])
        off = run(OFFICIAL, ["run", "-c", path, "-dump"])
        same = (rx.returncode == off.returncode and rx.stdout == off.stdout
                and rx.stderr == off.stderr)
        check(f"[{name}]", same,
              f"rc={rx.returncode}/{off.returncode}\n rx={rx.stdout[:300]!r}\noff={off.stdout[:300]!r}")
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
