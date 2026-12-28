#!/usr/bin/env python3
"""协议 ↔ 传输绑定、metrics 必填、tun 字段类型：rxray `-test` 与官方 xray 逐字对照。

断言点（rc 与 stderr 末行都要一致）：
  1. `masque` 出站没有 `streamSettings` / network 不是 masque → `not masque transport`；
  2. `hysteria` 出站没有 `streamSettings` → `not hysteria transport`；
  3. 非 masque 出站配 masque 传输 → `the masque transport can only be used by the masque outbound`；
  4. 非 masque 入站配 masque 传输 → `the masque transport can only be used by the masque inbound`；
  5. `metrics` 的 tag / listen 都不写 → `Metrics must have a tag or listen address.`；
  6. `tun` 的 `gateway` / `dns` / `autoSystemRoutingTable` 按官方 `[]string` 校验。
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY = os.path.join(ROOT, "bin", "xray")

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


def run(binpath, cfg):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    p = subprocess.run([binpath, "run", "-test", "-c", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    out = (p.stdout + p.stderr).strip().splitlines()
    # 官方与 rxray 的临时配置路径不同，抹成同一个占位再比。
    last = (out[-1] if out else "").replace(f.name, "<cfg>")
    return p.returncode, last


def compare(label, cfg):
    rx = run(BIN, cfg)
    go = run(XRAY, cfg)
    check(
        f"{label} 与官方一致",
        rx == go,
        f"\n    rx={rx}\n    go={go}",
    )


def base():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"protocol": "socks", "listen": "127.0.0.1", "port": 12620, "settings": {}}
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


MASK = {"network": "masque", "security": "tls"}
HY = {"network": "hysteria", "security": "tls"}

# 1. 出站必须带同协议传输
c = base()
c["outbounds"] = [{"protocol": "masque", "settings": {"address": "127.0.0.1", "port": 12621}}]
compare("masque 出站无 transport", c)

c = base()
c["outbounds"] = [
    {
        "protocol": "masque",
        "settings": {"address": "127.0.0.1", "port": 12621},
        "streamSettings": HY,
    }
]
compare("masque 出站配 hysteria 传输", c)

c = base()
c["outbounds"] = [
    {"protocol": "hysteria", "settings": {"version": 2, "address": "127.0.0.1", "port": 12622}}
]
compare("hysteria 出站无 transport", c)

# 2. masque 传输只能给 masque 协议
c = base()
c["outbounds"] = [{"protocol": "freedom", "streamSettings": MASK}]
compare("freedom 出站配 masque 传输", c)

c = base()
c["outbounds"] = [
    {
        "protocol": "hysteria",
        "settings": {"version": 2, "address": "127.0.0.1", "port": 12622},
        "streamSettings": MASK,
    }
]
compare("hysteria 出站配 masque 传输", c)

c = base()
c["inbounds"] = [
    {
        "protocol": "vless",
        "listen": "127.0.0.1",
        "port": 12623,
        "settings": {
            "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
            "decryption": "none",
        },
        "streamSettings": MASK,
    }
]
compare("vless 入站配 masque 传输", c)

# 3. 正常配置仍然通过（避免把合法的也拒了）
c = base()
c["outbounds"] = [
    {
        "protocol": "masque",
        "settings": {"address": "127.0.0.1", "port": 12621},
        "streamSettings": {
            "network": "masque",
            "security": "tls",
            "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
            "masqueSettings": {"path": "/.well-known/masque/ip/*/*/"},
        },
    }
]
compare("masque 出站正常配置", c)

c = base()
c["outbounds"] = [
    {
        "protocol": "hysteria",
        "settings": {"version": 2, "address": "127.0.0.1", "port": 12622},
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
        },
    }
]
compare("hysteria 出站正常配置", c)

# 4. metrics 必填 tag 或 listen
c = base()
c["metrics"] = {}
compare("metrics 空对象", c)
c["metrics"] = {"tag": "M"}
compare("metrics 只写 tag", c)
c["metrics"] = {"listen": "127.0.0.1:12624"}
compare("metrics 只写 listen", c)

# 5. tun 字段类型（官方：gateway/dns/autoSystemRoutingTable 都是 []string）
c = base()
c["inbounds"] = [{"protocol": "tun", "settings": {"name": "rx0", "gateway": ["10.0.0.1/24"]}}]
compare("tun gateway 数组", c)
c["inbounds"] = [{"protocol": "tun", "settings": {"name": "rx0", "gateway": "10.0.0.1/24"}}]
compare("tun gateway 字符串", c)
c["inbounds"] = [{"protocol": "tun", "settings": {"name": "rx0", "dns": "1.1.1.1"}}]
compare("tun dns 字符串", c)
c["inbounds"] = [
    {
        "protocol": "tun",
        "settings": {
            "name": "rx0",
            "desc": "t",
            "gateway": ["10.0.0.1/24"],
            "dns": ["1.1.1.1"],
            "autoSystemRoutingTable": ["10.0.0.0/24"],
            "autoOutboundsInterface": "eth0",
            "autoSystemDnsToGateway": True,
            "autoSystemWfpBlockLeak": [],
        },
    }
]
compare("tun 官方形状全键", c)
c["inbounds"] = [{"protocol": "tun", "settings": {"name": "rx0", "autoSystemRoutingTable": True}}]
compare("tun autoSystemRoutingTable 布尔", c)

print(f"{ok} passed / {fail} failed")
sys.exit(0 if fail == 0 else 1)
