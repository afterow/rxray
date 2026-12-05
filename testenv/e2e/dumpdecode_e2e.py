#!/usr/bin/env python3
"""`-dump` 的解码期 Go 类型错误端到端（批次 318）。

官方 `run -dump` 走 `core.GetMergedConfig` → `serial.DecodeJSONConfig`，因此
`json: cannot unmarshal … into Go struct field Config.…` 这类**解码期**类型错
同样在 dump 路径上报错并 rc 23（Build 期错误不报）。本脚本对每条样本比较
rxray 与官方二进制的 rc / stdout / stderr，要求逐字节一致。

  1  `[dd-hysteria-version]`     hysteriaSettings.version 传字符串
  2  `[dd-masq-headers]`         masquerade.headers 的值为数字
  3  `[dd-masq-struct]`          masquerade 传数字（conf.Masquerade）
  4  `[dd-masq-status]`          masquerade.statusCode 传浮点（number 1.5 + int32）
  5  `[dd-log-level]`            log.loglevel 传数字
  6  `[dd-dns-servers]`          dns.servers 传字符串
  7  `[dd-routing-strategy]`     routing.domainStrategy 传浮点（number，无字面量）
  8  `[dd-inbound-port]`         inbounds[0].port 传 `abc`（PortList）
  9  `[dd-api-listen]`           api.listen 传数组
  10 `[dd-tls-minver]`           tlsSettings.minVersion 传数字
  11 `[dd-tls-certs-elem]`       certificates 元素传数字（无 Go struct field 前缀）
  12 `[dd-tls-cert-field]`       certificates[0].certificateFile 传数字
  13 `[dd-reality-show]`         realitySettings.show 传数组
  14 `[dd-reality-shortids]`     shortIds 元素传数字（无前缀）
  15 `[dd-reality-servernames]`  serverNames 元素传数字（无前缀）
  16 `[dd-xhttp-range]`          xhttpSettings.scMinPostsIntervalMs 传浮点（Invalid integer range）
  17 `[dd-alpn-list]`            tlsSettings.alpn 传 [1]（unknown format of a string list）
  18 `[dd-null-strlist]`         shortIds 里的 `null` 解成空串后 dump 一致
  19 `[dd-ok]`                   合法配置照常 dump（两边 rc0 且输出一致）

全部用例都是配置期路径，无网络依赖。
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


def inbound_ss(ss):
    return {"inbounds": [{"tag": "in", "protocol": "vless", "port": 2333,
                          "settings": {"clients": [{"id": "b2c3d4e5-6789-4abc-8def-0123456789ab"}]},
                          "streamSettings": ss}],
            "outbounds": [{"tag": "d", "protocol": "freedom"}]}


CASES = [
    ("dd-hysteria-version",
     {"outbounds": [{"protocol": "freedom",
                     "streamSettings": {"hysteriaSettings": {"version": "2"}}}]}),
    ("dd-masq-headers",
     {"outbounds": [{"protocol": "freedom",
                     "streamSettings": {"hysteriaSettings": {"masquerade": {"headers": {"a": 1}}}}}]}),
    ("dd-masq-struct",
     {"outbounds": [{"protocol": "freedom",
                     "streamSettings": {"hysteriaSettings": {"masquerade": 5}}}]}),
    ("dd-masq-status",
     {"outbounds": [{"protocol": "freedom",
                     "streamSettings": {"hysteriaSettings": {"masquerade": {"statusCode": 1.5}}}}]}),
    ("dd-log-level", {"log": {"loglevel": 1}}),
    ("dd-dns-servers", {"dns": {"servers": "1.1.1.1"}}),
    ("dd-routing-strategy", {"routing": {"domainStrategy": 5}}),
    ("dd-inbound-port", {"inbounds": [{"protocol": "socks", "port": "abc"}]}),
    ("dd-api-listen", {"api": {"tag": "api", "listen": []}}),
    ("dd-tls-minver", inbound_ss({"security": "tls", "tlsSettings": {"minVersion": 1}})),
    ("dd-tls-certs-elem", inbound_ss({"security": "tls", "tlsSettings": {"certificates": [5]}})),
    ("dd-tls-cert-field",
     inbound_ss({"security": "tls", "tlsSettings": {"certificates": [{"certificateFile": 5}]}})),
    ("dd-reality-show", inbound_ss({"security": "reality", "realitySettings": {"show": []}})),
    ("dd-reality-shortids", inbound_ss({"security": "reality", "realitySettings": {"shortIds": [1]}})),
    ("dd-reality-servernames",
     inbound_ss({"security": "reality", "realitySettings": {"serverNames": [1]}})),
    ("dd-xhttp-range", inbound_ss({"network": "xhttp", "xhttpSettings": {"scMinPostsIntervalMs": 1.5}})),
    ("dd-alpn-list", inbound_ss({"security": "tls", "tlsSettings": {"alpn": [1]}})),
    ("dd-null-strlist", inbound_ss({"security": "reality", "realitySettings": {"shortIds": [None, "aabb"]}})),
    ("dd-ok", {"log": {"loglevel": "warning"},
               "outbounds": [{"tag": "d", "protocol": "freedom",
                              "streamSettings": {"hysteriaSettings": {"version": 2}}}]}),
]


def main():
    tmp = tempfile.mkdtemp(prefix="dd-e2e-")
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
