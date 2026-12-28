#!/usr/bin/env python3
"""xdns `resolvers[].quicConfig`：rxray `-test` 与官方 xray 逐字对照。

官方在 `infra/conf/transport_finalmask.go:893-899` 对每个 resolver 直接调
`QuicParamsConfig.Build`，所以非法值会在**加载配置**时被拒（B24 的差异是 rxray
以前只解析不校验、静默放行）。断言点（rc 与 stderr 末行都要一致）：

  1. `congestion` / `bbrProfile` / `force-brutal` 三类语义校验；
  2. `brutalUp`/`brutalDown` 的带宽串（单位、下限、裸 `strconv.ParseFloat` 错误）；
  3. 四个接收窗口、`maxIdleTimeout`、`keepAlivePeriod`、`maxIncomingStreams` 的边界；
  4. Go `encoding/json` 的类型错误文案（字段路径 `XDNS.resolvers.<i>.quicConfig.<key>`）；
  5. mask 校验在 TLS 之后（`allowInsecure` 与非法 quicConfig 同时出现时报前者）。
"""

import copy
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
    lines = [l.replace(f.name, "<cfg>") for l in out]
    # 官方在报错行之外还会异步打 DNS 解析日志（`run 48278893628` 上最后一行是
    # `sub.long.example.com. 22`，把真正的结论行挤到了前面），所以从后往前找结论行。
    for l in reversed(lines):
        if "Failed to start" in l or "Configuration OK" in l:
            return p.returncode, l
    return p.returncode, (lines[-1] if lines else "")


def compare(label, cfg):
    rx = run(BIN, cfg)
    go = run(XRAY, cfg)
    check(f"{label} 与官方一致", rx == go, f"\n    rx={rx}\n    go={go}")


def base():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "i",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": 12620,
                "settings": {},
                "streamSettings": {"network": "tcp", "finalmask": UDPMASK},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }


UDPMASK = {
    "udp": [
        {
            "type": "xdns",
            "settings": {
                "domains": [{"names": ["sub.long.example.com"], "lenLimit": 60, "labelLimit": 20}],
                "resolvers": [{"addrs": ["udp://9.9.9.9:53"], "worker": 1}],
                "extraPoll": 2,
            },
        }
    ]
}


def with_quic(q, extra_tls=None):
    c = base()
    c["inbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["settings"]["resolvers"][0][
        "quicConfig"
    ] = q
    if extra_tls:
        c["inbounds"][0]["streamSettings"]["security"] = "tls"
        c["inbounds"][0]["streamSettings"]["tlsSettings"] = extra_tls
    return c


def main():
    # 1. 语义校验
    compare("congestion 非法", with_quic({"congestion": "bogus"}))
    compare("bbrProfile 非法", with_quic({"bbrProfile": "fast"}))
    compare("force-brutal 缺 up", with_quic({"congestion": "force-brutal"}))
    compare("force-brutal 正常", with_quic({"congestion": "force-brutal", "brutalUp": "1 mbps"}))

    # 2. 带宽串
    compare("brutalUp 低于下限", with_quic({"brutalUp": "1 kbps"}))
    compare("brutalDown 低于下限", with_quic({"brutalDown": 1024}))
    compare("brutalUp 未知单位", with_quic({"brutalUp": "10 zbps"}))
    compare("brutalUp 非数字", with_quic({"brutalUp": "abc"}))
    compare("brutalUp 小数 + 空格单位", with_quic({"brutalUp": "8.5 mb"}))

    # 3. 窗口 / 超时 / 流数边界
    compare("initStreamReceiveWindow 过小", with_quic({"initStreamReceiveWindow": 1000}))
    compare("maxStreamReceiveWindow 过小", with_quic({"maxStreamReceiveWindow": 1000}))
    compare("initConnectionReceiveWindow 过小", with_quic({"initConnectionReceiveWindow": 1000}))
    compare("maxConnectionReceiveWindow 过小", with_quic({"maxConnectionReceiveWindow": 1000}))
    compare("maxIdleTimeout 过大", with_quic({"maxIdleTimeout": 200}))
    compare("maxIdleTimeout 过小", with_quic({"maxIdleTimeout": 3}))
    compare("keepAlivePeriod 过小", with_quic({"keepAlivePeriod": 1}))
    compare("keepAlivePeriod 过大", with_quic({"keepAlivePeriod": 61}))
    compare("maxIncomingStreams 过小", with_quic({"maxIncomingStreams": 4}))

    # 4. Go 类型错误文案
    compare("congestion 是 number", with_quic({"congestion": 123}))
    compare("窗口字段是 string", with_quic({"initStreamReceiveWindow": "16384"}))
    compare("brutalUp 是 bool", with_quic({"brutalUp": True}))
    compare("debug 是 string", with_quic({"debug": "yes"}))

    # 5. 合法组合与顺序
    compare(
        "全键合法",
        with_quic(
            {
                "congestion": "bbr",
                "bbrProfile": "aggressive",
                "brutalUp": "100 mbps",
                "brutalDown": "100mbps",
                "initStreamReceiveWindow": 16384,
                "maxIncomingStreams": 8,
                "maxIdleTimeout": 120,
                "keepAlivePeriod": 2,
            }
        ),
    )
    compare("未知键放行", with_quic({"whatever": 1}))
    compare("null 放宽", with_quic({"congestion": None}))
    compare(
        "allowInsecure 与非法 quicConfig 并存报 TLS 错",
        with_quic({"congestion": "bogus"}, extra_tls={"serverName": "a", "allowInsecure": True}),
    )

    print(f"{ok} passed / {fail} failed")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
