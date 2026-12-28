#!/usr/bin/env python3
"""Build 期 settings 字段级类型错端到端（批次 322）。

官方 `-test`/`run` 在 `infra/conf` 的 Build 阶段解析每个 inbound/outbound 的
`settings`，字段类型错会按「哪一步失败」给出不同的错误链：

  * 解析 settings：`failed to load inbound detour config for protocol X > json: ...`
  * 建 handler：`failed to build inbound handler for protocol X > infra/conf: ... users: invalid user > json: ...`
  * `protocol` 为 null：`failed to load ... for protocol  > infra/conf: unknown config id: `

本脚本逐条比较 rxray 与官方二进制的 rc / stdout / stderr（时间戳归一化）。

  1  `[sb-vless-decryption-num]`   decryption 传数字（VLessInboundConfig.decryption）
  2  `[sb-vless-decryption-null]`  decryption 传 null（提示设置 "none"）
  3  `[sb-vless-id-num]`           clients[0].id 传数字（VLESS users / Account.id）
  4  `[sb-vless-id-null]`          clients[0].id 传 null（common/uuid: invalid UUID）
  5  `[sb-vmess-id-num]`           vmess clients[0].id 传数字（VMessAccount.id）
  6  `[sb-vmess-id-null]`          vmess clients[0].id 传 null（common/uuid）
  7  `[sb-trojan-password-num]`    trojan clients[0].password 传数字（TrojanServerConfig.clients.0）
  8  `[sb-ss-method-num]`          shadowsocks method 传数字（ShadowsocksServerConfig.method）
  9  `[sb-ss-password-bool]`       shadowsocks password 传布尔
  10 `[sb-ss-network-num]`         shadowsocks network 传数字（unknown format of a string list）
  11 `[sb-ss-network-arr]`         shadowsocks network 传数组（合法）
  12 `[sb-in-protocol-null]`       inbound protocol 传 null（unknown config id）
  13 `[sb-out-protocol-null]`      outbound protocol 传 null（unknown config id）
  14 `[sb-ok-vless]`               vless 合法配置照常 `Configuration OK.`
  15 `[sb-ok-trojan]`              trojan 合法配置照常 OK

全部走配置期路径，无网络依赖。
"""
import json
import os
import re
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")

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


def norm(text):
    """去掉版本横幅与 `Reading config`（异步 Info 行偶发丢失），并归一化时间戳。"""
    out = []
    for line in text.splitlines():
        if line.startswith("Xray ") or line == "A unified platform for anti-censorship.":
            continue
        if "infra/conf/serial: Reading config" in line:
            continue
        out.append(TS.sub("<ts>", line))
    return "\n".join(out)


def run(bin_path, args):
    r = subprocess.run([bin_path] + args, env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                       capture_output=True, text=True, timeout=60)
    return r.returncode, norm(r.stdout), norm(r.stderr)


UUID = "b2c3d4e5-6789-4abc-8def-0123456789ab"


def ib(proto, settings, **kw):
    item = {"tag": "in", "protocol": proto, "port": 1234, "settings": settings}
    item.update(kw)
    return {"inbounds": [item], "outbounds": [{"tag": "d", "protocol": "freedom"}]}


def dns_srv(server):
    return {"dns": {"servers": [server]},
            "inbounds": [{"tag": "in", "protocol": "socks", "port": 1080, "settings": {}}],
            "outbounds": [{"tag": "d", "protocol": "freedom"}]}


CASES = [
    ("sb-vless-decryption-num", ib("vless", {"decryption": 1, "clients": [{"id": UUID}]})),
    ("sb-vless-decryption-null", ib("vless", {"decryption": None, "clients": [{"id": UUID}]})),
    ("sb-vless-id-num", ib("vless", {"decryption": "none", "clients": [{"id": 1}]})),
    ("sb-vless-id-null", ib("vless", {"decryption": "none", "clients": [{"id": None}]})),
    ("sb-vmess-id-num", ib("vmess", {"clients": [{"id": 1}]})),
    ("sb-vmess-id-null", ib("vmess", {"clients": [{"id": None}]})),
    ("sb-trojan-password-num", ib("trojan", {"clients": [{"password": 1}]})),
    ("sb-ss-method-num", ib("shadowsocks", {"method": 1, "password": "p"})),
    ("sb-ss-password-bool", ib("shadowsocks", {"method": "aes-128-gcm", "password": True})),
    ("sb-ss-network-num", ib("shadowsocks", {"method": "aes-128-gcm", "password": "p", "network": 1})),
    ("sb-ss-network-arr", ib("shadowsocks", {"method": "aes-128-gcm", "password": "p",
                                             "network": ["tcp", "udp"]})),
    ("sb-in-protocol-null", {"inbounds": [{"tag": "in", "protocol": None, "port": 1234}],
                             "outbounds": [{"tag": "d", "protocol": "freedom"}]}),
    ("sb-out-protocol-null", {"inbounds": [{"tag": "in", "protocol": "vless", "port": 1234,
                                            "settings": {"decryption": "none",
                                                         "clients": [{"id": UUID}]}}],
                              "outbounds": [{"tag": "d", "protocol": None}]}),
    ("sb-ok-vless", ib("vless", {"decryption": "none", "clients": [{"id": UUID}]})),
    ("sb-ok-trojan", ib("trojan", {"clients": [{"password": "p"}]})),
]


# 期望 rxray 必须出现（或必须不出现，值为空串）的 warning 片段；官方侧因异步 logger 不可靠。
WARN_EXPECT = {
    "sb-host-header-warning": 'This feature "host" in "headers" is deprecated',
    "sb-freedom-domainstrategy-warning": 'The "freedom.domainStrategy" setting is deprecated',
    "sb-warn-before-outbound-error": "VMess (with no Forward Secrecy",
    "sb-warn-before-inbound-error": "VMess (with no Forward Secrecy",
    "sb-reality-non443-warning": "REALITY: Listening on non-443 ports",
    "sb-reality-port443-no-warning": "",
    # 成功路径的 SS 弃用提示：官方异步 logger 会丢行，改为「剥 warning 比其余 + 断言 rxray 必含」
    "sb-no-warn-self-error": "The feature Shadowsocks (with no Forward Secrecy",
    # 同上的竞态：合法 SS 配置的成功路径，官方也可能丢弃用提示。
    "sb-ss-network-arr": "The feature Shadowsocks (with no Forward Secrecy",
    # 顶层 `mux` 弃用提示（26.12.22 起只剩 `settings.multiplex`）。
    "sb-mux-enabled-null": 'The legacy "mux" setting is ignored',
    "sb-mux-xudp-concurrency-bool": 'The legacy "mux" setting is ignored',
    "sb-mux-concurrency-overflow": 'The legacy "mux" setting is ignored',
    # 同一竞态：vmess 出站成功路径的弃用提示，官方也可能丢行。
    # `sb-out-vmess-user-level-num` 两侧都已报到 vnext 迁移文案（26.12.22 扁平化），
    # 旧期望「VMess (with no Forward Secrecy」不再出现，按逐字比对即可。
}


def main():
    tmp = tempfile.mkdtemp(prefix="sb-e2e-")
    for name, cfg in CASES:
        if isinstance(cfg, dict) and "__pb__" in cfg:
            path = os.path.join(tmp, "c.pb")
            with open(path, "wb") as f:
                f.write(open(os.path.join(PB_DIR, cfg["__pb__"]), "rb").read())
        else:
            path = os.path.join(tmp, "c.json")
            with open(path, "w") as f:
                json.dump(cfg, f)
        rx = run(BIN, ["run", "-test", "-c", path])
        off = run(OFFICIAL, ["run", "-test", "-c", path])
        # 官方 warning 走异步 logger：失败退出、甚至成功路径（未 flush 前 os.Exit）都可能丢行，
        # 所以文案本身不比，改为「剥掉 warning 后比其余行 + 断言 rxray 里出现期望片段」。
        # 批次 350：`localIP` 那条 router warning 也是异步 logger 输出，官方在 `-test`
        # 快速退出时偶发丢失（0–1 行），只比 rc 与其余行。
        stripped = name in ("sb-route-localip-localport-ok",
                            "sb-vmess-id-null", "sb-ws-failpath-warning-race",
                            "sb-vless-no-tls-grpc-warning-race", "sb-reality-ws-restricted-warning-race",
                            "sb-reality-ws-limited",
                            "sb-out-vmess-port-null", "sb-out-vmess-alterid-any",
                            # SS 出站构建在端口/地址校验之前先打弃用提示：官方异步 logger
                            # 在失败退出前是否 flush 不稳定，rxray 走「失败即丢弃」策略。
                            "sb-out-ss-port-zero", "sb-out-ss-address-missing",
                            # DNS 出站 nonIPQuery 校验失败路径：官方异步 logger 偶发多/少一行，
                            # 与上面 SS 两条同类（rc 相同、仅日志行竞态）。
                            "sb-out-dns-nonipquery-unknown",
                            # VMess 弃用提示走异步 logger：失败路径任一侧都可能丢行，只比其余。
                            "sb-vmess-id-num", "sb-out-vmess-user-id-null",
                            "sb-out-freedom-ok",
                            # 合法 trojan/vless 配置也打弃用 warning，官方异步 logger 在
                            # 成功快速 `-test` 退出时偶发未 flush，剥 warning 后比其余行。
                            "sb-ok-vless", "sb-ok-trojan",
                            # 26.12.22：顶层 `mux` 只剩「存在即提示已失效」，官方在
                            # `-test` 里这条同样走异步 logger（实测 6 次丢 1 次），只比其余行。
                            "sb-mux-enabled-null", "sb-mux-xudp-concurrency-bool",
                            "sb-mux-concurrency-overflow") or name in WARN_EXPECT
        raw_all = rx[1] + rx[2]
        if stripped:
            strip = lambda t: "\n".join(l for l in t.splitlines() if "[Warning]" not in l)
            rx = (rx[0], strip(rx[1]), strip(rx[2]))
            off = (off[0], strip(off[1]), strip(off[2]))
        same = (rx[0] == off[0] and rx[1] == off[1] and rx[2] == off[2])
        if stripped and name in WARN_EXPECT:
            want = WARN_EXPECT[name]
            if want:
                same = same and want in raw_all
            else:
                same = same and "REALITY: Listening on non-443 ports" not in raw_all
        check(f"[{name}]", same,
              f"rc={rx[0]}/{off[0]}\n rx={rx[1][-300:]!r}\noff={off[1][-300:]!r}")
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1



# 批次 323：失败前已构建实体的弃用提示先于错误打印
CASES += [
    ("sb-warn-before-outbound-error",
     '{"inbounds":[{"port":1080,"protocol":"vmess","settings":{"clients":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}]}}],'
     '"outbounds":[{"protocol":"bogus","settings":{}}]}'),
    ("sb-warn-before-inbound-error",
     '{"inbounds":[{"port":1080,"protocol":"vmess","settings":{"clients":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}]}},'
     '{"port":1081,"protocol":"bogus","settings":{}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-no-warn-self-error",
     '{"inbounds":[{"port":1080,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"p","network":"kcp"}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 324：REALITY 传输限制、headers.host / freedom.domainStrategy 迁移 warning
CASES += [
    ("sb-reality-ws-limited",
     '{"inbounds":[{"port":443,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"ws","security":"reality","realitySettings":{"serverNames":["a.com"],"privateKey":"4HRna0q9AJHM7ixUtTSyXjKOitt6f_RNitb5hA5KIk8","dest":"a.com:443","shortIds":["ab"]}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-host-header-warning",
     '{"inbounds":[{"port":1080,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"ws","wsSettings":{"headers":{"Host":"a.com"}}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-freedom-domainstrategy-warning",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIP"}}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 325：`[]string` 元素 null 按空串（官方 StringList）
CASES += [
    ("sb-alpn-null-element",
     '{"inbounds":[{"port":443,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.com","alpn":[null,"http/1.1"]}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-routing-domain-null-element",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom","tag":"d"}],'
     '"routing":{"rules":[{"type":"field","domain":[null,"a.com"],"outboundTag":"d"}]}}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 326：sockopt.tcpcongestion 类型校验、clients[].flow 的 null
CASES += [
    ("sb-tcpcongestion-num",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"tcp","sockopt":{"tcpcongestion":1}}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-vless-flow-null",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab","flow":null}]},'
     '"streamSettings":{"network":"tcp"}}],"outbounds":[{"protocol":"freedom"}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 326：ws/httpupgrade 的冷门字段与 mux.enabled 的 null
CASES += [
    ("sb-ws-heartbeat-str",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"ws","wsSettings":{"path":"/p","heartbeatPeriod":"x"}}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-ws-acceptproxyproxy-num",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"ws","wsSettings":{"acceptProxyProtocol":1}}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-httpupgrade-acceptproxyproxy-str",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"path":"/u","acceptProxyProtocol":"y"}}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-mux-enabled-null",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]},'
     '"streamSettings":{"network":"tcp"}}],"outbounds":[{"protocol":"freedom","mux":{"enabled":null,"concurrency":4}}]}'),
    # 官方在 stream 构建成功即打 transport 弃用提示，但失败退出时异步 logger 有竞态
    # （实测 0–2/8 次可见），该用例忽略 warning 行只比错误链（KNOWN-DIFF #20）。
    ("sb-ws-failpath-warning-race",
     '{"inbounds":[{"port":1234,"protocol":"vless","settings":{"decryption":1,"clients":[]},'
     '"streamSettings":{"network":"ws","wsSettings":{"path":"/p"}}}],"outbounds":[{"protocol":"freedom"}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 327：xhttp `extra` 的类型链（Build 期）、grpc 超时字段、headers 值 null、
# sockopt.tcpKeepAlive 官方已无该字段（任何类型都静默忽略）
_V = '"decryption":"none","clients":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab"}]'
_U = '"vnext":[{"address":"a.com","port":443,"users":[{"id":"b2c3d4e5-6789-4abc-8def-0123456789ab","encryption":"none"}]}]'
CASES += [
    ("sb-xhttp-extra-padding-bytes-bad",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"xhttpSettings":{"path":"/x","extra":{"xPaddingBytes":"zz"}}}}]}' % _U),
    ("sb-xhttp-extra-bool-bad",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"xhttpSettings":{"path":"/x","extra":{"noGRPCHeader":"zz"}}}}]}' % _U),
    ("sb-xhttp-extra-placement-bad",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"xhttpSettings":{"path":"/x","extra":{"xPaddingPlacement":"zz"}}}}]}' % _U),
    ("sb-xhttp-extra-xmux-bad",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"xhttpSettings":{"path":"/x","extra":{"xmux":5}}}}]}' % _U),
    ("sb-xhttp-headers-null-value",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"xhttpSettings":{"path":"/x","headers":{"X-A":null}}}}]}' % _U),
    ("sb-grpc-idle-timeout-str",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"grpc","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"grpcSettings":{"serviceName":"g","idle_timeout":"zz"}}}]}' % _U),
    ("sb-sockopt-keepalive-str",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.com"},'
     '"sockopt":{"tcpKeepAlive":"zz"}}}]}' % _U),
    # 官方 grpc 弃用提示同样走异步 logger，失败退出时可见性为竞态（6/6 与 0/1 都出现过）
    ("sb-vless-no-tls-grpc-warning-race",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"tag":"d","protocol":"vless","settings":{%s},'
     '"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"g"}}}]}' % _U),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 328：inbound REALITY 端口告警、dest 的 RawMessage 语义、serverNames/shortIds 元素 null
_R = ('"security":"reality","realitySettings":{"serverNames":["a.com"],'
      '"privateKey":"4HRna0q9AJHM7ixUtTSyXjKOitt6f_RNitb5hA5KIk8","shortIds":["ab"],"dest":"a.com:443"}')
CASES += [
    ("sb-reality-non443-warning",
     '{"inbounds":[{"tag":"in","port":1234,"protocol":"vless","settings":{"decryption":"none","clients":[]},'
     '"streamSettings":{"network":"tcp",%s}}],"outbounds":[{"protocol":"freedom"}]}' % _R),
    ("sb-reality-port443-no-warning",
     '{"inbounds":[{"tag":"in","port":443,"protocol":"vless","settings":{"decryption":"none","clients":[]},'
     '"streamSettings":{"network":"tcp",%s}}],"outbounds":[{"protocol":"freedom"}]}' % _R),
    ("sb-reality-dest-null",
     '{"inbounds":[{"tag":"in","port":443,"protocol":"vless","settings":{"decryption":"none","clients":[]},'
     '"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["a.com"],'
     '"privateKey":"4HRna0q9AJHM7ixUtTSyXjKOitt6f_RNitb5hA5KIk8","shortIds":["ab"],"dest":null}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-reality-dest-bool",
     '{"inbounds":[{"tag":"in","port":443,"protocol":"vless","settings":{"decryption":"none","clients":[]},'
     '"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["a.com"],'
     '"privateKey":"4HRna0q9AJHM7ixUtTSyXjKOitt6f_RNitb5hA5KIk8","shortIds":["ab"],"dest":true}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-reality-servernames-null-element",
     '{"inbounds":[{"tag":"in","port":443,"protocol":"vless","settings":{"decryption":"none","clients":[]},'
     '"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":[null,"a.com"],'
     '"privateKey":"4HRna0q9AJHM7ixUtTSyXjKOitt6f_RNitb5hA5KIk8","shortIds":[null],"dest":"a.com:443"}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-reality-maxtimediff-null",
     '{"inbounds":[{"tag":"in","port":443,"protocol":"vless","settings":{"decryption":"none","clients":[]},'
     '"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverNames":["a.com"],'
     '"privateKey":"4HRna0q9AJHM7ixUtTSyXjKOitt6f_RNitb5hA5KIk8","shortIds":["ab"],"dest":"a.com:443","maxTimeDiff":null}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    # 官方 ws 弃用提示在失败路径上是竞态（同 KNOWN-DIFF #20）
    ("sb-reality-ws-restricted-warning-race",
     '{"inbounds":[{"tag":"in","port":443,"protocol":"trojan","settings":{"clients":[{"password":"p"}]},'
     '"streamSettings":{"network":"ws","wsSettings":{"path":"/p"},%s}}],"outbounds":[{"protocol":"freedom"}]}' % _R),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 329：routing 规则 sourcePort/ip 的 Build 期错误、policy 与 inboundTag 的 null 语义
CASES += [
    ("sb-routing-sourceport-bool",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}],'
     '"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","sourcePort":true,"outboundTag":"d"}]}}'),
    ("sb-routing-sourceport-float",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}],'
     '"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","sourcePort":1.5,"outboundTag":"d"}]}}'),
    ("sb-routing-ip-null-element",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}],'
     '"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":[null],"outboundTag":"d"}]}}'),
    ("sb-dns-expectedips-null-element",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":[null]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-routing-inboundtag-null-element",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}],'
     '"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":[null,"in"],"outboundTag":"d"}]}}'),
    # 批次 339：`expectedIPs`/`unexpectedIPs` 的 IP 规则构建期校验。
    ("sb-dns-expectedips-bad-ip",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["bad"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-expectedips-bad-prefix",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["1.2.3.4/x"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-expectedips-prefix-exceed",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["1.2.3.4/33"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-unexpectedips-bad-ip",
     '{"dns":{"servers":[{"address":"1.1.1.1","unexpectedIPs":["!bad"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 340：`queryStrategy` 交叉后没有可用地址族 → 启动失败。
    ("sb-dns-qs-conflict",
     '{"dns":{"queryStrategy":"useip4","servers":[{"address":"1.1.1.1","queryStrategy":"useip6"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-qs-conflict-port",
     '{"dns":{"queryStrategy":"UseIP6","servers":[{"address":"1.1.1.1","port":5353,"queryStrategy":"use-ip4"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 342：`geoip:`/`ext:` 规则在 Build 期就要 check code（读 geoip.dat）。
    ("sb-dns-expectedips-geoip-ok",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["geoip:cn"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-expectedips-geoip-bad-code",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["geoip:zz"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-unexpectedips-ext-bad-code",
     '{"dns":{"servers":[{"address":"1.1.1.1","unexpectedIPs":["ext:geoip.dat:zz"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-expectedips-ext-not-local",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["ext:../geoip.dat:cn"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-expectedips-ext-absolute",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["ext:/etc/passwd:cn"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-expectedips-geoip-empty-code",
     '{"dns":{"servers":[{"address":"1.1.1.1","expectedIPs":["geoip:"]}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 343：`dns.clientIp`/`servers[].clientIp` 是 `*Address`，非法 IP 在 Build 期拦下。
    ("sb-dns-clientip-ok",
     '{"dns":{"clientIp":"1.2.3.4","servers":[{"address":"1.1.1.1","clientIp":"2001:db8::1"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-clientip-bad-top",
     '{"dns":{"clientIp":"abc","servers":["1.1.1.1"]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-clientip-bad-top-upper",
     '{"dns":{"clientIP":"abc","servers":["1.1.1.1"]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-clientip-bad-server",
     '{"dns":{"servers":[{"address":"1.1.1.1","clientIp":"1.2.3"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 347：`dns.disableCache`（bool）与 `servers[].disableCache`（*bool）。
    ("sb-dns-disablecache-ok",
     '{"dns":{"disableCache":true,"servers":[{"address":"1.1.1.1","disableCache":false}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-disablecache-bad-top",
     '{"dns":{"disableCache":"yes","servers":["1.1.1.1"]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-disablecache-bad-server",
     '{"dns":{"servers":[{"address":"1.1.1.1","disableCache":"yes"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 348：`dns.serveStale` / `serveExpiredTTL`（uint32）与 server 级覆盖。
    ("sb-dns-stalecache-ok",
     '{"dns":{"serveStale":true,"serveExpiredTTL":60,'
     '"servers":[{"address":"1.1.1.1","serveStale":false,"serveExpiredTTL":5}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-stalecache-bad-ttl",
     '{"dns":{"serveStale":true,"serveExpiredTTL":-1,"servers":["1.1.1.1"]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-stalecache-bad-server-ttl",
     '{"dns":{"servers":[{"address":"1.1.1.1","serveExpiredTTL":-1}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 349：`dns.tag` / `servers[].tag`（IsOwnLink 用）。
    ("sb-dns-tag-ok",
     '{"dns":{"tag":"top","servers":[{"address":"1.1.1.1","tag":"one"},'
     '{"address":"1.1.1.2"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-tag-bad-top",
     '{"dns":{"tag":123,"servers":["1.1.1.1"]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-dns-tag-bad-server",
     '{"dns":{"servers":[{"address":"1.1.1.1","tag":5}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 344：routing 规则 `ip`/`sourceIP` 的 geoip:/ext: 在 Build 期 check code。
    # 批次 345：routing `domain`/`domains` 的 geosite 解析与 `dotless` 校验。
    ("sb-route-domain-geosite-bad-code",
     '{"routing":{"rules":[{"type":"field","domain":["geosite:zz"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-domains-geosite-empty-attr",
     '{"routing":{"rules":[{"type":"field","domains":["geosite:cn@"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-domain-dotless-dot",
     '{"routing":{"rules":[{"type":"field","domain":["dotless:a.b"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-domain-ext-missing-file",
     '{"routing":{"rules":[{"type":"field","domain":["ext:nosuch.dat:CN"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    # 批次 346：`localIP` 同样走 `ParseIPRules`。
    ("sb-route-localip-bad-cidr",
     '{"routing":{"rules":[{"type":"field","localIP":["1.2.3.4/33"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-localip-geoip-bad-code",
     '{"routing":{"rules":[{"type":"field","localIP":["geoip:zz"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-localip-localport-ok",
     '{"routing":{"rules":[{"type":"field","localIP":["geoip:private"],"localPort":1080,'
     '"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-ip-geoip-ok",
     '{"routing":{"rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-ip-geoip-bad-code",
     '{"routing":{"rules":[{"type":"field","ip":["geoip:zz"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-sourceip-geoip-bad-code",
     '{"routing":{"rules":[{"type":"field","sourceIP":["ext:geoip.dat:zz"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-ip-geoip-empty-code",
     '{"routing":{"rules":[{"type":"field","ip":["geoip:"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-route-ip-cidr-exceed",
     '{"routing":{"rules":[{"type":"field","ip":["1.2.3.4/33"],"outboundTag":"d"}]},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
    ("sb-policy-stats-null",
     '{"policy":{"levels":{"0":{"statsUserUplink":null,"statsUserDownlink":null}}},'
     '"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom"}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 330：mux 的 int16、sockopt 的 customSockopt / happyEyeballs / trustedXForwardedFor
CASES += [
    ("sb-mux-xudp-concurrency-bool",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","mux":{"enabled":true,"xudpConcurrency":true}}]}'),
    ("sb-mux-concurrency-overflow",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","mux":{"enabled":true,"concurrency":70000}}]}'),
    ("sb-sockopt-customsockopt-elem",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"tcp",'
     '"sockopt":{"customSockopt":[5]}}}]}'),
    ("sb-sockopt-happyeyeballs-field",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"tcp",'
     '"sockopt":{"happyEyeballs":{"prioritizeIPv6":"zz"}}}}]}'),
    ("sb-sockopt-trusted-xff-number",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"tcp",'
     '"sockopt":{"trustedXForwardedFor":[1]}}}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 331：kcp 的 uint32、grpc.authority、tcpSettings.header 的 request/response 深层
CASES += [
    ("sb-kcp-cwnd-string",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"kcp",'
     '"kcpSettings":{"mtu":1350,"tti":50,"cwndMultiplier":"zz","maxSendingWindow":1350}}}]}'),
    ("sb-grpc-authority-number",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"grpc",'
     '"grpcSettings":{"serviceName":"g","authority":5}}}]}'),
    ("sb-tcp-header-status-number",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"tcp",'
     '"tcpSettings":{"header":{"type":"http","response":{"status":5}}}}}]}'),
    ("sb-tcp-header-path-null",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"tcp",'
     '"tcpSettings":{"header":{"type":"http","request":{"path":[null]}}}}}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 332：xmux 的 Int32Range 语义、冲突校验、serverMaxHeaderBytes null
CASES += [
    ("sb-xmux-range-string",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"xhttp",'
     '"xhttpSettings":{"path":"/x","xmux":{"maxConcurrency":"16-32","hMaxRequestTimes":"600-900"}}}}]}'),
    ("sb-xmux-conflict",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"xhttp",'
     '"xhttpSettings":{"path":"/x","xmux":{"maxConcurrency":16,"maxConnections":8}}}}]}'),
    ("sb-xmux-single-string",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"xhttp",'
     '"xhttpSettings":{"path":"/x","xmux":{"hMaxReusableSecs":"5","hMaxRequestTimes":"-10--5"}}}}]}'),
    ("sb-xmux-invalid-range",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"xhttp",'
     '"xhttpSettings":{"path":"/x","xmux":{"maxConcurrency":"1-2-3"}}}}]}'),
    ("sb-xhttp-maxheader-null",
     '{"inbounds":[{"tag":"in","protocol":"socks","port":1080,"settings":{}}],'
     '"outbounds":[{"tag":"d","protocol":"freedom","streamSettings":{"network":"xhttp",'
     '"xhttpSettings":{"path":"/x","serverMaxHeaderBytes":null}}}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 333：协议侧 outbound settings（vmess / vless / shadowsocks / trojan）
def ob(proto, settings):
    return {"inbounds": [{"tag": "in", "protocol": "socks", "port": 1080, "settings": {}}],
            "outbounds": [{"tag": "out", "protocol": proto, "settings": settings}]}


VM_UUID = "27848739-7e62-4138-9fd3-098a63964b6b"

CASES += [
    ("sb-out-vmess-port-null", ob("vmess", {"vnext": [{"address": "1.2.3.4", "port": None,
                                                       "users": [{"id": VM_UUID}]}]})),
    ("sb-out-vless-port-null", ob("vless", {"vnext": [{"address": "10.0.0.1", "port": None,
                                                       "users": [{"id": VM_UUID}]}]})),
    ("sb-out-vmess-alterid-any", ob("vmess", {"vnext": [{"address": "1.2.3.4", "port": 443,
                                                         "users": [{"id": VM_UUID, "alterId": "zz"}]}]})),
    ("sb-out-vmess-user-id-null", ob("vmess", {"vnext": [{"address": "1.2.3.4", "port": 443,
                                                          "users": [{"id": None}]}]})),
    ("sb-out-vmess-address-num", ob("vmess", {"vnext": [{"address": 1, "port": 443,
                                                         "users": [{"id": VM_UUID}]}]})),
    ("sb-out-vmess-port-str", ob("vmess", {"vnext": [{"address": "1.2.3.4", "port": "443",
                                                      "users": [{"id": VM_UUID}]}]})),
    ("sb-out-vmess-user-level-num", ob("vmess", {"vnext": [{"address": "1.2.3.4", "port": 443,
                                                            "users": [{"id": VM_UUID, "level": 70000}]}]})),
    ("sb-out-ss-port-zero", ob("shadowsocks", {"servers": [{"address": "1.2.3.4", "port": 0,
                                                            "method": "aes-128-gcm", "password": "p"}]})),
    ("sb-out-trojan-password-num", ob("trojan", {"servers": [{"address": "10.0.0.1", "port": 443,
                                                              "password": 1}]})),
    ("sb-out-ss-address-missing", ob("shadowsocks", {"servers": [{"port": 8388,
                                                                  "method": "aes-128-gcm", "password": "p"}]})),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 334：freedom / blackhole outbound settings（FreedomConfig 二次反序列化）
CASES += [
    ("sb-out-freedom-domainstrategy-num", ob("freedom", {"domainStrategy": 1})),
    ("sb-out-freedom-userlevel-float", ob("freedom", {"userLevel": 1.5})),
    ("sb-out-freedom-proxyprotocol-str", ob("freedom", {"proxyProtocol": "zz"})),
    ("sb-out-freedom-fragment-packets-num", ob("freedom", {"fragment": {"packets": 1,
                                                                        "length": "10-20"}})),
    ("sb-out-freedom-noises-type-num", ob("freedom", {"noises": [{"type": 1, "packet": "1"}]})),
    ("sb-out-freedom-finalrule-action-num", ob("freedom", {"finalRules": [{"action": 1}]})),
    ("sb-out-freedom-finalrule-network-num", ob("freedom", {"finalRules": [{"network": 1}]})),
    ("sb-out-freedom-finalrule-port-bool", ob("freedom", {"finalRules": [{"port": True}]})),
    ("sb-out-freedom-ok", ob("freedom", {"domainStrategy": "AsIs", "redirect": "127.0.0.1:80",
                                         "userLevel": 0, "proxyProtocol": 1,
                                         "fragment": {"packets": "tlshello", "length": "10-20",
                                                      "interval": "5-10"}})),
    ("sb-out-blackhole-response-type-num", ob("blackhole", {"response": {"type": 1}})),
    ("sb-out-blackhole-response-not-object", ob("blackhole", {"response": 1})),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 335：dns outbound settings（DNSOutboundConfig）
CASES += [
    ("sb-out-dns-network-num", ob("dns", {"address": "1.1.1.1", "network": 1})),
    ("sb-out-dns-address-num", ob("dns", {"address": 1})),
    ("sb-out-dns-port-str", ob("dns", {"address": "1.1.1.1", "port": "53"})),
    ("sb-out-dns-userlevel-str", ob("dns", {"address": "1.1.1.1", "userLevel": "zz"})),
    ("sb-out-dns-rule-action", ob("dns", {"address": "1.1.1.1", "rules": [{"action": "reject"}]})),
    ("sb-out-dns-rule-rcode", ob("dns", {"address": "1.1.1.1", "rules": [{"action": "drop", "rCode": 70000}]})),
    ("sb-out-dns-legacy-mix", ob("dns", {"address": "1.1.1.1", "nonIPQuery": "reject",
                                         "rules": [{"action": "drop"}]})),
    ("sb-out-dns-nonipquery-unknown", ob("dns", {"address": "1.1.1.1", "nonIPQuery": "zzz"})),
    ("sb-out-dns-blocktypes-str", ob("dns", {"address": "1.1.1.1", "blockTypes": ["x"]})),
    ("sb-out-dns-rules-num", ob("dns", {"address": "1.1.1.1", "rules": 1})),
    ("sb-out-dns-ok", ob("dns", {"network": "tcp", "address": "1.1.1.1", "port": 53,
                                 "userLevel": 0,
                                 "rules": [{"action": "drop", "qType": "28", "domain": ["a.com"]}]})),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 336：`dns` 出站 `rules[]` 逐字段（运行时决策已在 dns_rules_e2e.py 覆盖）
CASES += [
    ("sb-out-dns-rule-domain-num", ob("dns", {"address": "1.1.1.1",
                                              "rules": [{"action": "direct", "domain": 5}]})),
    ("sb-out-dns-rule-domain-bad", ob("dns", {"address": "1.1.1.1",
                                              "rules": [{"action": "direct", "domain": ["sub:zz"]}]})),
    ("sb-out-dns-rule-qtype-bad", ob("dns", {"address": "1.1.1.1",
                                             "rules": [{"action": "direct", "qType": "zz"}]})),
    ("sb-out-dns-rule-no-action", ob("dns", {"address": "1.1.1.1",
                                             "rules": [{"domain": ["a.com"]}]})),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 337：`dns.servers[]` 的地址写法（字符串整体是一个地址，不做 host:port 切分）
CASES += [
    ("sb-dns-servers-string-port", dns_srv("1.1.1.1:5353")),
    ("sb-dns-servers-bracket-port", dns_srv("[::1]:5353")),
    ("sb-dns-servers-obj-colon-address", dns_srv({"address": "1.1.1.1:5353", "port": 5353})),
    ("sb-dns-servers-control-char", dns_srv("1.1.1.1\u0001")),
    # 批次 351：`dns.script` 的两条 Build 期互斥文案（第二条带 server 下标）。
    ("sb-dns-script-disablefallback",
     '{"dns":{"script":"x.lua","servers":["1.1.1.1"],"disableFallback":true},'
     '"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-dns-script-server-domains",
     '{"dns":{"script":"x.lua","servers":[{"address":"1.1.1.1"},{"address":"2.2.2.2","domains":["a.com"]}]},'
     '"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}]}'),
    # 批次 352：`attrs` 的两条解码/建服务器期报错（值非字符串、空表算「无有效字段」）。
    ("sb-route-attrs-value-num",
     '{"routing":{"rules":[{"type":"field","outboundTag":"d","attrs":{"x":1}}]},'
     '"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom","tag":"d"}]}'),
    ("sb-route-attrs-empty",
     '{"routing":{"rules":[{"type":"field","outboundTag":"d","attrs":{}}]},'
     '"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom","tag":"d"}]}'),
    # 批次 353：解码期类型表第二轮补齐（logLevel 驼峰、routing.script、targetStrategy、
    # balancers 元素、env.vars）。
    ("sb-log-loglevel-camel",
     '{"log":{"logLevel":1},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-routing-script-type",
     '{"routing":{"script":1},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-out-target-strategy-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom","targetStrategy":1}]}'),
    ("sb-balancer-elem-type",
     '{"routing":{"balancers":[1]},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-env-vars-type",
     '{"env":{"vars":{"A":1}},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    # 批次 354：键名大小写不敏感（官方 `encoding/json` 语义）
    ("sb-upper-protocol",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"PROTOCOL":"freedom"}]}'),
    ("sb-upper-rules-type",
     '{"routing":{"RULES":1},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-upper-policy-system",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}],'
     '"POLICY":{"SYSTEM":{"STATSINBOUNDUPLINK":1}}}'),
    # 批次 355：传输层子对象与路由规则元素的大小写
    ("sb-ss-upper",
     '{"inbounds":[{"port":1080,"protocol":"vless","settings":{"clients":[],"decryption":"none"},'
     '"STREAMSETTINGS":{"NETWORK":"tcp","SECURITY":"tls","TLSSETTINGS":{"SERVERNAME":"a.com"}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-ss-tls-name-type",
     '{"inbounds":[{"port":1080,"protocol":"vless","settings":{"clients":[],"decryption":"none"},'
     '"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"SERVERNAME":1}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-rule-upper",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}],'
     '"routing":{"RULES":[{"OUTBOUNDTAG":"direct","DOMAIN":["a.com"]}]}}'),
    ("sb-rule-port-upper",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}],'
     '"routing":{"RULES":[{"OUTBOUNDTAG":"direct","PORT":"x"}]}}'),
    ("sb-settings-keys-upper",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{"AUTH":"password","ACCOUNTS":[{"USER":"a","PASS":"b"}],"UDP":true}}],'
     '"outbounds":[{"protocol":"freedom","settings":{"DOMAINSTRATEGY":"AsIs"}}]}'),
    ("sb-vmess-clients-type",
     '{"inbounds":[{"port":1080,"protocol":"vmess","settings":{"CLIENTS":1}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-dokodemo-portmap-type",
     '{"inbounds":[{"port":1080,"protocol":"dokodemo-door","settings":{"ADDRESS":"1.1.1.1","PORT":80,"PORTMAP":{"80":1}}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-tun-name-type",
     '{"inbounds":[{"protocol":"tun","settings":{"NAME":1}}],"outbounds":[{"protocol":"freedom"}]}'),
    ("sb-wg-address-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"wireguard","settings":{"SECRETKEY":"aGVsbG8=","ADDRESS":"10.0.0.1/32","PEERS":[{"PUBLICKEY":"aGVsbG8=","ENDPOINT":"1.2.3.4:51820"}]}}]}'),
    ("sb-wg-peer-endpoint-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"wireguard","settings":{"SECRETKEY":"aGVsbG8=","PEERS":[{"PUBLICKEY":"aGVsbG8=","ENDPOINT":1}]}}]}'),
    ("sb-hy-version-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"hysteria","settings":{"VERSION":"2","ADDRESS":"a.com","PORT":443}}]}'),
    ("sb-masque-rdns-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"masque","settings":{"ADDRESS":"a.com","PORT":443,"REMOTEDNS":1}}]}'),
    ("sb-socks-servers-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"socks","settings":{"SERVERS":1}}]}'),
    ("sb-socks-server-address-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"socks","settings":{"SERVERS":[{"ADDRESS":1}]}}]}'),
    ("sb-http-servers-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"http","settings":{"SERVERS":1}}]}'),
    ("sb-socks-users-elem-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"socks","settings":{"SERVERS":[{"ADDRESS":"a.com","PORT":1080,"USERS":[1]}]}}]}'),
    ("sb-socks-user-level-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"socks","settings":{"SERVERS":[{"ADDRESS":"a.com","PORT":1080,"USERS":[{"LEVEL":"x"}]}]}}]}'),
    ("sb-socks-server-elem-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"socks","settings":{"SERVERS":["x"]}}]}'),
    ("sb-ds-security-bogus",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},'
     '"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"security":"bogus"}}}}]}'),
    ("sb-ds-network-bogus",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},'
     '"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"network":"bogus"}}}}]}'),
    ("sb-ds-nested-security-bogus",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},'
     '"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"mode":"packet-up","downloadSettings":{"security":"bogus"}}}}}}]}'),
    ("sb-vless-none-public",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},'
     '"streamSettings":{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up"}}}]}'),
    ("sb-http-user-pass-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"http","settings":{"SERVERS":[{"ADDRESS":"a.com","PORT":80,"USERS":[{"PASS":1}]}]}}]}'),
    ("sb-http-server-users-type",
     '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"http","settings":{"SERVERS":[{"ADDRESS":"a.com","PORT":80,"USERS":1}]}}]}'),
    ("sb-version-max",
     '{"version":{"min":"1.0","max":"9.0"},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
     '"outbounds":[{"protocol":"freedom"}]}'),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

# 批次 361：`.pb`（protobuf）配置——官方不走 `infra/conf.Build`，只做反序列化 +
# `core.New` 建 feature。`cfg` 用 {"__pb__": <样本相对路径>} 表示二进制文件，
# 由 main 复制到临时目录后按 `-c <path>` 运行。
PB_DIR = os.path.join(ROOT, "pb")
CASES += [
    ("sb-pb-ok", {"__pb__": "ok.pb"}),
    ("sb-pb-empty", {"__pb__": "empty.pb"}),
    ("sb-pb-unknown-proxy", {"__pb__": "bad_proxy.pb"}),
    ("sb-pb-unknown-transport", {"__pb__": "bad_transport.pb"}),
    ("sb-pb-invalid-wire", {"__pb__": "bad_wire.pb"}),
]

# 批次 364：`routing.rules[].webhook` 的 `conf.WebhookRuleConfig` 字段类型（url/deduplication/headers）
_HOOK = ('"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
         '"outbounds":[{"tag":"d","protocol":"freedom"}]')
def _hook(rule):
    return '{"routing":{"rules":[%s]},%s}' % (rule, _HOOK)


CASES += [
    ("sb-webhook-url-type", _hook('{"type":"field","outboundTag":"d","webhook":{"URL":5}}')),
    ("sb-webhook-dedup-string", _hook('{"type":"field","outboundTag":"d","webhook":{"deduplication":"x"}}')),
    ("sb-webhook-dedup-overflow", _hook('{"type":"field","outboundTag":"d","webhook":{"DEDUPLICATION":4294967296}}')),
    ("sb-webhook-headers-type", _hook('{"type":"field","outboundTag":"d","webhook":{"headers":1}}')),
    ("sb-webhook-not-object", _hook('{"type":"field","outboundTag":"d","webhook":5}')),
]
CASES = [(n, json.loads(c) if isinstance(c, str) else c) for n, c in CASES]

if __name__ == "__main__":
    raise SystemExit(main())
