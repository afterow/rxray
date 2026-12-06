#!/usr/bin/env python3
"""批次 471：`xray api lsi/lso/lsrules` 与 `xray convert pb` 对拍。

发现的真实差异（都跟 pb 编译路径有关，`run` 路径不走它，所以平时看不出来）：

- `freedom` 的 `fragment` / `noises` 在 pb 里完全没实现 —— 只要配置里带这两项，
  `xray convert pb` 直接报 `freedom settings.fragment 暂未实现`；
- 官方 `NetworkList.Build()` 在没写 `network` 时返回 `[TCP]`，rxray 不写这个缺省，
  `lsi` 里 dokodemo 的 `allowedNetworks` 就少一项；
- 官方结构里已经删掉的键（http 的 `timeout`、socks 的 `clients`）Go 的 `json.Unmarshal`
  直接忽略，rxray 的严格校验把它当「未实现」报错。

后果比单条报错严重：`ApiState::from_raw` 靠 `build_config` 生成快照，一处失败就整体早退，
`lsi`/`lso`/`lsrules` 全返回 `{}`，`bi` 报 `cannot find tag`，`inboundusercount` 报
`handler not found` —— 全是没有提示的空结果。

# E2E_PORTS: 25001-25019
"""
import json
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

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


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def full_config(api_port, doko_port, http_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["HandlerService", "RoutingService", "StatsService"]},
        "inbounds": [
            {
                "tag": "api-in",
                "listen": "127.0.0.1",
                "port": api_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            {
                "tag": "doko",
                "listen": "127.0.0.1",
                "port": doko_port,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "1.1.1.1",
                    "port": 80,
                    "network": "tcp,udp",
                    "userLevel": 7,
                    "portMap": {"80": "1.1.1.1:8080"},
                },
            },
            # `timeout` 是官方结构里已经删掉的字段
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
                "settings": {"timeout": 300, "userLevel": 3, "accounts": [{"user": "h", "pass": "p"}]},
            },
            # `clients` 同上
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "password", "clients": [{"user": "u", "pass": "p"}], "udp": True},
            },
        ],
        "outbounds": [
            {
                "tag": "frag",
                "protocol": "freedom",
                "settings": {
                    "fragment": {"packets": "tlshello", "length": "100-200", "interval": "10-20"}
                },
            },
            {
                "tag": "noise",
                "protocol": "freedom",
                "settings": {
                    "noises": [
                        {"type": "str", "packet": "hello", "applyTo": "ipv6"},
                        {"type": "hex", "packet": "deadbeef", "delay": "3-9"},
                        {"type": "rand", "packet": "10-20"},
                    ]
                },
            },
            {"tag": "black", "protocol": "blackhole", "settings": {"response": {"type": "http"}}},
        ],
        "routing": {
            "balancers": [
                {"tag": "b1", "selector": ["frag", "noise"], "strategy": {"type": "roundRobin"}}
            ],
            "rules": [
                {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
                {"type": "field", "ruleTag": "r1", "domain": ["example.com"], "outboundTag": "frag"},
                {"type": "field", "ruleTag": "r2", "ip": ["10.0.0.0/8"], "outboundTag": "noise"},
            ],
        },
    }


def launch(binary, cfg, tag):
    fd, path = tempfile.mkstemp(prefix=f"{tag}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/api_list-{tag}.log", "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, cfg["inbounds"][0]["port"]


def wait_api(port, proc):
    for _ in range(200):
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def call(binary, api_port, *args):
    r = subprocess.run(
        [binary, "api", *args, f"--server=127.0.0.1:{api_port}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return r.returncode, r.stdout, r.stderr


def norm_inbounds(obj):
    items = []
    for item in sorted(obj.get("inbounds", []), key=lambda x: x.get("tag", "")):
        item = json.loads(json.dumps(item))
        rs = item.get("receiverSettings")
        if isinstance(rs, dict) and "portList" in rs:
            rs["portList"] = "<port>"  # 两侧各起各的端口，只比「有没有这个字段」
        items.append(item)
    return items


def norm_outbounds(obj):
    return sorted((json.loads(json.dumps(x)) for x in obj.get("outbounds", [])), key=lambda x: x.get("tag", ""))


def norm_rules(obj):
    return sorted(
        (json.loads(json.dumps(x)) for x in obj.get("rules", [])),
        key=lambda x: (x.get("ruleTag", ""), x.get("tag", "")),
    )


def convert_pb(binary, cfg):
    fd, path = tempfile.mkstemp(prefix="pb-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    out = path + ".pb"
    r = subprocess.run([binary, "convert", "pb", "-o", out, path], capture_output=True, text=True)
    data = open(out, "rb").read() if os.path.exists(out) else None
    for name in (path, out):
        if os.path.exists(name):
            os.unlink(name)
    return r.returncode, data, r.stderr


PB_CASES = {
    "fragment tlshello": {
        "outbounds": [
            {"tag": "f", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello", "length": "100-200", "interval": "10-20"}}}
        ]
    },
    "fragment 区间与 maxSplit": {
        "outbounds": [
            {"tag": "f", "protocol": "freedom",
             "settings": {"fragment": {"packets": "2-9", "length": "1", "interval": "0-5", "maxSplit": "3-4"}}}
        ]
    },
    "noises 四种 type": {
        "outbounds": [
            {"tag": "f", "protocol": "freedom",
             "settings": {"noises": [
                 {"type": "str", "packet": "hello", "applyTo": "ipv6"},
                 {"type": "hex", "packet": "deadbeef", "delay": "3-9"},
                 {"type": "base64", "packet": "aGVsbG8"},
                 {"type": "rand", "packet": "10-20", "applyTo": "all"},
             ]}}
        ]
    },
    "dokodemo 默认网络": {
        "inbounds": [
            {"tag": "d", "listen": "127.0.0.1", "port": 1234, "protocol": "dokodemo-door",
             "settings": {"address": "1.1.1.1"}}
        ]
    },
    "遗留键 timeout/clients": {
        "inbounds": [
            {"tag": "h", "listen": "127.0.0.1", "port": 1234, "protocol": "http",
             "settings": {"timeout": 300, "accounts": [{"user": "a", "pass": "b"}]}},
            {"tag": "s", "listen": "127.0.0.1", "port": 1235, "protocol": "socks",
             "settings": {"auth": "password", "clients": [{"user": "a", "pass": "b"}]}},
        ]
    },
}

ERROR_CASES = {
    "fragment 缺 length": {
        "outbounds": [
            {"tag": "f", "protocol": "freedom",
             "settings": {"fragment": {"packets": "tlshello", "interval": "1-2"}}}
        ]
    },
    "单数 noise 已移除": {
        "outbounds": [
            {"tag": "f", "protocol": "freedom",
             "settings": {"noise": {"type": "rand", "packet": "1-2"}}}
        ]
    },
}


def main():
    # 每侧的四个端口各自探测，不要用 `base + 1/+2/+3` 硬凑：两次 `free_port()` 可能只差
    # 一两个号（并行分片共用端口池时尤其如此），硬凑出来的区间就会和另一侧的端口重叠，
    # 表现为 rxray 起来就 `Address already in use`。
    ports = {tag: [free_port() for _ in range(4)] for tag in ("off", "rx")}
    api_ports = {tag: p[0] for tag, p in ports.items()}
    procs = {}
    cfgs = {}
    for tag, binary in (("off", OFFICIAL), ("rx", RXRAY)):
        cfg = full_config(*ports[tag])
        cfgs[tag] = cfg
        procs[tag] = launch(binary, cfg, tag)

    try:
        up = {tag: wait_api(api_ports[tag], procs[tag][0]) for tag in procs}
        check("两侧 API 都能连上", all(up.values()), str(up))
        if not all(up.values()):
            return 1
        time.sleep(0.3)

        # ---- lsi ----
        o = call(OFFICIAL, api_ports["off"], "lsi")
        r = call(RXRAY, api_ports["rx"], "lsi")
        check("lsi 请求成功", o[0] == 0 and r[0] == 0, f"off={o[:1]} rx={r[:1]} {r[2][:120]}")
        oj, rj = json.loads(o[1] or "{}"), json.loads(r[1] or "{}")
        check("lsi 条目数与 tag 集合一致",
              norm_inbounds(oj) and norm_inbounds(rj) and
              [x["tag"] for x in norm_inbounds(oj)] == [x["tag"] for x in norm_inbounds(rj)],
              f"off={[x.get('tag') for x in oj.get('inbounds', [])]} "
              f"rx={[x.get('tag') for x in rj.get('inbounds', [])]}")
        for name, off_item, rx_item in zip(
            [x["tag"] for x in norm_inbounds(oj)], norm_inbounds(oj), norm_inbounds(rj)
        ):
            check(f"lsi[{name}] 字段一致", off_item == rx_item, f"\noff={off_item}\nrx ={rx_item}")

        # 硬编码：防止两侧一起错
        doko = next((x for x in rj.get("inbounds", []) if x.get("tag") == "doko"), {})
        check("dokodemo 显式 network 是 TCP,UDP",
              doko.get("proxySettings", {}).get("allowedNetworks") == ["TCP", "UDP"],
              str(doko.get("proxySettings")))
        http_v = next((x for x in rj.get("inbounds", []) if x.get("tag") == "http-in"), {})
        check("http 遗留 timeout 未进 pb",
              "timeout" not in http_v.get("proxySettings", {}), str(http_v.get("proxySettings")))
        socks_v = next((x for x in rj.get("inbounds", []) if x.get("tag") == "socks-in"), {})
        check("socks 遗留 clients 当成空账号表",
              socks_v.get("proxySettings", {}).get("accounts") is None
              and socks_v.get("proxySettings", {}).get("authType") == "PASSWORD",
              str(socks_v.get("proxySettings")))

        # ---- lsi --isOnlyTags=true ----
        o2 = call(OFFICIAL, api_ports["off"], "lsi", "--isOnlyTags=true")
        r2 = call(RXRAY, api_ports["rx"], "lsi", "--isOnlyTags=true")
        oj2 = json.loads(o2[1] or "{}")
        rj2 = json.loads(r2[1] or "{}")
        check("lsi 只回 tag 时条目集合一致",
              sorted(x.get("tag") for x in oj2.get("inbounds", []))
              == sorted(x.get("tag") for x in rj2.get("inbounds", [])),
              f"\noff={oj2}\nrx ={rj2}")

        # ---- lso ----
        o = call(OFFICIAL, api_ports["off"], "lso")
        r = call(RXRAY, api_ports["rx"], "lso")
        oj, rj = json.loads(o[1] or "{}"), json.loads(r[1] or "{}")
        check("lso 出站集合一致", norm_outbounds(oj) == norm_outbounds(rj),
              f"\noff={norm_outbounds(oj)}\nrx ={norm_outbounds(rj)}")
        frag = next((x for x in rj.get("outbounds", []) if x.get("tag") == "frag"), {})
        check("freedom fragment 落到 pb",
              frag.get("proxySettings", {}).get("fragment")
              == {"packetsTo": 1, "lengthMin": 100, "lengthMax": 200,
                  "intervalMin": 10, "intervalMax": 20},
              str(frag.get("proxySettings")))
        noise = next((x for x in rj.get("outbounds", []) if x.get("tag") == "noise"), {})
        noises = noise.get("proxySettings", {}).get("noises") or []
        check("freedom noises 三条都在",
              len(noises) == 3 and noises[0].get("packet") == [104, 101, 108, 108, 111]
              and noises[0].get("applyTo") == "ipv6"
              and noises[1].get("packet") == [222, 173, 190, 239]
              and noises[2].get("lengthMin") == 10 and noises[2].get("applyTo") == "ip",
              str(noises))

        # ---- lsrules ----
        o = call(OFFICIAL, api_ports["off"], "lsrules")
        r = call(RXRAY, api_ports["rx"], "lsrules")
        oj, rj = json.loads(o[1] or "{}"), json.loads(r[1] or "{}")
        check("lsrules 规则集合一致", norm_rules(oj) == norm_rules(rj),
              f"\noff={norm_rules(oj)}\nrx ={norm_rules(rj)}")
        check("lsrules 三条都在", len(rj.get("rules", [])) == 3, str(rj.get("rules")))

        # ---- convert pb 字节级对拍 ----
        for name, cfg in PB_CASES.items():
            a = convert_pb(OFFICIAL, cfg)
            b = convert_pb(RXRAY, cfg)
            check(f"convert pb [{name}] 字节一致",
                  a[0] == 0 and b[0] == 0 and a[1] == b[1],
                  f"off rc={a[0]} {a[2][:100]} / rx rc={b[0]} {b[2][:100]} / "
                  f"len={len(a[1] or b'')} vs {len(b[1] or b'')}")

        # ---- 错误路径文案 ----
        for name, cfg in ERROR_CASES.items():
            a = convert_pb(OFFICIAL, cfg)
            b = convert_pb(RXRAY, cfg)
            check(f"convert pb [{name}] 两侧都失败", a[0] != 0 and b[0] != 0,
                  f"off rc={a[0]} rx rc={b[0]}")
            key = "Length can't be empty" if "length" in name else "has been removed"
            check(f"convert pb [{name}] 文案一致",
                  key in a[2] and key in b[2], f"off={a[2][:120]} rx={b[2][:120]}")

        print(f"{ok} passed, {fail} failed")
        return 0 if fail == 0 else 1
    finally:
        for proc, path, _ in procs.values():
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            os.unlink(path)


if __name__ == "__main__":
    raise SystemExit(main())