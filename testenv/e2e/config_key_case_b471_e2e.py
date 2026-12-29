#!/usr/bin/env python3
"""b471 定点 e2e：配置解码期键名大小写四区域 + socks servers.address 四态（批次 471）。

本脚本**不登记**进 artifacts/e2e-all.sh 主表（settingsbuild 的 189/189 是门禁基线，
不往 settingsbuild_e2e.py 加例以免口径漂移）。全部用例都是配置期路径（`-test`/`-dump`，
不监听端口），样本与 artifacts/logs/b471-oracle-cases 逐字一致（官方 Xray 26.11.9 取证）。

覆盖矩阵（artifacts/logs/b471-oracle-matrix.md）：
- B1–B5  sockopt.customSockopt 元素字段名层（大写/混合/外层/相邻 tcpFastOpen 对照）；
- B6–B10 routing.rules[].webhook 内部字段（合法变体、URL 类型错链、webhook 非有效匹配字段）；
- B11–B14 vless 出站 settings.reverse 内部字段（合法变体 + TAG 类型错链）；
- B15–B24 用户数据 map 键（headers/hosts/portMap/attrs）**逐字保留、不折叠**，
  以及 http settings 字段名 HEADERS 层对照；
- C1–C4  socks 出站 servers[].address 缺/null/空串/类型错四态（配置期不新增缺地址报错）。

硬边界（见 KNOWN-DIFF 批次 471「不对齐」决定）：
1. 用户数据 map 内层键官方不做大小写折叠，B17/B21 用同名异大小写共存锁死；
2. socks 缺/null/空 address 官方 -test 均 rc0，本脚本只锁「不新增配置期报错」，运行期形态延后。

每条断言都应能在对应源码回退（负向对照）下 FAIL；负向日志见 artifacts/logs/b471-negative-*.log。
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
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


def rxray(args, cwd=None):
    env = {k: v for k, v in os.environ.items()
           if k not in ("XRAY_JSON_STRICT", "xray.json.strict")}
    env["XRAY_LOCATION_ASSET"] = ASSET
    p = subprocess.run(
        [BIN] + args, capture_output=True, text=True, env=env,
        cwd=cwd, timeout=60,
    )
    return p.returncode, p.stdout, p.stderr


def norm(s, tmp):
    """归一化动态段：临时绝对路径、时间戳。"""
    s = s.replace(tmp, "<CFG>")
    s = re.sub(r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+", "<TS>", s)
    return s


def dig(obj, *path):
    cur = obj
    for p in path:
        if isinstance(p, int):
            cur = cur[p] if isinstance(cur, list) and len(cur) > p else None
        elif isinstance(cur, dict):
            cur = cur.get(p)
        else:
            cur = None
        if cur is None:
            return None
    return cur


def find_first(obj, key):
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            hit = find_first(v, key)
            if hit is not None:
                return hit
    elif isinstance(obj, list):
        for it in obj:
            hit = find_first(it, key)
            if hit is not None:
                return hit
    return None


# 样本逐字取自 artifacts/logs/b471-oracle-cases/*.json（官方 oracle 取证）。
SAMPLES = {
    "k1": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "freedom", "tag": "direct", "streamSettings": {
    "sockopt": {"customSockopt": [
      {"SYSTEM": "linux", "NETWORK": "tcp", "LEVEL": "6", "OPT": "42", "VALUE": "7", "TYPE": "int"}]}}}]
}""",
    "k2": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "freedom", "tag": "direct", "streamSettings": {
    "sockopt": {"customSockopt": [
      {"System": "linux", "Network": "tcp", "Level": "6", "Opt": "42", "Value": "7", "Type": "int"}]}}}]
}""",
    "k1b": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "freedom", "tag": "direct", "streamSettings": {
    "sockopt": {"CUSTOMSOCKOPT": [
      {"system": "linux", "network": "tcp", "level": "6", "opt": "42", "value": "7", "type": "int"}]}}}]
}""",
    "k3": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "freedom", "tag": "direct", "streamSettings": {
    "sockopt": {"TCPFASTOPEN": true}}}]
}""",
    "k4b": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"domain": ["example.com"], "outboundTag": "direct",
    "webhook": {"URL": "http://127.0.0.1:9999/hook", "DEDUPLICATION": 10,
                "HEADERS": {"X-Token": "abc"}}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k5b": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"domain": ["example.com"], "outboundTag": "direct",
    "webhook": {"url": "http://127.0.0.1:9999/hook", "deduplication": 10,
                "headers": {"X-Token": "abc"}}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k4c": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"domain": ["example.com"], "outboundTag": "direct",
    "webhook": {"URL": 123}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k4d": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"domain": ["example.com"], "outboundTag": "direct",
    "WEBHOOK": {"url": "http://127.0.0.1:9999/hook"}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k4": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"outboundTag": "direct",
    "webhook": {"URL": "http://127.0.0.1:9999/hook", "DEDUPLICATION": 10,
                "HEADERS": {"X-Token": "abc"}}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k5": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"outboundTag": "direct",
    "webhook": {"url": "http://127.0.0.1:9999/hook",
                "headers": {"X-Test-One": "a", "x-test-two": "b"}}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k6": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "vless", "tag": "vless-out", "settings": {
    "address": "127.0.0.1", "port": 443, "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
    "encryption": "none",
    "reverse": {"TAG": "rev-tag", "SNIFFING": {"ENABLED": true}}}}]
}""",
    "k7": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "vless", "tag": "vless-out", "settings": {
    "address": "127.0.0.1", "port": 443, "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
    "encryption": "none",
    "reverse": {"Tag": "rev-tag", "Sniffing": {"Enabled": true}}}}]
}""",
    "k6c": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "vless", "tag": "vless-out", "settings": {
    "address": "127.0.0.1", "port": 443, "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
    "encryption": "none",
    "REVERSE": {"tag": "rev-tag", "sniffing": {"enabled": true}}}}]
}""",
    "k6b": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "vless", "tag": "vless-out", "settings": {
    "address": "127.0.0.1", "port": 443, "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
    "encryption": "none",
    "reverse": {"TAG": 123}}}]
}""",
    "k8": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "http", "tag": "http-out", "settings": {
    "address": "127.0.0.1", "port": 8080,
    "headers": {"X-Foo": "bar", "x-baz": "qux"}}}]
}""",
    "k8b": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "http", "tag": "http-out", "settings": {
    "address": "127.0.0.1", "port": 8080,
    "headers": {"X-Foo": "a", "x-foo": "b"}}}]
}""",
    "k9": """{
  "log": {"loglevel": "warning"},
  "dns": {"servers": ["1.1.1.1"], "hosts": {"EXAMPLE.COM": "1.2.3.4", "example.org": "5.6.7.8"}},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k10": """{
  "log": {"loglevel": "warning"},
  "inbounds": [{"protocol": "dokodemo-door", "port": 12345, "tag": "doko-in",
    "settings": {"address": "127.0.0.1",
                 "portMap": {"80": "127.0.0.1:8080", "HTTP": "127.0.0.1:8081"}}}],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k11": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"outboundTag": "direct",
    "attrs": {"X-Custom": "v", "x-lower": "w"}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k11b": """{
  "log": {"loglevel": "warning"},
  "routing": {"rules": [{"outboundTag": "direct",
    "attrs": {"X-Custom": "v", "x-custom": "w"}}]},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}]
}""",
    "k12": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "http", "tag": "http-out", "settings": {
    "address": "127.0.0.1", "port": 8080, "HEADERS": {"X-Foo": "bar"}}}]
}""",
    "s1": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "socks", "tag": "socks-out",
    "settings": {
    "port": 1080
}}]
}""",
    "s2": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "socks", "tag": "socks-out",
    "settings": {
    "address": null,
    "port": 1080
}}]
}""",
    "s3": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "socks", "tag": "socks-out",
    "settings": {
    "address": 123,
    "port": 1080
}}]
}""",
    "s4": """{
  "log": {"loglevel": "warning"},
  "outbounds": [{"protocol": "socks", "tag": "socks-out",
    "settings": {
    "address": "",
    "port": 1080
}}]
}""",
}

# 合法变体（大写/混合/外层）在 -test 下都应 rc0。
LEGAL_RC0 = ["k1", "k2", "k1b", "k3", "k4b", "k5b", "k4d",
             "k6", "k7", "k6c", "k8", "k11", "k12"]


def main():
    tmp = tempfile.mkdtemp(prefix="b471-keycase-")
    try:
        data = {}
        for cid, text in SAMPLES.items():
            p = os.path.join(tmp, f"{cid}.json")
            with open(p, "w") as f:
                f.write(text)
            trc, tout, _ = rxray(["run", "-c", p, "-test"], cwd=tmp)
            drc, dout, _ = rxray(["run", "-c", p, "-dump"], cwd=tmp)
            dj = None
            if drc == 0:
                try:
                    dj = json.loads(dout)
                except json.JSONDecodeError:
                    dj = None
            data[cid] = {"p": p, "trc": trc, "tout": norm(tout, tmp),
                         "drc": drc, "dout": norm(dout, tmp), "dj": dj}

        def t(cid):
            return data[cid]["trc"], data[cid]["tout"]

        def d(cid):
            return data[cid]["drc"], data[cid]["dout"], data[cid]["dj"]

        # ---------- B1–B5 customSockopt 元素字段名层 ----------
        rc, out = t("k1")
        check("[b471-b1-k1-test-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out[-300:]}")

        _, _, dj = d("k1")
        cs = find_first(dj, "customSockopt") if dj else None
        check("[b471-b2-k1-dump-lower-six-fields]",
              cs == [{"system": "linux", "network": "tcp", "level": "6",
                      "opt": "42", "value": "7", "type": "int"}],
              f"dump={cs}")

        rc, out = t("k2")
        check("[b471-b3-k2-mixed-test-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc}")

        rc, out = t("k1b")
        _, _, dj = d("k1b")
        csb = find_first(dj, "customSockopt") if dj else None
        check("[b471-b4-k1b-outer-upper-dump]",
              rc == 0 and csb == [{"system": "linux", "network": "tcp", "level": "6",
                                   "opt": "42", "value": "7", "type": "int"}],
              f"rc={rc} cs={csb}")

        rc, out = t("k3")
        _, _, dj = d("k3")
        sockopt = find_first(dj, "sockopt") if dj else None
        check("[b471-b5-k3-tcpfastopen-field]",
              rc == 0 and isinstance(sockopt, dict) and sockopt.get("tcpFastOpen") is True,
              f"rc={rc} sockopt={sockopt}")

        # ---------- B6–B10 webhook 内部 ----------
        rc, out = t("k4b")
        check("[b471-b6-k4b-effective-upper-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc} {out[-200:]}")
        rc, out = t("k5b")
        check("[b471-b7-k5b-effective-lower-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc}")

        rc, out = t("k4c")
        check("[b471-b8-k4c-webhook-url-typeerr]",
              rc == 23
              and "infra/conf: failed to build routing configuration > infra/conf: invalid field rule >" in out
              and "json: cannot unmarshal number into Go struct field RawFieldRule.webhook.URL of type string" in out,
              f"rc={rc} {out[-400:]}")

        rc, out = t("k4d")
        check("[b471-b9-k4d-outer-webhook-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc}")

        # webhook 不是有效匹配字段：k4/k5 仅 outboundTag+webhook 官方 rc23。
        wh_no_effect = True
        wh_detail = []
        for cid in ("k4", "k5"):
            rc, out = t(cid)
            cond = rc == 23 and "app/router: this rule has no effective fields" in out
            wh_no_effect = wh_no_effect and cond
            wh_detail.append(f"{cid}:{cond}")
        check("[b471-b10-webhook-not-effective-field]", wh_no_effect, " ".join(wh_detail))

        # ---------- B11–B14 vless settings.reverse ----------
        for cid, label in (("k6", "upper"), ("k7", "mixed"), ("k6c", "outer-upper")):
            rc, out = t(cid)
            check(f"[b471-b1{ {'k6':1,'k7':2,'k6c':3}[cid] }-k{cid[1:]}-reverse-{label}-ok]",
                  rc == 0 and "Configuration OK." in out, f"rc={rc} {out[-200:]}")

        rc, out = t("k6b")
        check("[b471-b14-k6b-reverse-tag-typeerr]",
              rc == 23
              and "failed to build outbound config with tag vless-out > infra/conf: failed to load outbound detour config for protocol vless >" in out
              and "json: cannot unmarshal number into Go struct field VLessOutboundConfig.reverse.TAG of type string" in out,
              f"rc={rc} {out[-450:]}")

        # ---------- B15–B24 用户数据 map 键 + 字段名层对照 ----------
        rc, out = t("k8")
        check("[b471-b15-k8-http-headers-mixed-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc}")

        _, _, dj = d("k8b")
        h8b = dig(dj, "outbounds", 0, "settings", "headers") if dj else None
        check("[b471-b16-k8b-http-headers-samename-coexist]",
              h8b == {"X-Foo": "a", "x-foo": "b"},
              f"headers={h8b}（官方不折叠同名异大小写，负向折叠必须 FAIL）")

        _, _, dj = d("k9")
        hosts = dig(dj, "dns", "hosts", "Hosts") if dj else None
        check("[b471-b17-k9-dns-hosts-key-verbatim]",
              isinstance(hosts, dict) and "EXAMPLE.COM" in hosts and "example.org" in hosts,
              f"hosts={hosts}")

        _, _, dj = d("k10")
        pmap = dig(dj, "inbounds", 0, "settings", "portMap") if dj else None
        check("[b471-b18-k10-portmap-keys-verbatim]",
              pmap == {"80": "127.0.0.1:8080", "HTTP": "127.0.0.1:8081"},
              f"portMap={pmap}")

        rc, out = t("k11")
        check("[b471-b19-k11-attrs-mixed-ok]", rc == 0 and "Configuration OK." in out, f"rc={rc}")

        _, _, dj = d("k11b")
        attrs = dig(dj, "routing", "rules", 0, "attrs") if dj else None
        check("[b471-b20-k11b-attrs-samename-coexist]",
              attrs == {"X-Custom": "v", "x-custom": "w"},
              f"attrs={attrs}（官方不折叠同名异大小写，负向折叠必须 FAIL）")

        _, _, dj = d("k5")
        wh_headers = dig(dj, "routing", "rules", 0, "webhook", "headers") if dj else None
        check("[b471-b21-k5-webhook-headers-dump-verbatim]",
              wh_headers == {"X-Test-One": "a", "x-test-two": "b"},
              f"webhook.headers={wh_headers}")

        rc, out = t("k12")
        check("[b471-b22-k12-http-headers-field-name-ok]",
              rc == 0 and "Configuration OK." in out, f"rc={rc} {out[-200:]}")

        all_legal = all(data[c]["trc"] == 0 for c in LEGAL_RC0)
        check("[b471-b24-legal-variants-all-rc0]", all_legal,
              "非法/大写/混合/外层合法变体应与小写基线同为 rc0")

        # ---------- C1–C4 socks servers[].address 四态 ----------
        rc, out = t("s1")
        check("[b471-c1-s1-missing-address-rc0-no-error]",
              rc == 0 and "Configuration OK." in out
              and "invalid address" not in out and "address is not set" not in out
              and "panic" not in out.lower(),
              f"rc={rc} {out[-300:]}（配置期不得新增官方没有的缺地址报错）")

        # s1/s2/s4 的 -dump 形态：缺键 / null / 空串（-dump 不跑 Build）。
        # v26.12.22 起出站 settings 扁平化，socks 的地址直接躺在 `settings.address`，
        # 不再有 `servers` 数组。
        dump_shapes = True
        shape_detail = []
        _, _, dj1 = d("s1")
        s1srv = dig(dj1, "outbounds", 0, "settings") if dj1 else None
        cond1 = isinstance(s1srv, dict) and "address" not in s1srv and s1srv.get("port") == 1080
        dump_shapes = dump_shapes and cond1
        shape_detail.append(f"s1:{cond1}")
        _, _, dj2 = d("s2")
        s2addr = dig(dj2, "outbounds", 0, "settings", "address") if dj2 else None
        cond2 = s2addr is None
        dump_shapes = dump_shapes and cond2
        shape_detail.append(f"s2:{cond2}")
        _, _, dj4 = d("s4")
        s4addr = dig(dj4, "outbounds", 0, "settings", "address") if dj4 else None
        cond4 = s4addr == ""
        dump_shapes = dump_shapes and cond4
        shape_detail.append(f"s4:{cond4}")
        check("[b471-c2-s1s2s4-dump-address-shapes]", dump_shapes, " ".join(shape_detail))

        rc, out = t("s3")
        check("[b471-c3-s3-number-address-typeerr]",
              rc == 23
              and "failed to build outbound config with tag socks-out > infra/conf: failed to load outbound detour config for protocol socks >" in out
              and "infra/conf: invalid address: 123 > json: cannot unmarshal number into Go value of type string" in out
              and "Go struct field" not in out.split("invalid address: 123", 1)[1][:120],
              f"rc={rc} {out[-450:]}（最内层无结构体字段路径）")

        # s3 的 -dump 不跑 Build：rc0 且原样保留数字 123（dump/test rc 差异本身是断言维度）。
        drc, _, dj3 = d("s3")
        s3addr = dig(dj3, "outbounds", 0, "settings", "address") if dj3 else None
        check("[b471-c4-s3-dump-preserves-number]",
              drc == 0 and s3addr == 123, f"drc={drc} address={s3addr}")

        print(f"\n{ok}/{ok + fail} config_key_case_b471 cases passed")
        return 0 if fail == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
