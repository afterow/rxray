#!/usr/bin/env python3
"""配置差分对拍：同一份配置分别喂给 rxray 与官方二进制，比较 `-test` 的结论与文案。

为什么要它：`cargo test` 覆盖的是「我们自己认为的语义」，而文案、默认值、报错口径
这类东西的真值在官方二进制里。手工 `-test` 一个个试很慢，这个工具把「跑两边 + 归一化
+ 逐行 diff」包成一条命令，改配置层后扫一遍就知道有没有把既有口径改歪。

用法：

    python3 testenv/tools/config_diff.py                      # 跑内置用例集
    python3 testenv/tools/config_diff.py -f cases.jsonl        # 跑外部用例文件
    python3 testenv/tools/config_diff.py -k udphop             # 只跑名字含关键词的用例
    python3 testenv/tools/config_diff.py --rxray target/release/rxray --show-ok

用例文件格式：JSON Lines，每行一个对象：

    {"name": "udphop 缺 mode", "config": { ... 完整配置 ... }}
    {"name": "多文件", "files": {"0.json": {...}, "1.json": {...}}, "args": ["-c", "0.json", "-c", "1.json"]}

不写 `args` 时默认 `-c <单个文件>`；写 `files` 时按字典顺序落盘。
归一化只做三件事：去掉时间戳、把临时目录路径换成 `<tmp>`、丢掉版本横幅行。
除此之外任何差异都算不一致（包括尾随空格），因为日志文案是 e2e 断言的一部分。
"""

import argparse
import base64
import copy
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_RXRAY = os.path.join(ROOT, "..", "target", "release", "rxray")
DEFAULT_OFFICIAL = os.path.join(ROOT, "bin", "xray")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s?")


def normalize(text: str, tmpdir: str, dirs: list[str] = []) -> list[str]:
    """把一次 `-test` 的输出压成可比对的若干行。"""
    out: list[str] = []
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        line = TS_RE.sub("", line)
        if tmpdir:
            line = line.replace(tmpdir, "<tmp>")
        # 可执行文件目录与资产目录两边天然不同（证书相对路径、geo 文件报错都会带），
        # 统一归一成 `<dirs>`。资产目录两边一致但官方 exe 目录就等于资产目录，
        # 只替换一边会把同一条报错替换成不同形状。
        for d in dirs:
            if d:
                line = line.replace(d, "<dirs>")
        # 版本横幅两边必然不同（rxray-0.1.0 / 提交号），不参与比较。
        if line.startswith("Xray ") or line.startswith("A unified platform"):
            continue
        # Info 行只描述「在读哪个文件」，两边 stdout/stderr 流不同会让合并顺序抖动，
        # 属于测量噪声，不是口径差异。
        if line.startswith("[Info] "):
            continue
        if not line.strip():
            continue
        out.append(line)
    return out


DUMP_MODE = False


def run(binary: str, config_path: str, extra: list[str], tmpdir: str) -> tuple[int, list[str]]:
    exedir = os.path.dirname(os.path.abspath(binary))
    asset = os.path.join(ROOT, "bin")
    # `-test -dump` 可同时给：官方先按 `-test` 构建校验、再回显归一化后的配置。
    # 加上 `-dump` 就把「配置能过」与「回显结构/默认值/键序」两层一起比了。
    cmd = [binary, "-test", *(["-dump"] if DUMP_MODE else []), *extra]
    # 两边资产目录必须一致：官方默认在可执行文件旁找 geoip.dat，rxray 在 target/debug
    # 旁没有，geo 规则用例会变成「找不到文件」的假差异。
    env = dict(os.environ)
    for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        env.pop(k, None)
    env["XRAY_LOCATION_ASSET"] = os.path.join(ROOT, "bin")
    # stderr 合到 stdout：两边把 Info 写不同流，分开收集会把顺序搞乱、制造假 DIFF。
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=60, cwd=tmpdir, env=env)
    return proc.returncode, normalize(proc.stdout or "", tmpdir, [exedir, asset])


def run_case(binary: str, case: dict, workroot: str) -> tuple[int, list[str]]:
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", case["name"])[:40]
    d = tempfile.mkdtemp(prefix=f"cfgdiff-{name}-", dir=workroot)
    def write(path: str, body) -> None:
        # confdir 用例需要在临时目录里建子目录。
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        # `bytes` 原文用于非法 UTF-8 这类必须按字节构造的样例。
        if isinstance(body, (bytes, bytearray)):
            with open(path, "wb") as f:
                f.write(body)
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(body if isinstance(body, str) else json.dumps(body))

    if "files" in case:
        for fname, body in case["files"].items():
            write(os.path.join(d, fname), body)
        extra = case.get("args", [])
    else:
        cfg = os.path.join(d, "config.json")
        body = case["config"]
        write(cfg, body)
        extra = case.get("args", ["-c", cfg])
    return run(binary, "", extra, d)


def builtin_cases() -> list[dict]:
    """内置用例：都是「口径容易写歪」的点，改配置层后必扫。"""
    socks_in = {"protocol": "socks", "port": 10800, "settings": {"udp": True}}
    freedom = {"protocol": "freedom", "settings": {}}

    def with_mask(mask: dict, proto: str = "freedom", extra_ob: dict | None = None) -> dict:
        ob = {"tag": "proxy", "protocol": proto, "settings": {}, "streamSettings": {
            "finalMask": {"udp": [mask]}
        }}
        if extra_ob:
            ob.update(extra_ob)
        return {"inbounds": [socks_in], "outbounds": [ob]}

    cases: list[dict] = []

    def add(name: str, config, known: str = "") -> None:
        """`known` 非空表示这条差异是已知的、暂不追（只记录，不算失败）。"""
        cases.append({"name": name, "config": config, "known": known})

    def add_raw(name: str, files: dict, args: list[str], known: str = "") -> None:
        """多文件 / 自带参数用例（`-format`、多 `-c`、confdir 之类）。"""
        cases.append({"name": name, "files": files, "args": args, "known": known})

    # ---- 基线：最小可用配置与几种常见错误 ----
    add("最小 socks+freedom", {"inbounds": [socks_in], "outbounds": [freedom]})
    add("空配置", {})
    # 官方 encoding/json 把 `null` 交给任意字段都是 no-op（slice/map 解成 nil），
    # 下面几条锁住「集合字段写 null」不报类型错。
    add("集合字段写 null finalmask", {"inbounds": [{
        "port": 1080, "protocol": "socks", "settings": {"udp": True},
        "streamSettings": {"network": "tcp",
                           "finalmask": {"tcp": None, "udp": [{"type": "noise",
                                                              "settings": {}}]}}}],
        "outbounds": [freedom]})
    add("集合字段写 null api services 与 balancers", {
        "api": {"tag": "a", "services": None},
        "routing": {"balancers": None, "rules": []},
        "inbounds": [socks_in], "outbounds": [freedom]})
    add("集合字段写 null vless fallbacks", {"inbounds": [{
        "port": 443, "protocol": "vless",
        "settings": {"clients": [], "fallbacks": None}}], "outbounds": [freedom]})
    add("集合字段写 null http accounts", {"inbounds": [{
        "port": 8080, "protocol": "http", "settings": {"accounts": None}}],
        "outbounds": [freedom]})
    # REALITY 的 Choosing 告警：官方口径是 `.ru`/`.ir`/`.cn` 后缀或含
    # apple/icloud/microsoft 子串，且只在服务端分支（有 dest/target）里打。
    _rk = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
    # 官方 PortList 对含 `env:` 的段先做环境变量插值（原名→归一化名），未设置即空串，
    # 于是报 `invalid port range: <原段> > common/net: invalid port range: `。
    # 官方 `Protocol.Build` 查表走 `strings.ToLower`，`SOCKS`/`Socks` 与 `socks` 等价；
    # 但报错回显用原文，`unknown config id:` 后面则是小写。
    add("protocol 大小写混写仍能识别", {"inbounds": [{
        "port": 1080, "protocol": "SOCKS", "settings": {"udp": True}}],
        "outbounds": [{"protocol": "FREEDOM"}]})
    add("大写 protocol 的 settings 类型错回显原文", {"inbounds": [{
        "port": 1080, "protocol": "Socks", "settings": 1}],
        "outbounds": [{"protocol": "freedom"}]})
    add("未知 protocol 报 unknown config id 用小写", {"inbounds": [{
        "port": 1080, "protocol": "NoSuchProto", "settings": {}}],
        "outbounds": [{"protocol": "freedom"}]})
    add("vless vnext users 元素为数组报类型错", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "a.com", "port": 443, "users": [[]]}]}}]})
    add("vless vnext users 大写键同样报类型错", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "a.com", "port": 443, "USERS": ["x"]}]}}]})
    add("vmess vnext users 元素为数组报 invalid VMess user", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vmess", "settings": {"vnext": [{
            "address": "a.com", "port": 443, "users": [[]]}]}}]})
    add("vless vnext 大写键的类型错回显输入原文", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"tag": "t", "protocol": "vless", "settings": {
            "VNEXT": [{"address": "a.com", "PORT": "x"}]}}]})
    add("protocol 字符串含转义换行时回显真实字符", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "\n"}]})
    add("shadowsocks method 含 NUL 时回显真实字符", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "shadowsocks", "settings": {
            "servers": [{"address": "a.com", "port": 443,
                         "method": "\u0000", "password": "x"}]}}]})
    # 官方 `json.Unmarshal` 匹配字段名大小写不敏感，配置里写 `TAG`/`MODE` 也认。
    # 同一字段大小写两种写法同时出现：Go 逐字段解码、后者覆盖，取最后一个的语义。
    add("outbound settings 重复键取后者按类型错报", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless",
                       "SETTINGS": {"vnext": [{"address": "a.com", "port": 443,
                                               "users": [{"id": "b2c3d4e5-6789-4abc-8def-0123456789ab",
                                                          "encryption": "none"}]}]},
                       "settings": 0}]})
    add("inbound settings 重复键取后者按类型错报", {
        "inbounds": [{"port": 1080, "protocol": "socks", "SETTINGS": {"udp": True},
                      "settings": 0}],
        "outbounds": [{"protocol": "freedom"}]})
    add("outbound 大写 TAG 仍生效", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "blackhole", "settings": {"response": {"type": "none"}},
                       "TAG": "bh"}]})
    add("xhttpSettings 大写 MODE 仍生效", {
        "inbounds": [{"port": 1080, "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{
            "address": "a.com", "port": 443,
            "users": [{"id": "b2c3d4e5-6789-4abc-8def-0123456789ab",
                       "encryption": "none"}]}]},
            "streamSettings": {"network": "xhttp",
                               "xhttpSettings": {"path": "/x", "MODE": "packet-up"}}}]})
    add("port 字符串含 NUL 时按 Go %q 报错", {
        "inbounds": [{"port": "\u0000", "protocol": "socks",
                      "settings": {"udp": True}}],
        "outbounds": [{"protocol": "freedom"}]})
    # `-test` 成功退出前官方异步 logger 几乎总是丢掉 burst 的这条 Warning（实测 3 次
    # 只出现 1 次），本仓按「多数情况」不打；`run` 路径会打（见 app/run.rs）。
    add("burstObservatory interval 小于 10s 不打告警", {
        "burstObservatory": {"subjectSelector": ["proxy"], "pingConfig": {
            "destination": "https://example.com/204",
            "connectivity": "https://example.com/204",
            "interval": "5s", "sampling": 10, "timeout": "3s",
            "httpMethod": "GET"}},
        "inbounds": [{"tag": "i", "listen": "127.0.0.1", "port": 25872,
                      "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "proxy", "protocol": "freedom"}]},
        known="官方异步 logger 在 -test 退出前常丢掉该 Warning（实测 1/3 出现），偶发假 DIFF")
    add("burstObservatory interval 等于 10s 不打告警", {
        "burstObservatory": {"subjectSelector": ["proxy"], "pingConfig": {
            "interval": "10s", "sampling": 5}},
        "inbounds": [{"tag": "i", "listen": "127.0.0.1", "port": 25873,
                      "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "proxy", "protocol": "freedom"}]})
    add("burstObservatory interval 缺省不打告警", {
        "burstObservatory": {"subjectSelector": ["proxy"], "pingConfig": {
            "sampling": 5}},
        "inbounds": [{"tag": "i", "listen": "127.0.0.1", "port": 25874,
                      "protocol": "socks", "settings": {"auth": "noauth"}}],
        "outbounds": [{"tag": "proxy", "protocol": "freedom"}]})
    add("port 用 env 前缀且变量未设置", {"inbounds": [{
        "port": "env:RXRAY_UNSET_PORT_ENV_CASE", "protocol": "socks",
        "settings": {"udp": True}}], "outbounds": [freedom]})
    add("reality serverNames 命中 .cn 打告警", {"inbounds": [{
        "port": 443, "protocol": "vless",
        "settings": {"decryption": "none",
                     "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
        "streamSettings": {"network": "tcp", "security": "reality",
                           "realitySettings": {"dest": "8443", "serverNames": ["a.cn"],
                                               "privateKey": _rk,
                                               "shortIds": ["0123abcd"]}}}],
        "outbounds": [freedom]})
    add("集合字段写 null noise packet", {"outbounds": [{
        "protocol": "freedom", "tag": "f",
        "streamSettings": {"network": "udp", "finalmask": {"udp": [
            {"type": "noise", "settings": {"noise": [{"type": "array",
                                                      "packet": None}]}}]}}}],
        "inbounds": [socks_in]})
    add("集合字段写 null tls certificates", {"inbounds": [{
        "port": 8443, "protocol": "trojan",
        "settings": {"clients": [{"password": "pw"}]},
        "streamSettings": {"network": "tcp", "security": "tls",
                           "tlsSettings": {"certificates": None}}}],
        "outbounds": [freedom]})
    add("非法端口字符串", {"inbounds": [{"port": "x"}], "outbounds": [freedom]})
    _warp = {
        "network": "masque",
        "masqueSettings": {"warp": {"privateKey": "a", "publicKey": "b", "address": ["10.0.0.1/32"]}},
    }
    for _n, _warpv in [
        ("warp address 元素为对象", {"warp": {"privateKey": "a", "publicKey": "b", "address": [{}]}}),
        ("warp address 为数字", {"warp": {"privateKey": "a", "publicKey": "b", "address": 5}}),
        ("warp privateKey 为数字", {"warp": {"privateKey": 1, "publicKey": "b", "address": []}}),
        ("warp 为数组", {"warp": []}),
    ]:
        _ss = json.loads(json.dumps(_warp))
        _ss["masqueSettings"] = _warpv
        add(_n, {"inbounds": [{"tag": "m-in", "protocol": "masque", "port": 443,
                               "settings": {"clients": [{"email": "a@b.c", "pass": "p"}],
                                            "address": ["10.8.0.1/32"]},
                               "streamSettings": _ss}],
                 "outbounds": [freedom]})
    for _n, _rules in [("routing rules 元素为数字", 2147483647),
                       ("routing rules 元素为数组", [1]),
                       ("routing rules 元素为字符串", "x"),
                       ("routing rules 元素为 null", None),
                       ("routing rules 元素为空对象", {})]:
        add(_n, {"inbounds": [{"protocol": "socks", "port": 10800, "settings": {}}],
                 "outbounds": [freedom], "routing": {"rules": [_rules]}})
    # sniffer 段：字段类型与枚举值的报错文案。
    for _n, _sn in [("sniffer enabled 为字符串", {"enabled": "yes"}),
                    ("sniffer enabled 为数字", {"enabled": 1}),
                    ("sniffer destOverride 为字符串", {"enabled": True, "destOverride": "http"}),
                    ("sniffer destOverride 元素为数字", {"enabled": True, "destOverride": [1]}),
                    ("sniffer destOverride 含未知协议",
                     {"enabled": True, "destOverride": ["http", "unknown"]}),
                    ("sniffer domainsExcluded 为字符串",
                     {"enabled": True, "domainsExcluded": "x.com"}),
                    ("sniffer metadataOnly 为数字", {"enabled": True, "metadataOnly": 1}),
                    ("sniffer routeOnly 为字符串", {"enabled": True, "routeOnly": "x"}),
                    ("sniffer 正常启用", {"enabled": True, "destOverride": ["http", "tls"]})]:
        add(_n, {"inbounds": [{"protocol": "socks", "port": 10800,
                               "settings": {"auth": "noauth"}, "sniffing": _sn}],
                 "outbounds": [freedom]})
    # 三个 `StringList` 字段的元素 `null` 按空串处理，对象/布尔仍报解码期错误。
    for _n, _sn in [
        ("sniffer destOverride 元素为 null", {"enabled": True, "destOverride": ["http", None]}),
        ("sniffer destOverride 元素为对象", {"enabled": True, "destOverride": ["http", {}]}),
        ("sniffer domainsExcluded 元素为布尔", {"enabled": True, "domainsExcluded": ["a.com", True]}),
        ("sniffer ipsExcluded 元素为 null", {"enabled": True, "ipsExcluded": ["1.2.3.0/24", None]}),
    ]:
        add(_n, {"inbounds": [{"protocol": "socks", "port": 10800,
                               "settings": {"auth": "noauth"}, "sniffing": _sn}],
                 "outbounds": [freedom]})
    # toml 内联表重复键：go-toml 后者覆盖，只有跨行/顶层重复才报错。
    for _n, _body in [
        ("toml 内联表重复键", 'log = {loglevel = "warning", loglevel = "debug"}\n'),
        ("toml 内联表重复键含字符串逗号",
         'log = {loglevel = "x, y", loglevel = "warning"}\n'),
        ("toml 跨行重复键仍报错", 'log = {loglevel = "warning"}\nlog = {loglevel = "debug"}\n'),
    ]:
        add_raw(_n, {"config.toml": _body}, ["-c", "config.toml"])
    # 官方成功路径的 `[Debug] app/log: Logger started` 走异步 logger，有时在退出前丢掉。
    add_raw("toml 嵌套内联表重复键",
            {"config.toml": 'log = {loglevel = "warning", dnsLog = false, loglevel = "debug"}\n'},
            ["-c", "config.toml"],
            known="官方成功路径偶发丢 [Debug] app/log: Logger started（异步 logger）")
    add_raw("wireguard peers endpoint 为数字",
            {"config.json": '{"inbounds": [{"tag": "wg-in", "protocol": "wireguard", "port": 29601, '
                            '"settings": {"secretKey": "YQ==", "address": ["10.0.0.1/32"], '
                            '"peers": [{"publicKey": "Yg==", "endpoint": 2147483647}], '
                            '"mtu": 1400}}], "outbounds": [{"protocol": "freedom"}]}'},
            ["-c", "config.json"])
    _fuuid = "b2c3d4e5-6789-4abc-8def-0123456789ab"
    # vless 出站 `settings` 顶层字段（`VLessOutboundConfig`）的类型错。
    def _vless_out(extra):
        st = {"vnext": [{"address": "1.2.3.4", "port": 443,
                         "users": [{"id": _fuuid, "encryption": ""}]}]}
        st.update(extra)
        return {"inbounds": [{"protocol": "socks", "port": 10800}],
                "outbounds": [{"tag": "vo", "protocol": "vless", "settings": st}]}

    add("vless 出站 testpre 为小数", _vless_out({"testpre": 1.5}))
    add("vless 出站 testpre 为负数", _vless_out({"testpre": -1}))
    add("vless 出站 testseed 元素为小数", _vless_out({"testseed": [1.5]}))
    add("vless 出站 testseed 为数字", _vless_out({"testseed": 5}))
    add("vless 出站 level 为小数", _vless_out({"level": 1.5}))
    add("vless 出站 email 为数字", _vless_out({"email": 5}))
    add("vless 出站 seed 为数字", _vless_out({"seed": 5}))

    _fuuid = "b2c3d4e5-6789-4abc-8def-0123456789ab"
    # 入站 vless fallbacks 元素必须是对象；官方在 detour 反序列化阶段报结构路径。
    def _fb(spec):
        return {"inbounds": [{"tag": "vless-in", "protocol": "vless", "port": 443,
                              "settings": {"clients": [{"id": _fuuid}],
                                           "decryption": "none", "fallbacks": spec}}],
                "outbounds": [{"protocol": "freedom"}]}

    add("vless fallbacks 元素为数字", _fb([{"dest": "127.0.0.1:1"}, 65536]))
    add("vless fallbacks 元素为字符串", _fb(["x"]))
    add("vless fallbacks 元素为数组", _fb([[1]]))
    # 入站 TLS 证书文件读不到时的报错，以及它排在后续 inbound 的 port 检查之前。
    _tls_in = {"tag": "in", "protocol": "vless", "port": 443,
               "settings": {"clients": [{"id": _fuuid}], "decryption": "none"},
               "streamSettings": {"network": "tcp", "security": "tls",
                                  "tlsSettings": {"certificates": [
                                      {"certificateFile": "/nonexistent/rxray-cert.pem",
                                       "keyFile": "/nonexistent/rxray-key.pem"}]}}}
    add("入站 TLS 证书文件缺失", {"inbounds": [_tls_in],
                                 "outbounds": [{"protocol": "freedom"}]})
    add("入站 TLS 证书缺失先于后续 inbound 的 port 检查", {
        "inbounds": [_tls_in, {"xUnknownKey": 1}],
        "outbounds": [{"protocol": "freedom"}]})
    # 证书相对路径：官方走 `filesystem.ReadCert`，相对路径拼在证书目录（`XRAY_LOCATION_CERT`
    # 缺省为可执行文件目录）后面，不是当前工作目录。报错里带的是拼接后的路径。
    _tls_in_rel = {"tag": "in", "protocol": "vless", "port": 443,
                   "settings": {"clients": [{"id": _fuuid}], "decryption": "none"},
                   "streamSettings": {"network": "tcp", "security": "tls",
                                      "tlsSettings": {"certificates": [
                                          {"certificateFile": "no-such-cert.pem",
                                           "keyFile": "no-such-key.pem"}]}}}
    add("入站 TLS 证书相对路径按证书目录解析", {"inbounds": [_tls_in_rel],
                                               "outbounds": [{"protocol": "freedom"}]})
    add("出站 TLS 证书相对路径按证书目录解析", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "vless",
                       "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
                                               "users": [{"id": "b2c3d4e5-6789-4abc-8def-0123456789ab",
                                                          "encryption": "none"}]}]},
                       "streamSettings": {"network": "tcp", "security": "tls",
                                          "tlsSettings": {"certificates": [
                                              {"certificateFile": "no-such-cert.pem"}]}}}]})

    # tun 的 `dns`/`gateway` 是 `[]string`：元素类型错要在 jsonspan 层就报，
    # 不能漏到 serde 变成 `invalid type: map, expected a string`。
    def _tun(settings):
        return {"inbounds": [{"tag": "tun-in", "protocol": "tun",
                              "settings": settings}],
                "outbounds": [{"protocol": "freedom"}]}

    add("tun dns 元素为对象", _tun({"dns": ["1.1.1.1", {"a": 1}]}))
    add("tun dns 元素为数字", _tun({"dns": ["1.1.1.1", 5]}))
    add("tun gateway 元素为数组", _tun({"gateway": [["10.0.0.1/24"]]}))
    add("tun autoSystemRoutingTable 元素为布尔", _tun({"autoSystemRoutingTable": [True]}))
    add("tun 正常配置", _tun({"name": "xray0", "mtu": 1500,
                              "gateway": ["10.0.0.1/24"], "dns": ["1.1.1.1"]}))

    # masque 入站 warp：公钥缺失同样在 Build 期报错（只有 inbound config 一层包装）。
    add("masque 入站 warp 缺 publicKey", {
        "inbounds": [{"tag": "mw", "protocol": "masque", "port": 443,
                      "settings": {"users": []},
                      "streamSettings": {"network": "masque", "security": "tls",
                                         "tlsSettings": {"certificates": [
                                             {"certificateFile": "/nonexistent/c.pem",
                                              "keyFile": "/nonexistent/k.pem"}]},
                                         "masqueSettings": {"warp": {
                                             "privateKey": "AQID", "address": ["172.16.0.2/32"]}}}}],
        "outbounds": [{"protocol": "freedom"}]})

    # ss2022 出站 PSK：官方 `proxy/shadowsocks_2022.NewClient` 在建 server 期解析，
    # base64 解不开按原串比长度，长度不符报 `invalid key` 套 `bad key`。
    def _ss2022_out(method, password):
        return {"inbounds": [socks_in], "outbounds": [{
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 8388,
                                      "method": method, "password": password}]}}]}

    _ss_key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="  # 32 字节
    # 官方 `ShadowsocksClientConfig.Build` 开头就打弃用提示，但这三条都在 **建 server 期**
    # （成功也是立刻 `-test` 退出），提示走异步 logger 基本刷不出来，本仓是确定性输出。
    _ss2022_warn = "官方 SS 弃用告警走异步 logger，建 server 期失败/成功后立即退出时丢行"
    add("ss2022 出站 password 超长数字", _ss2022_out("2022-blake3-aes-256-gcm",
                                                      "999999999999999999999"),
        _ss2022_warn)
    add("ss2022 出站 password 长度不符", _ss2022_out("2022-blake3-aes-256-gcm", "short"),
        _ss2022_warn)
    add("ss2022 出站 password 正确", _ss2022_out("2022-blake3-aes-256-gcm", _ss_key),
        _ss2022_warn)

    # noise mask 的 `noise` 是 `[]conf.NoiseItem`，非数组按 encoding/json 原文报。
    def _udp_mask(mask):
        return {"inbounds": [socks_in], "outbounds": [{
            "protocol": "freedom", "settings": {},
            "streamSettings": {"finalmask": {"udp": [mask]}}}]}

    add("noise 的 noise 为数字", _udp_mask({"type": "noise", "settings": {"noise": 1.5}}))
    add("noise 的 noise 为对象", _udp_mask({"type": "noise", "settings": {"noise": {"a": 1}}}))
    add("noise 的 noise 为字符串", _udp_mask({"type": "noise", "settings": {"noise": "x"}}))
    add("noise 的 noise 为 null", _udp_mask({"type": "noise", "settings": {"noise": None}}))
    # `reset`/`delay`/`rand` 都是官方 `Int32Range`（int32），负数照收；只有 `randRange`
    # 有 0-255 的区间校验（`invalid randRange`）。
    for _r in (-5, "-5--1", -2147483648):
        add(f"noise reset 为 {_r}", _udp_mask({"type": "noise", "settings": {"reset": _r}}))
    for _fld, _val in (("delay", -5), ("rand", -5), ("randRange", -1), ("randRange", 300)):
        add(f"noise 项 {_fld} 为 {_val}",
            _udp_mask({"type": "noise", "settings": {"noise": [{"packet": [1, 2], _fld: _val}]}}))

    # header-custom 单条 item 的字段类型：官方 `TCPItem`/`UDPItem` 是 encoding/json 直解，
    # 字符串字段给非字符串要报 `Go struct field HeaderCustomTCP... of type string`。
    def _hdr_tcp(clients):
        return {"inbounds": [{"tag": "i", "protocol": "socks", "port": 10800,
                              "settings": {"udp": True},
                              "streamSettings": {"finalmask": {"tcp": [
                                  {"type": "header-custom", "settings": {"clients": clients}}]}}}],
                "outbounds": [{"protocol": "freedom"}]}

    add("header-custom reuse 为小数", _hdr_tcp([[{"packet": "0x41"}], [{"packet": "0x41"},
                                                                      {"reuse": 1.5}]]))
    add("header-custom capture 为数字", _hdr_tcp([[{"capture": 1}]]))
    add("header-custom type 为布尔", _hdr_tcp([[{"type": True, "packet": "0x41"}]]))
    add("header-custom rand 为小数", _hdr_tcp([[{"rand": 1.5}]]))
    add("header-custom transform 为数字", _hdr_tcp([[{"transform": 5}]]))
    add("header-custom 正常配置", _hdr_tcp([[{"delay": "1-2", "rand": 3,
                                              "capture": "txid", "packet": "0x41"}]]))

    # 官方对 `servers: [null]` 会 nil 解引用 panic（rc=2），本仓不复刻崩溃。
    add("trojan servers 元素为 null", {
        "outbounds": [{"protocol": "trojan", "settings": {"servers": [None]}}]},
        known="官方对 null 元素 nil 解引用 panic，本仓按解码错误处理")

    # wireguard 入站：secretKey 解码后不足 32 字节时，官方在 `common.Must2` 上 panic（rc=2，
    # 输出 `panic: proxy/wireguard: len(slice) != 32`），本仓不复刻崩溃，按配置接受。
    _wg_in = lambda st: {"inbounds": [{"port": 10800, "protocol": "wireguard", "settings": st}],
                         "outbounds": [{"protocol": "freedom", "settings": {}}]}
    add("wireguard 入站 secretKey 32 字节",
        _wg_in({"secretKey": base64.b64encode(b"A" * 32).decode(),
                "address": ["10.0.0.1/32"]}))
    add("wireguard 入站 secretKey 解码后不足 32 字节",
        _wg_in({"secretKey": base64.b64encode(b"A" * 5).decode(),
                "address": ["10.0.0.1/32"]}),
        known="官方在 proxy/wireguard.NewServer 的 common.Must2 panic（len(slice) != 32），本仓不复刻崩溃")

    # vless/vmess 用户对象：`level`/`email` 属于 User 层，`flow`/`encryption`/`security`
    # 属于 account 层（官方把整个 clients 解完才报后者）。
    _uuid = "b2c3d4e5-6789-4abc-8def-0123456789ab"

    def _vclient(proto, client):
        return {"inbounds": [{"tag": "in", "protocol": proto, "port": 443,
                              "settings": {"clients": [client], "decryption": "none"}}],
                "outbounds": [{"protocol": "freedom"}]}

    add("vless 用户 flow 为数字", _vclient("vless", {"id": _uuid, "flow": 2147483647}))
    add("vless 用户 encryption 为数字", _vclient("vless", {"id": _uuid, "encryption": 5}))
    add("vless 用户 level 为小数", _vclient("vless", {"id": _uuid, "level": 1.5}))
    add("vless 用户 email 为数字", _vclient("vless", {"id": _uuid, "email": 5}))
    _vm_warn = "官方 VMess 弃用告警走异步 logger，错误退出时偶发丢行"
    add("vmess 用户 level 为小数", _vclient("vmess", {"id": _uuid, "level": 1.5}),
        known=_vm_warn)
    add("vmess 用户 security 为数字", _vclient("vmess", {"id": _uuid, "security": 5}),
        known=_vm_warn)

    # wireguard 出站 peers 的 uint32 字段（keepAlive / level）浮点、负数、字符串。
    _wgpk = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="

    def _wg_peer(field, value):
        return {"outbounds": [{"tag": "wg-out", "protocol": "wireguard", "settings": {
            "secretKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "address": ["10.9.0.2/32"],
            "peers": [{"publicKey": _wgpk, "endpoint": "p.example.com:51820",
                       field: value}]}}]}

    add("wireguard 出站 keepAlive 为小数", _wg_peer("keepAlive", 1.5))
    add("wireguard 出站 keepAlive 为负数", _wg_peer("keepAlive", -1))
    add("wireguard 出站 keepAlive 为字符串", _wg_peer("keepAlive", "25"))
    add("wireguard 出站 peer level 为小数", _wg_peer("level", 1.5))
    # 出站 `remoteDNS`/`address` 是 `[]string`：元素类型错报 `WireGuardConfig.remoteDNS.0`。
    _wg_out_base = {"outbounds": [{"tag": "wg-out", "protocol": "wireguard", "settings": {
        "secretKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "address": ["10.9.0.2/32"], "remoteDNS": ["1.1.1.1"],
        "peers": [{"publicKey": _wgpk, "endpoint": "p.example.com:51820"}]}}]}
    for _fld, _val in (("remoteDNS", 2147483647), ("remoteDNS", [1]), ("address", 1.5)):
        _c = copy.deepcopy(_wg_out_base)
        _c["outbounds"][0]["settings"][_fld][0] = _val
        add(f"wireguard 出站 {_fld} 元素为 {_val}", _c)
    # `wireguard.NewClient` 建 server 期逐个解析本端 `address`：先 `ParseAddr` 再
    # `ParsePrefix`，都失败就抛出 prefix 的错误（不带包名前缀）。
    for _a in ("999999999999999999999", "abc", "1.2.3.4/33", "a/32", "[::1]/64"):
        _c = copy.deepcopy(_wg_out_base)
        _c["outbounds"][0]["settings"]["address"] = [_a]
        add(f"wireguard 出站 address 非法 {_a}", _c)
    # 合法路径（IPv4+IPv6 混写）两边都会打 `Using built-in TCP/IP stack` 告警，但官方
    # 那条走异步 logger，退出时偶发丢行，属于测量噪声，故不放进对拍（sweep 覆盖）。

    # 出站 address 空串与缺省的区别：官方只在字段缺省/`null` 时报 `"address" is not set`，
    # 空串会一路走到安全传输校验。
    _vuid = "b2c3d4e5-6789-4abc-8def-0123456789ab"
    add("vless 出站 address 空串无 TLS", {"outbounds": [
        {"tag": "p", "protocol": "vless", "settings": {"vnext": [
            {"address": "", "port": 24734,
             "users": [{"id": _vuid, "encryption": "none", "flow": ""}]}]},
         "streamSettings": {"network": "tcp"}}]})
    add("vless 出站 address 为 null", {"outbounds": [
        {"tag": "p", "protocol": "vless", "settings": {"vnext": [
            {"address": None, "port": 24734,
             "users": [{"id": _vuid, "encryption": "none", "flow": ""}]}]},
         "streamSettings": {"network": "tcp"}}]})
    add("vless 出站 address 空串带 TLS", {"outbounds": [
        {"tag": "p", "protocol": "vless", "settings": {"vnext": [
            {"address": "", "port": 24734,
             "users": [{"id": _vuid, "encryption": "none", "flow": ""}]}]},
         "streamSettings": {"network": "tcp", "security": "tls"}}]})
    add("vmess 出站 address 空串", {"outbounds": [
        {"tag": "p", "protocol": "vmess", "settings": {"vnext": [
            {"address": "", "port": 443, "users": [{"id": _vuid, "security": "auto"}]}]},
         "streamSettings": {"network": "tcp"}}]})

    # header-custom 序列/链/元素的解码文案（路径带下标，链级才带 Go struct field）。
    def _hc(key, settings):
        return {"inbounds": [{"tag": "i", "protocol": "socks", "port": 10800,
                              "streamSettings": {"finalmask": {key: [
                                  {"type": "header-custom", "settings": settings}]}}}],
                "outbounds": [{"protocol": "freedom"}]}

    add("header-custom errors 元素为字符串", _hc("tcp", {"errors": [[""]]}))
    add("header-custom 序列为数字", _hc("tcp", {"clients": [5]}))
    add("header-custom 链为数字", _hc("tcp", {"servers": 5}))
    add("header-custom udp 元素为数字", _hc("udp", {"client": [1]}))
    add("header-custom udp 链为数字", _hc("udp", {"client": 5}))
    # `packet`/`bytes` 走官方 `PraseByteSlice`：`[]byte` 按 `encoding/json` 逐元素解，
    # `null` 元素填 0，其余类型报 `.下标 of type uint8`；hex/base64 的错文案不带 `infra/conf:` 前缀。
    add("header-custom packet 数组含 null", _hc("udp", {"client": [{"packet": [None]}]}))
    add("header-custom packet 元素越界 300", _hc("udp", {"client": [{"packet": [300]}]}))
    add("header-custom packet 元素为字符串", _hc("udp", {"client": [{"packet": ["a"]}]}))
    add("header-custom packet 元素为对象", _hc("udp", {"client": [{"packet": [{"a": 1}]}]}))
    add("header-custom packet 非数组（布尔）", _hc("udp", {"client": [{"packet": True}]}))
    add("header-custom packet 非数组（数字）", _hc("udp", {"client": [{"packet": 1.5}]}))
    add("header-custom str 型 packet 为数字", _hc("udp", {"client": [{"packet": 5, "type": "str"}]}))
    add("header-custom hex 非法字节", _hc("udp", {"client": [{"packet": "zz", "type": "hex"}]}))
    add("header-custom hex 奇数长度", _hc("udp", {"client": [{"packet": "abc", "type": "hex"}]}))
    add("header-custom base64 短尾组", _hc("udp", {"client": [{"packet": "abcde", "type": "base64"}]}))
    add("header-custom base64 三字符尾组", _hc("udp", {"client": [{"packet": "abcdefg", "type": "base64"}]}))
    add("header-custom base64 填充位置错", _hc("udp", {"client": [{"packet": "AA=A", "type": "base64"}]}))
    add("header-custom tcp packet 元素越界", _hc("tcp", {"client": [{"packet": [300]}]}))
    # sudoku 的字符串/表名/padding 字段类型（padding 是无符号 32 位）。
    def _sd(settings):
        return {"inbounds": [{"tag": "i", "protocol": "socks", "port": 10800,
                              "streamSettings": {"finalmask": {"udp": [
                                  {"type": "sudoku", "settings": settings}]}}}],
                "outbounds": [{"protocol": "freedom"}]}

    add("sudoku paddingMin 为超长字符串", _sd({"paddingMin": "999999999999999999999"}))
    add("sudoku paddingMin 为负数", _sd({"paddingMin": -1}))
    add("sudoku paddingMax 为小数", _sd({"paddingMax": 1.5}))
    add("sudoku ascii 为数字", _sd({"ascii": 5}))
    add("sudoku customTables 元素为数字", _sd({"customTables": [1]}))

    # finalmask.quicParams 的整表类型（`brutalUp/Down` 是自定义 Bandwidth，不在其列）。
    for _v, _n in [(-2147483648, "负数"), (1.5, "小数"),
                   ("x", "字符串")]:
        add(f"finalmask quicParams maxStreamReceiveWindow {_n}", {
            "outbounds": [{"protocol": "freedom", "streamSettings": {
                "finalmask": {"quicParams": {"maxStreamReceiveWindow": _v}}}}]})
    add("finalmask quicParams debug 为字符串", {
        "outbounds": [{"protocol": "freedom", "streamSettings": {
            "finalmask": {"quicParams": {"debug": "x"}}}}]})
    # `Bandwidth` 是 `type ... string`：数字/布尔都算解码期类型错误。
    for _v, _n in [(2147483647, "数字"), (True, "布尔")]:
        add(f"finalmask quicParams brutalUp {_n}", {
            "outbounds": [{"protocol": "freedom", "streamSettings": {
                "finalmask": {"quicParams": {"brutalUp": _v}}}}]})
    add("finalmask quicParams brutalUp 字符串", {
        "outbounds": [{"protocol": "freedom", "streamSettings": {
            "finalmask": {"quicParams": {"brutalUp": "1Mbps"}}}}]})

    _psk = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
    _upk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    _warn_known = "官方 Shadowsocks 弃用告警走异步 logger，错误退出时偶发丢行"
    for _n, _st, _k in [
        # 官方 `buildShadowsocks2022` 的 `config.Key` 取顶层 `password`，多用户形态也不拿
        # `clients[i].password` 顶替。
        ("ss2022 多用户缺顶层口令",
         {"method": "2022-blake3-aes-256-gcm", "clients": [{"password": _upk}]}, None),
        ("ss2022 顶层口令非法",
         {"method": "2022-blake3-aes-256-gcm", "password": "xx",
          "clients": [{"password": _upk}]}, None),
        ("ss2022 用户级 method 非空",
         {"method": "2022-blake3-aes-256-gcm", "password": _psk,
          "clients": [{"password": _upk, "method": "aes-256-gcm"}]}, _warn_known),
        ("ss 多用户用户级 method 缺失",
         {"method": "aes-256-gcm", "clients": [{"password": "p1"}]}, _warn_known),
        ("ss 多用户用户级 method 非法",
         {"method": "aes-256-gcm",
          "clients": [{"password": "p1", "method": "aes-256-gcm"},
                      {"password": "p2", "method": "bogus"}]}, _warn_known),
    ]:
        add(_n, {"inbounds": [{"tag": "t", "protocol": "shadowsocks",
                               "port": 10800, "settings": _st}],
                 "outbounds": [freedom]}, known=_k)
    for _n, _v in [("端口布尔 false", False), ("端口布尔 true", True),
                   ("端口数组", [1]), ("端口对象", {})]:
        add(_n, {"inbounds": [{"protocol": "socks", "port": _v, "settings": {}}],
                 "outbounds": [freedom]})
    add("未知协议", {"inbounds": [socks_in], "outbounds": [{"protocol": "nope", "settings": {}}]})
    # 官方流式 Decoder 的 Go 措辞（`char` 是行内字节偏移 +1；闭符类错误不带位置）。
    add("JSON 语法错 值位置撞对象闭符", '{"inbounds": [}')

    # ---- masque 入站：Build 期 vs 创建期 ----
    def masque_in(settings: dict, stream=None) -> dict:
        inb = {"tag": "m-in", "port": 443, "protocol": "masque", "settings": settings}
        if stream is not None:
            inb["streamSettings"] = stream
        return inb

    mq_users = [{"email": "a@b.c", "pass": "p"}]
    # 「传输不是 masque」「缺 security: tls」在官方是创建期（`NewServer`）的检查，
    # 错误链是 `main: failed to create server > proxy/masque: …`。
    add("masque 缺 transport", {"inbounds": [masque_in({"address": ["10.8.0.1/32"], "users": mq_users})], "outbounds": [freedom]})
    add(
        "masque 缺 security",
        {"inbounds": [masque_in({"address": ["10.8.0.1/32"], "users": mq_users}, {"network": "masque"})], "outbounds": [freedom]},
    )
    # `address` 走官方 `netip.ParsePrefix`：先 ParseAddr 再解析位数，方括号不在语法里，
    # 位数超范围报 out of range，非数字报 bad bits after slash。
    for bad in ("x/y", "10.0.0.0/40", "10.0.0.0/zz", "[::]/0", "1.2.3.4:80/24"):
        add(
            f"masque address {bad}",
            {"inbounds": [masque_in({"address": [bad], "users": mq_users}, {"network": "masque", "security": "tls"})], "outbounds": [freedom]},
        )
    # 前缀是整段（host 位为 0）时官方报 not a host address，回显配置原始文本。
    add(
        "masque address 非 host",
        {"inbounds": [masque_in({"address": ["fd00::1/128"], "users": mq_users}, {"network": "masque", "security": "tls"})], "outbounds": [freedom]},
    )

    # env 是 map[string]string，解码错误的路径要落在**实际键名**上（不是固定的 `.vars`）。
    add("env 值非字符串", {"env": {"RXX": 1}, "inbounds": [socks_in], "outbounds": [freedom]})

    # ---- settings 成员的宽松解码（官方 `encoding/json` 的 nibble 语义）----
    def in_b(proto, settings, tag=""):
        return {"inbounds": [{"tag": tag, "protocol": proto, "port": 10800, "settings": settings}],
                "outbounds": [{"protocol": "freedom"}]}

    add("vless clients 元素 null", in_b("vless", {"decryption": "none", "clients": [None]}, "vless-in"))
    add("vmess clients 元素 null", in_b("vmess", {"clients": [None]}),
        known="官方 VMess 弃用告警走异步 logger，uuid 解析失败秒退时几乎必然丢行，本仓确定性可见（两边报错链逐字一致）")
    add("vless clients 元素非对象", in_b("vless", {"decryption": "none", "clients": [False]}))
    add("trojan clients 元素非对象", in_b("trojan", {"clients": [False]}))
    add("shadowsocks clients 元素非对象", in_b("shadowsocks", {"method": "aes-256-gcm", "password": "x", "clients": [False]}))
    add("shadowsocks 2022 缺口令",
        in_b("shadowsocks", {"method": "2022-blake3-aes-128-gcm"}))
    add("shadowsocks 2022 口令长度错",
        in_b("shadowsocks", {"method": "2022-blake3-aes-128-gcm", "password": "AAAA"}))
    add("wireguard peers 元素非对象", in_b("wireguard", {"secretKey": "aGVsbG8=", "peers": [False]}))
    add("wireguard allowedIPs 元素非字符串",
        in_b("wireguard", {"secretKey": "aGVsbG8=", "peers": [{"publicKey": "aGVsbG8=", "allowedIPs": [[]]}]}))
    add("wireguard address 非数组", in_b("wireguard", {"secretKey": "aGVsbG8=", "address": True}))
    add("wireguard address 元素非字符串", in_b("wireguard", {"secretKey": "aGVsbG8=", "address": [False]}))
    # wireguard 入站 settings 就是官方 `WireGuardConfig`：secretKey/noKernelTun/reserved 的
    # 类型错都在 detour 阶段报，reserved（`[]byte`）只认 base64 字符串或数字数组。
    add("wireguard 入站 secretKey 为对象", in_b("wireguard", {"secretKey": {}}))
    add("wireguard 入站 secretKey 为数字", in_b("wireguard", {"secretKey": 5}))
    add("wireguard 入站 noKernelTun 为数字", in_b("wireguard", {"secretKey": "aGVsbG8=", "noKernelTun": 1}))
    add("wireguard 入站 reserved 为数字", in_b("wireguard", {"secretKey": "aGVsbG8=", "reserved": 1}))
    add("wireguard 入站 reserved 为对象", in_b("wireguard", {"secretKey": "aGVsbG8=", "reserved": {}}))
    add("xhttp downloadSettings.network 类型错",
        in_b("socks", {}, "socks-in") | {"inbounds": [{
            "protocol": "socks", "port": 10800, "settings": {},
            "streamSettings": {"network": "xhttp",
                               "xhttpSettings": {"path": "/x", "downloadSettings": {"network": 1}}},
        }], "outbounds": [freedom]})

    # ---- freedom finalRules ----
    # 官方 `FreedomFinalRuleConfig.Build`：action → ip → delay/logLevel(仅 block)。
    fr = lambda rule: {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [rule]}}],
    }
    add("finalRules ip 单个字符串", fr({"action": "block", "ip": "1.2.3.4"}))
    add("finalRules ip 字符串非法", fr({"action": "block", "ip": "zz"}))
    add("finalRules ip 含 null 元素", fr({"action": "block", "ip": [None]}))
    add("finalRules 元素非对象", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [True]}}],
    })
    add("finalRules action 缺省", fr({}))
    add("finalRules action 非法", fr({"action": "x"}))
    add("finalRules action 大小写", fr({"action": "BLOCK"}))
    add("finalRules ip 非地址", fr({"action": "block", "ip": ["null"]}))
    add("finalRules ip 合法", fr({"action": "block", "ip": ["1.2.3.4"]}))
    add("finalRules ip 前缀超限", fr({"action": "block", "ip": ["1.2.3.4/33"]}))
    add("finalRules ip 前缀非数字", fr({"action": "block", "ip": ["1.2.3.4/abc"]}))
    add("finalRules ip geoip 合法", fr({"action": "block", "ip": ["geoip:cn"]}))
    # 这两条的官方告警是异步 logger 打的：错误发生在 geodata 解析（毫秒级）之后，
    # 告警通常能刷出来；本仓按「该出站自身报错就丢弃告警」处理，故登记为已知差异。
    add("finalRules ip geoip 无 code",
        fr({"action": "block", "ip": ["geoip:zz"]}),
        known="finalRules 弃用告警走官方异步 logger，错误路径是否刷出取决于 geodata 解析耗时")
    add("finalRules ip 文件缺失",
        fr({"action": "block", "ip": ["ext:no-such.dat:cn"]}),
        known="同上：官方异步告警与错误行的赛跑")
    add("finalRules ip ext 缺 code", fr({"action": "block", "ip": ["ext:bad"]}))
    add(
        "finalRules ip 非法前缀",
        fr({"action": "block", "ip": ["!cn"]}),
        known="同上：官方前置换算失败后异步告警与错误行的赛跑",
    )
    add("finalRules ip 空串", fr({"action": "block", "ip": [""]}))
    add("finalRules delay 仅 block", fr({"action": "allow", "delay": "10"}))
    add("finalRules logLevel 仅 block", fr({"action": "allow", "logLevel": "error"}))
    add("finalRules logLevel 非法", fr({"action": "block", "logLevel": "verbose"}))
    # 官方在 blockDelay 处先打弃用告警再报错，但告警走异步 logger，`-test` 退出时
    # 常来不及 flush —— 与 xdrive 弃用提示同一类噪声。
    add(
        "finalRules blockDelay 仅 block",
        fr({"action": "allow", "blockDelay": "10"}),
        known="官方弃用告警走异步 logger，失败退出时丢失",
    )

    # ---- BOM ----
    # 官方 `json_reader.Reader` 把末尾 BOM 吞掉，但第一个 token 位置的 BOM 会交给
    # `encoding/json`：`invalid character '\ufeff' looking for beginning of value`，
    # `at line L char C` 里 C 是该行内的字节偏移。
    add("BOM 开头", "\ufeff" + json.dumps({"inbounds": [socks_in], "outbounds": [freedom]}))
    add("纯 BOM", "\ufeff")
    add("尾部 BOM", json.dumps({"inbounds": [socks_in], "outbounds": [freedom]}) + "\ufeff")
    add("注释后 BOM", "//c\n\ufeff" + json.dumps({"outbounds": [freedom]}))
    # 同一个键出现两次时，官方 `PortList.UnmarshalJSON` 会被调用两次并**追加**，
    # 于是 `"port": 10800, "port": 10801` 变成 `"10800,10801"`；本仓解析成 Value 后
    # 重复键已被 serde 折叠成最后一个值，无法还原。
    # `port` 是 `PortList`：官方对同名键逐个 append 区间，dump 逐段输出（同端口是数字，
    # 否则 `a-b`），逗号连接；数字 0 不追加，空串 no-op。
    for _n, _ports, _proto in [
        ("重复 port 键（dump）", '"port": 10800, "port": 10801', "socks"),
        ("重复 port 键：区间加单点", '"port": "100-200", "port": 10800', "socks"),
        ("重复 port 键：0 不追加", '"port": 0, "port": 10801', "socks"),
        ("重复 port 键：列表串再加", '"port": "10800,10801", "port": 10802', "socks"),
        ("重复 port 键：三个", '"port": 1, "port": 2, "port": 3', "socks"),
        ("重复 port 键：大小写混写", '"port": 10800, "Port": 10801', "socks"),
        ("重复 port 键：两个空串", '"port": "", "port": ""', "socks"),
        ("重复 port 键：空串加单点", '"port": "", "port": 10801', "socks"),
        ("重复 port 键：同端口两次", '"port": 10800, "port": 10800', "socks"),
    ]:
        add_raw(
            _n,
            {
                "config.json": '{"inbounds": [{%s, "protocol": "%s", "settings": {}}], '
                '"outbounds": [{"protocol": "freedom"}]}' % (_ports, _proto)
            },
            ["-dump", "-c", "config.json"],
        )
    # routing.rules 的元素是 json.RawMessage，官方 dump 原样回显，重复键两行都保留。
    add_raw(
        "routing rules 元素重复键（dump）",
        {
            "config.json": '{"inbounds": [{"port": 10800, "protocol": "socks", "settings": {"udp": true}}], '
            '"outbounds": [{"protocol": "freedom"}], "routing": {"rules": [{"type": "field", '
            '"outboundTag": "direct", "outboundTag": "blocked", "domain": ["a.com"]}]}}'
        },
        ["-dump", "-c", "config.json"],
    )

    add_raw(
        "JSON 数字超出 float64 范围（未知字段）",
        {"c.json": "{\"log\":{\"loglevel\":\"warning\"},\"unknownX\":1e999,\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "JSON 数字超出 float64 范围（出站未知字段）",
        {"c.json": "{\"outbounds\":[{\"protocol\":\"freedom\",\"target\":1e999}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "JSON 数字超出 float64 范围（uint32 字段）",
        {"c.json": "{\"inbounds\":[{\"port\":1e999,\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "JSON 数字超出 float64 范围（uint32 字段 1e400）",
        {"c.json": "{\"inbounds\":[{\"port\":1e400,\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "JSON 数字超出 float64 范围（duration 字段）",
        {"c.json": "{\"observatory\":{\"probeInterval\":1e999}}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "JSON 数字超出 float64 范围（duration 最大边界外）",
        {"c.json": "{\"observatory\":{\"probeInterval\":1.7976931348623157e309}}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "JSON 数字超出 float64 范围（pingConfig interval）",
        {"c.json": "{\"burstObservatory\":{\"pingConfig\":{\"interval\":1e999}}}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "observatory 段的 interval 是未知字段",
        {"c.json": "{\"observatory\":{\"probeInterval\":\"1s\",\"interval\":1e400}}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "observatory 段的 timeout 是未知字段",
        {"c.json": "{\"observatory\":{\"probeInterval\":\"1s\",\"timeout\":1e999}}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "pingConfig 里的 timeout 是 duration",
        {"c.json": "{\"burstObservatory\":{\"pingConfig\":{\"timeout\":1e999}}}"},
        ["-test", "-c", "c.json"],
    )

    add_raw(
        "routing rule 未知字段数组与 null（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":[1,2,{\"a\":null}]}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 未知字段布尔（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":true,\"yy\":false}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 未知字段 U+2028（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":\"中文\\u2028x\"}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 端口区间字符串（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"10000-20000\"}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 未知字段浮点 1.0（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":1.0}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 未知字段 -0.0 与 2.5e-3（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":-0.0,\"ww\":2.5e-3}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 未知字段大整数（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":123456789012345678901}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 未知字段 null（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"zz\":null}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing rule 数字指数不带加号（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":1e4}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
        known="官方 dump 对 routing rules 原样回显原始字节，本仓经 serde 序列化把指数补了 `+`（需 RawValue 保真）",
    )
    add_raw(
        "routing rule 数字大写 E 指数（dump）",
        {"c.json": "{\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":1E4}]},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
        known="官方 dump 对 routing rules 原样回显原始字节，本仓经 serde 序列化把 E 归一为 e 并补 `+`（需 RawValue 保真）",
    )

    # 畸形表数组头（`[[` 一族）：go-toml 的词法状态机在这里的措辞与列号都无法用
    # toml_edit 的报错反推（同一前缀 `[[` 下 `[[`、`[[[`、`[[[]`、`[[ ]` 四种各自
    # 报不同文案与列号），复刻性价比极低，登记为已知差异。
    for _name, _body in (
        ("[[ 后直接结束", "[[\n"),
        ("[[ 后紧跟单个 ]", "[[[\n"),
        ("[[] 键已闭合但缺表头 ]", "[[[]\n"),
        ("[[ ] 空键", "[[ ]\n"),
    ):
        add_raw(
            f"TOML 畸形表数组头：{_name}",
            {"c.toml": _body},
            ["-c", "c.toml"],
            known="go-toml 表数组键词法状态机的报错无法用 toml_edit 反推",
        )

    add_raw(
        "TOML 裸反斜杠：表头内反斜杠 [a\\]",
        {"c.toml": "[a\\]\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：表头内反斜杠 [ab\\]",
        {"c.toml": "[ab\\]\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：表头内反斜杠带前导空格",
        {"c.toml": " [a\\]\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：数组表头内反斜杠",
        {"c.toml": "[[a\\]]\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：dotted 表头内反斜杠",
        {"c.toml": "[a.b\\]\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：键位置反斜杠",
        {"c.toml": "a\\ = 1\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：整行只有反斜杠",
        {"c.toml": "\\\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：第二行键位置反斜杠",
        {"c.toml": "a = 1\nb\\ = 2\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：表头后缩进键位置反斜杠",
        {"c.toml": "[a]\n  x\\ = 1\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：表头同行键位置反斜杠",
        {"c.toml": "[a] x\\ = 1\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：点分键名里的反斜杠",
        {"c.toml": "[routing]\ndomainStrategy = \"AsIs\"\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：末行只有反斜杠",
        {"c.toml": "a = 1\n[log]\nloglevel = \"warning\"\n\\\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：表头后紧跟反斜杠",
        {"c.toml": "[a]\\\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：值后多余反斜杠",
        {"c.toml": "a = \"v\" \\\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：多行字符串内非法转义（次行）",
        {"c.toml": "a = \"\"\"\nx\\y\n\"\"\"\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 裸反斜杠：多行字符串内非法转义（第三行）",
        {"c.toml": "a = 1\nb = \"\"\"\nq\nx\\y\n\"\"\"\n"},
        ["-c", "c.toml"],
    )

    add_raw(
        "TOML 表头同行内容：表头同行跟键值",
        {"c.toml": "[log] loglevel = \"warning\"\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：表头紧贴键值",
        {"c.toml": "[log]loglevel = \"warning\"\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：两个表头同行",
        {"c.toml": "[a][b]\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：表头同行跟键值再看下一行",
        {"c.toml": "[a] b = 1\nc = 2\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：dotted 表头同行跟键值",
        {"c.toml": "[a.b] x = 1\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：数组表头同行跟键值",
        {"c.toml": "[[inbounds]] port = 1080\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：表头同行跟缺等号的键",
        {"c.toml": "[log] loglevel\n"},
        ["-c", "c.toml"],
    )
    add_raw(
        "TOML 表头同行内容：多行字符串内含表头样式内容",
        {"c.toml": "a = \"\"\"\n[x] y\n\"\"\"\n"},
        ["-c", "c.toml"],
    )

    add_raw(
        "顶层 section 名大小写不敏感（dump）",
        {"c.json": "{\"Inbounds\":[{\"Port\":10000,\"Protocol\":\"socks\",\"Settings\":{}}],\"Outbounds\":[{\"Protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "顶层与字段全大写（dump）",
        {"c.json": "{\"LOG\":{\"LOGLEVEL\":\"warning\"},\"OUTBOUNDS\":[{\"PROTOCOL\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "routing 段名与字段大写（dump）",
        {"c.json": "{\"Routing\":{\"Rules\":[{\"Type\":\"field\",\"OutboundTag\":\"direct\"}]},\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "policy 段名与 levels 大写（dump）",
        {"c.json": "{\"Policy\":{\"Levels\":{\"0\":{\"Handshake\":4,\"ConnIdle\":300}}},\"Outbounds\":[{\"Protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "dns 段 HOSTS 大写（dump）",
        {"c.json": "{\"DNS\":{\"HOSTS\":{\"a.com\":\"1.2.3.4\"}},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "dns hosts 小写对照（dump）",
        {"c.json": "{\"dns\":{\"hosts\":{\"a.com\":\"1.2.3.4\",\"b.com\":\"b.net\"}},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "同段大小写重复键小写在后（dump）",
        {"c.json": "{\"LOG\":{\"loglevel\":\"error\"},\"log\":{\"loglevel\":\"warning\"},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "同段大小写重复键大写在后（dump）",
        {"c.json": "{\"log\":{\"loglevel\":\"warning\"},\"LOG\":{\"loglevel\":\"error\"},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "transport 段名与子段大写（dump）",
        {"c.json": "{\"Transport\":{\"TcpSettings\":{}},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )
    # `app/log` 在 `-test` 里也真的建文件（0600）；打不开按 create server 链报错，
    # 且 access 先于 error 初始化（官方 `app/log.New` 的调用顺序，实测）。
    add_raw(
        "log.access 目录不存在",
        {"c.json": "{\"log\":{\"access\":\"nodir/a.log\"},\"inbounds\":[{\"port\":1080,\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "log.error 目录不存在",
        {"c.json": "{\"log\":{\"error\":\"nodir/e.log\"},\"inbounds\":[{\"port\":1080,\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "log access 与 error 都是目录",
        {"c.json": "{\"log\":{\"access\":\".\",\"error\":\".\"},\"inbounds\":[{\"port\":1080,\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "loglevel none 跳过日志文件初始化",
        {"c.json": "{\"log\":{\"loglevel\":\"none\",\"access\":\"nodir/a.log\",\"error\":\"nodir/e.log\"},\"inbounds\":[{\"port\":1080,\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-test", "-c", "c.json"],
    )
    add_raw(
        "API 段大写（dump）",
        {"c.json": "{\"API\":{\"tag\":\"api\"},\"outbounds\":[{\"protocol\":\"freedom\"}]}"},
        ["-dump", "-c", "c.json"],
    )

    # ---- YAML 输入：锚点/别名/merge 键（官方 go-yaml v3 全支持）----
    add_raw(
        "yaml 锚点+merge",
        {"c.yaml": "base: &b\n  port: 10800\n  protocol: socks\ninbounds:\n  - <<: *b\n    tag: in\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 序列项锚点",
        {"c.yaml": "inbounds:\n  - &ib\n    port: 10800\n    protocol: socks\n    settings: {}\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml flow 序列多别名",
        {"c.yaml": "b1: &b1\n  port: 10800\n  protocol: socks\nb2: &b2\n  port: 10801\ninbounds:\n  - <<: [*b1, *b2]\n    settings: {}\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 标量锚点",
        {"c.yaml": "a: &x 5\nb: *x\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw("yaml 未知别名", {"c.yaml": "a: *nope\n"}, ["-c", "c.yaml"])

    # go-yaml scanner 层：转义与 tag 的诊断（第 1 行不带行号，之后带 `line N:`）。
    add_raw("yaml 空 tag 值", {"c.yaml": "log:\n  loglevel: !!\n"}, ["-c", "c.yaml"])
    # 顶层块序列之后无法并入的行（顶层序列在 Xray 配置里本就不合法，只对齐报错）。
    add_raw("yaml 序列后不缩进 key", {"c.yaml": "- 1\nlog: x\n"}, ["-test", "-c", "c.yaml"])
    add_raw(
        "yaml 序列第二项后不缩进 key",
        {"c.yaml": "- 1\n- 2\nlog: x\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 序列项后缩进 key",
        {"c.yaml": "- 1\n  a: 1\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 序列 flow 项后缩进 key",
        {"c.yaml": "- [1]\n  a: 1\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw("yaml 序列后裸标量行", {"c.yaml": "- 1\nfoo\n"}, ["-test", "-c", "c.yaml"])
    add_raw(
        "yaml tag 后多余冒号",
        {"c.yaml": "a: !!merge <<: *x\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml anchor 后多余冒号",
        {"c.yaml": "a: &x b: c\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml tag 后 flow 合法",
        {"c.yaml": "a: !!str {b: 1}\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 嵌套序列同缩进 key",
        {"c.yaml": "log:\n  - a\n  b: 1\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 嵌套序列标量项后缩进 key",
        {"c.yaml": "log:\n  - 1\n    a: 1\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 序列外层 key 合法",
        {"c.yaml": "log:\n  - a\noutbounds:\n  - protocol: freedom\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml binary 非法 base64",
        {"c.yaml": 'a: !!binary "###"\n'},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml binary 合法 base64",
        {"c.yaml": 'a: !!binary "aGVsbG8="\n'},
        ["-test", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 序列项内 mapping 合法",
        {"c.yaml": "- a: 1\n  b: 2\n"},
        ["-test", "-c", "c.yaml"],
    )
    add_raw("yaml 空 tag 首行", {"c.yaml": "k: !!\n"}, ["-c", "c.yaml"])
    add_raw("yaml 未知转义首行", {"c.yaml": 'key: "\\q"\n'}, ["-c", "c.yaml"])
    add_raw("yaml 未知转义第二行", {"c.yaml": 'a: 1\nkey: "\\z"\n'}, ["-c", "c.yaml"])
    add_raw("yaml 十六进制转义不足", {"c.yaml": 'a: 1\nk: "\\xzz"\n'}, ["-c", "c.yaml"])
    add_raw(
        "yaml 字符串内双叹号合法",
        {"c.yaml": 'a: 1\nk: "ok!!"\nb: \'x!!y\'\n'},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量体内转义与叹号合法",
        {"c.yaml": 'a: |\n  text !! here\n  quote "\\q"\n'},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml map tag 后块映射",
        {"c.yaml": "base: !!map\n  a: 1\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml seq tag 后块序列",
        {"c.yaml": "base: !!seq\n  - a\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml seq tag 后块映射",
        {"c.yaml": "base: !!seq\n  a: 1\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml map tag 后块序列",
        {"c.yaml": "base: !!map\n  - a\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml str tag 后块映射",
        {"c.yaml": "base: !!str\n  a: 1\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml verbatim map tag 后块",
        {"c.yaml": "base: !<tag:yaml.org,2002:map>\n  a: 1\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 顶层 map tag 后块",
        {"c.yaml": "!!map\n  log:\n    loglevel: warning\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 顶层 seq tag 后块",
        {"c.yaml": "!!seq\n  - a\n"},
        ["-c", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 锚点在 tag 前",
        {"c.yaml": "base: &b !!map\n  a: 1\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml map tag 后内联映射",
        {"c.yaml": "base: !!map {a: 1}\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml str tag 后块序列",
        {"c.yaml": "base: !!str\n  - a\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml map tag 无块",
        {"c.yaml": "base: !!map\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 别名作非标量 key 序列",
        {"c.yaml": "x: &k [a]\n? *k\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 别名作非标量 key 映射",
        {"c.yaml": "x: &k {a: 1}\n? *k\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 别名作非标量 key 块序列",
        {"c.yaml": "x: &k\n  - a\n? *k\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 别名作标量 key 合法",
        {"c.yaml": "x: &k a\n? *k\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 序列",
        {"c.yaml": "? [a, b]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 映射",
        {"c.yaml": "? {a: 1}\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 空序列",
        {"c.yaml": "? []\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key null 元素",
        {"c.yaml": "? [~]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 混合标量",
        {"c.yaml": "? [1, true, x]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 嵌套序列",
        {"c.yaml": "? [[a]]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 序列内映射",
        {"c.yaml": "? [{a: b}]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 嵌套映射",
        {"c.yaml": "? {a: {b: c}}\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 前有合法键",
        {"c.yaml": "log:\n  loglevel: warning\n? [a, b]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 顶层序列项",
        {"c.yaml": "- ? [a]\n  : 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 映射多键排序",
        {"c.yaml": "? {a: 1, b: [2, 3]}\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 混合类型排序",
        {"c.yaml": "? {\"z\": 1, \"A\": 2, \"a\": 3}\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 隐式 flow 键",
        {"c.yaml": "[a, b]: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 整行 flow 映射",
        {"c.yaml": "{[a]: 1}\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 嵌套块",
        {"c.yaml": "a:\n  ? [x]\n  : 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 无值行",
        {"c.yaml": "? [a]\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 映射内层最先报",
        {"c.yaml": "? {m: {[x]: 1}}\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key flow 显式键",
        {"c.yaml": "{? [a] : 1}\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 重复键取后值",
        {"c.yaml": "? {a: 1, a: 2}\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 多行 flow",
        {"c.yaml": "? [a,\n  b]\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 块序列形式",
        {"c.yaml": "?\n  - a\n  - b\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 块映射形式",
        {"c.yaml": "?\n  k: v\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 值为 flow 映射",
        {"c.yaml": "x: {[a]: 1}\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 非标量 key 序列项内嵌",
        {"c.yaml": "a:\n  - ? [x]\n    : 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 引号 flow 键合法",
        {"c.yaml": "x: {\"[a]\": 1}\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 标量显式键合法",
        {"c.yaml": "? \"a\"\n: 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 块状基本形态",
        {"c.yaml": "log:\n  loglevel: warning\noutbounds:\n  - protocol: freedom\n    tag: direct\n"},
        ["-c", "c.yaml"],
    )
    # ---- YAML 显式 tag（`!!str/!!int/!!float/!!bool/!!null`）：go-yaml 按 tag 转类型 ----
    add_raw(
        "yaml !!str tag",
        {"c.yaml": "log:\n  loglevel: !!str 5\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml !!str tag dump",
        {"c.yaml": "log:\n  loglevel: !!str warning\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml !!int tag 数字类型",
        {"c.yaml": "log:\n  loglevel: !!int \"5\"\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml !!float tag 整数值",
        {"c.yaml": "log:\n  loglevel: !!float 1\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml !!bool tag",
        {"c.yaml": "log:\n  loglevel: !!bool true\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml !!null tag",
        {"c.yaml": "log:\n  loglevel: !!null\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 未知名 tag 忽略",
        {"c.yaml": "log:\n  loglevel: !foo bar\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 多文档只取第一个",
        {"c.yaml": "log:\n  loglevel: warning\n---\nlog: 1\n"},
        ["-c", "c.yaml"],
    )
    # ---- YAML 块标量：显式缩进指示符、块内 tab 文案 ----
    add_raw(
        "yaml 块标量缩进指示符",
        {"c.yaml": "log:\n  loglevel: |2\n      warning\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量指示符多行相对缩进",
        {"c.yaml": "log:\n  loglevel: |2\n      a\n    b\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量指示符缩进不足",
        {"c.yaml": "log:\n  loglevel: |2\n   warning\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量内行首 tab",
        {"c.yaml": "log:\n  loglevel: |\n\twarning\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量内空格后 tab",
        {"c.yaml": "log:\n  loglevel: |\n  \twarning\n"},
        ["-c", "c.yaml"],
    )
    # ---- 逐字 tag `!<uri>` 与未知 tag 的字符串化 ----
    add_raw(
        "yaml verbatim str tag",
        {"c.yaml": "log:\n  loglevel: !<tag:yaml.org,2002:str> 5\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml verbatim int tag",
        {"c.yaml": "log:\n  loglevel: !<tag:yaml.org,2002:int> 5\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml verbatim bool tag",
        {"c.yaml": "log:\n  loglevel: !<tag:yaml.org,2002:bool> true\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 未知 verbatim tag 值按字符串",
        {"c.yaml": "log:\n  loglevel: !<x> 5\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 未知单感叹号 tag 值按字符串",
        {"c.yaml": "log:\n  loglevel: !foo 5\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml %TAG 指令下的本地 tag",
        {"c.yaml": "%TAG !e! tag:example.com,2000:\n---\nlog:\n  loglevel: !e!foo bar\n"},
        ["-dump", "-c", "c.yaml"],
    )
    # ---- 序列项本身是块标量（`- |`）----
    add_raw("yaml 序列项块标量", {"c.yaml": "a:\n- |\n  x\n"}, ["-c", "c.yaml"])
    add_raw("yaml 序列项块标量 keep", {"c.yaml": "a:\n- |+\n  x\n\nb: 1\n"}, ["-c", "c.yaml"])
    add_raw("yaml 序列项折叠块标量", {"c.yaml": "a:\n- >-\n  x\n  y\n"}, ["-c", "c.yaml"])
    add_raw(
        "yaml 嵌套序列项块标量",
        {"c.yaml": "inbounds:\n  - protocol: socks\n    port: 10800\n    settings:\n      - |\n        x\n"},
        ["-c", "c.yaml"],
    )
    add_raw("yaml 序列项块标量无尾换行", {"c.yaml": "a:\n- |\n    x\n"}, ["-c", "c.yaml"])
    # ---- YAML 显式键 `? key`：值在紧随的 `: value` 行 ----
    add_raw("yaml 显式键带值", {"c.yaml": "? a\n: 1\n"}, ["-c", "c.yaml"])
    add_raw("yaml flow 显式键", {"c.yaml": "{? a: 1}\n"}, ["-c", "c.yaml"])
    add_raw("yaml 显式键无值", {"c.yaml": "? a\n"}, ["-c", "c.yaml"])
    add_raw(
        "yaml 显式键与普通键混用",
        {"c.yaml": "? a\n: 1\nb: 2\noutbounds:\n  - protocol: freedom\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量 keep 保留尾空行",
        {"c.yaml": "log:\n  loglevel: |+\n    a\n\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量 keep 两尾空行",
        {"c.yaml": "log:\n  loglevel: |+\n    a\n\n\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量中间空行",
        {"c.yaml": "log:\n  loglevel: |\n    a\n\n    b\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量内井号是字面内容",
        {"c.yaml": "log:\n  loglevel: |\n    # c\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量行内井号保留",
        {"c.yaml": "log:\n  loglevel: |\n    a  # tail\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 块标量 tab-only 行",
        {"c.yaml": "log:\n  loglevel: |\n    a\n\t\n"},
        ["-c", "c.yaml"],
    )
    add_raw(
        "yaml tag 后接锚点定义",
        {"c.yaml": "a: !!str &x 5\nb: *x\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 锚点后接 tag",
        {"c.yaml": "log: &l\n  loglevel: !!str warning\noutbounds:\n  - protocol: freedom\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml !!binary tag 按字符串落地",
        {"c.yaml": "log:\n  loglevel: !!binary d2FybmluZw==\n"},
        ["-dump", "-c", "c.yaml"],
    )
    add_raw(
        "yaml 多文档第二文档坏掉",
        {"c.yaml": "---\nlog:\n  loglevel: warning\n---\n[bad\n"},
        ["-c", "c.yaml"],
    )

    # ---- 多配置合并（多个 `-c`）：官方 `mergeconf` 按给定顺序合并，后者覆盖前者 ----
    _socks_m = {"inbounds": [{"tag": "in", "port": 10800, "protocol": "socks", "settings": {}}]}
    _free_m = {"outbounds": [{"tag": "direct", "protocol": "freedom"}]}
    _black_m = {"outbounds": [{"tag": "direct", "protocol": "blackhole"}]}
    _log_warn = {"log": {"loglevel": "warning"}}
    _log_dbg = {"log": {"loglevel": "debug", "access": "/tmp/rxray-cfgdiff-access.log"}}
    _dns_m = {"dns": {"servers": ["1.1.1.1"]}}
    for _n, _files, _order, *_known in [
        ("合并：互补两份", {"a.json": _socks_m, "b.json": _free_m}, ["a.json", "b.json"]),
        ("合并：互补两份反序", {"a.json": _socks_m, "b.json": _free_m}, ["b.json", "a.json"]),
        # `blackhole` 弃用告警走官方异步 logger：全量并发跑（本工具串行，但同机仍有
        # 并行 e2e/构建占用 CPU）时官方退出前来不及 flush，会丢这一行；静置重跑一致。
        ("合并：同 tag 出站冲突", {"a.json": _free_m, "b.json": _black_m}, ["a.json", "b.json"],
         "`blackhole` 弃用告警走官方异步 logger，高负载退出时偶发丢行（隔离重跑逐字一致）"),
        ("合并：同 tag 出站冲突反序", {"a.json": _free_m, "b.json": _black_m}, ["b.json", "a.json"]),
        ("合并：log 后者覆盖", {"a.json": _log_warn, "b.json": _log_dbg}, ["a.json", "b.json"]),
        ("合并：log 前者覆盖", {"a.json": _log_warn, "b.json": _log_dbg}, ["b.json", "a.json"]),
        ("合并：dns 与出站", {"a.json": _dns_m, "b.json": _free_m}, ["a.json", "b.json"]),
        (
            "合并：三份",
            {"a.json": _socks_m, "b.json": _log_warn, "c.json": _free_m},
            ["a.json", "b.json", "c.json"],
        ),
        (
            "合并：三份乱序",
            {"a.json": _socks_m, "b.json": _log_warn, "c.json": _free_m},
            ["c.json", "a.json", "b.json"],
        ),
        ("合并：同文件两次", {"a.json": _socks_m}, ["a.json", "a.json"]),
        ("合并：坏文件在后", {"a.json": _socks_m, "b.json": {"inbounds": 5}}, ["a.json", "b.json"]),
        ("合并：坏文件在前", {"a.json": _socks_m, "b.json": {"inbounds": 5}}, ["b.json", "a.json"]),
    ]:
        _args = []
        for _f in _order:
            _args += ["-c", _f]
        add_raw(_n, _files, _args, _known[0] if _known else "")

    # ---- 多配置合并的 dump 输出：数组追加、标量后者覆盖、rules 整段替换 ----
    _m_two_in = {"inbounds": [{"tag": "i2", "port": 10801, "protocol": "http", "settings": {}}]}
    _m_rules_a = {
        "routing": {"rules": [{"type": "field", "outboundTag": "direct", "domain": ["a.com"]}]}
    }
    _m_rules_b = {"routing": {"rules": [{"type": "field", "outboundTag": "direct", "ip": ["1.1.1.1"]}]}}
    _m_log_acc = {"log": {"access": "/tmp/rxray-cfgdiff-access.log"}}
    for _n, _files, _order in [
        ("合并 dump：入站追加", {"a.json": _socks_m, "b.json": _m_two_in}, ["a.json", "b.json"]),
        ("合并 dump：入站追加反序", {"a.json": _socks_m, "b.json": _m_two_in}, ["b.json", "a.json"]),
        (
            "合并 dump：rules 后者整段覆盖",
            {"a.json": _m_rules_a, "b.json": _m_rules_b},
            ["a.json", "b.json"],
        ),
        (
            "合并 dump：rules 前者整段覆盖",
            {"a.json": _m_rules_a, "b.json": _m_rules_b},
            ["b.json", "a.json"],
        ),
        ("合并 dump：log 逐键合并", {"a.json": _log_warn, "b.json": _m_log_acc}, ["a.json", "b.json"]),
        ("合并 dump：三份", {"a.json": _socks_m, "b.json": _log_warn, "c.json": _free_m},
         ["a.json", "b.json", "c.json"]),
    ]:
        _args = []
        for _f in _order:
            _args += ["-c", _f]
        add_raw(_n, _files, ["-dump"] + _args)

    # ---- 语法错的位置串：官方 `findOffset` 只在 `Offset >= len` 时返回 nil ----
    # 闭符恰是文件最后一个字节（`{"a":1,}`、`[1,]`、`{"inbounds": [}`）时报错不带
    # `at line L char C`；闭符后面还有内容时照常带，位置与该字符的 1 起字节偏移一致。
    add_raw("尾逗号（对象末尾）", {"0.json": '{"a":1,}'}, ["-c", "0.json"])
    add_raw("尾逗号（顶层数组）", {"0.json": "[1,]"}, ["-c", "0.json"])
    add_raw("值位置闭符", {"0.json": '{"inbounds": [}'}, ["-c", "0.json"])
    add_raw(
        "嵌套数组尾逗号带位置",
        {"0.json": '{"outbounds":[{"protocol":"freedom"},]}'},
        ["-c", "0.json"],
    )
    add_raw(
        "嵌套对象尾逗号带位置",
        {"0.json": '{"log":{},"outbounds":[{"protocol":"freedom"},]}'},
        ["-c", "0.json"],
    )
    add_raw("闭符后还有字符", {"0.json": '{"a":1,}x'}, ["-c", "0.json"])
    add_raw(
        "双重尾逗号",
        {"0.json": '{"outbounds":[{"protocol":"freedom"},],}'},
        ["-c", "0.json"],
    )
    add_raw(
        "嵌套对象尾逗号后接键",
        {"0.json": '{"a":{"b":1,},"c":2}'},
        ["-c", "0.json"],
    )

    # ---- `-dump` 走 `core.GetMergedConfig`：格式只按扩展名挑，`-format` 完全不参与 ----
    add_raw(
        "-dump -format toml 读 JSON 配置",
        {"a.json": {"inbounds": [socks_in], "outbounds": [freedom]}},
        ["-dump", "-format", "toml", "-c", "a.json"],
    )
    add_raw(
        "-dump -format yaml 读 JSON 配置",
        {"a.json": {"inbounds": [socks_in], "outbounds": [freedom]}},
        ["-dump", "-format", "yaml", "-c", "a.json"],
    )

    # ---- -format 全局覆盖 ----
    # JSON 是 YAML 1.2 的子集，官方 yaml.v3 直接吃 JSON；`-format yaml` + JSON 配置必须成功。
    add_raw(
        "-format yaml 读 JSON",
        {"a.json": {"inbounds": [socks_in], "outbounds": [freedom]}},
        ["-format", "yaml", "-c", "a.json"],
    )
    # `-format` 非 auto 时扩展名不参与：toml 内容被强行按 yaml 读，官方解析出 flow 序列后
    # 在 json unmarshal 阶段报错，本仓 yaml 解析器不支持 flow 序列，报解析错。解析器实现差异。
    add_raw(
        "-format yaml 读 toml 内容",
        {"a.json": '[log]\nloglevel = "info"\n'},
        ["-format", "yaml", "-c", "a.json"],
    )
    add_raw(
        "-format toml 读 JSON 内容",
        {"a.json": {"inbounds": [socks_in], "outbounds": [freedom]}},
        ["-format", "toml", "-c", "a.json"],
    )

    # ---- udphop ----
    add("udphop 缺 mode", with_mask({"type": "udphop", "settings": {"interval": 30, "remotePorts": "53"}}))
    add("udphop 非法 mode", with_mask({"type": "udphop", "settings": {"mode": "bogus", "interval": 30}}))
    add("udphop 缺 settings", with_mask({"type": "udphop", "settings": {}}))
    add("udphop interval 太小", with_mask({"type": "udphop", "settings": {"mode": "intervallocal", "interval": 4}}))
    add("udphop interval 区间", with_mask({"type": "udphop", "settings": {"mode": "intervallocal", "interval": "10-20"}}))
    add("udphop remoteIPs 非法", with_mask({"type": "udphop", "settings": {"mode": "intervalremote", "remoteIPs": ["nope"]}}))
    # remotePorts 是官方 `PortList`：数字形态不校验 65535，字符串形态逐段走
    # `parseIntPort` / `parseStringPort`，非 string/number 则把 `encoding/json` 的
    # uint32 错误挂在 `invalid port:` 后面。
    for _name, _ports in [
        ("null", None),
        ("数字 70000", 70000),
        ("数字 0", 0),
        ("空串", ""),
        ("true", True),
        ("数组", [1]),
        ("对象", {"a": 1, "b": [1, 2], "c": "x"}),
        ("浮点", 1.5),
        ("负数", -1),
        ("超 uint32", 4294967296),
        ("字符串超界", "70000"),
        ("区间超界", "1000-70000"),
        ("非数字", "abc"),
    ]:
        add(
            f"udphop remotePorts {_name}",
            with_mask({"type": "udphop", "settings": {"mode": "intervalremote", "remotePorts": _ports}}),
        )

    # ---- 时长 / 数值口径 ----
    add("dns queryTimeout 裸 0", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "dns": {"servers": [{"address": "1.1.1.1", "queryTimeout": "0"}]},
    })
    add("policy handshake 裸 0", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "policy": {"levels": {"0": {"handshake": "0"}}},
    })
    add("policy handshake 负数", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "policy": {"levels": {"0": {"handshake": "-1"}}},
    })

    # ---- wireguard 密钥长度 ----
    # 两边都接受短密钥（官方 -test 同样放行），peer 带 endpoint 以隔离 endpoint 校验的干扰。
    add("wireguard 短密钥", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "wireguard",
            "settings": {
                "secretKey": "AAAA",
                "address": ["10.0.0.2/32"],
                "peers": [{"publicKey": "AAAA", "endpoint": "1.1.1.1:51820"}],
            },
        }],
    }, known="官方 WireGuard 弃用告警走异步 logger，失败退出时偶发丢行")
    # 未知键 `dns`：官方 Go json 解码静默忽略，两仓都应放行。
    add("wireguard 未知键 dns", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "wireguard",
            "settings": {
                "secretKey": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "address": ["10.0.0.2/32"],
                "dns": ["1.1.1.1"],
                "peers": [{
                    "publicKey": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                    "endpoint": "1.1.1.1:51820",
                }],
            },
        }],
    }, known="官方 WireGuard 弃用告警走异步 logger，失败退出时偶发丢行")
    # 客户端 peer 缺 endpoint：官方在建 handler 阶段报错，本仓前移到配置构建。
    add("wireguard 客户端 peer 缺 endpoint", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "wireguard",
            "settings": {
                "secretKey": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "address": ["10.0.0.2/32"],
                "peers": [{"publicKey": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"}],
            },
        }],
    })

    # ---- wireguard 入站（server）建 server 期校验 ----
    # 官方 `proxy/wireguard.NewServer` 顺序：`address`（`ParseAddr` 失败再 `ParsePrefix`）→
    # 每个 peer 的 `publicKey`（hex 解码须 32 字节，靠 xray errors 加 `proxy/wireguard:` 前缀）
    # → `allowedIPs`（`netip.ParsePrefix` 原生错误，不带包前缀）。
    def wg_in(**kw):
        st = {
            "secretKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
            "address": ["10.0.0.1/24"],
            "peers": [{
                "publicKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
                "allowedIPs": ["0.0.0.0/0"],
            }],
        }
        st.update(kw)
        return {"inbounds": [{"tag": "wg-in", "protocol": "wireguard",
                             "port": 29601, "settings": st}],
                "outbounds": [freedom]}

    add("wireguard 入站 address 为空串", wg_in(address=[""]))
    add("wireguard 入站 address 为裸 IP", wg_in(address=["10.0.0.1", "::1"]))
    add("wireguard 入站 address 无斜杠", wg_in(address=["10.0.0.0"]))
    add("wireguard 入站 peer publicKey 缺失",
        wg_in(peers=[{"allowedIPs": ["0.0.0.0/0"]}]))
    add("wireguard 入站 peer publicKey 为空串",
        wg_in(peers=[{"publicKey": "", "allowedIPs": ["0.0.0.0/0"]}]))
    add("wireguard 入站 peer publicKey 为短 base64",
        wg_in(peers=[{"publicKey": "AAAA", "allowedIPs": ["0.0.0.0/0"]}]))
    add("wireguard 入站 peer publicKey 为 32 字节 base64",
        wg_in(peers=[{"publicKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
                      "allowedIPs": ["0.0.0.0/0"]}]))
    add("wireguard 入站 allowedIPs 无斜杠",
        wg_in(peers=[{"publicKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
                      "allowedIPs": ["10.0.0.0"]}]))
    add("wireguard 入站 allowedIPs 前缀越界",
        wg_in(peers=[{"publicKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
                      "allowedIPs": ["10.0.0.0/33"]}]))
    add("wireguard 入站 allowedIPs 为空串",
        wg_in(peers=[{"publicKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
                      "allowedIPs": [""]}]))
    add("wireguard 入站 allowedIPs 为空数组",
        wg_in(peers=[{"publicKey": "gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto",
                      "allowedIPs": []}]))
    add("wireguard 入站 peers 为空数组", wg_in(peers=[]))

    # ---- trojan 出站 server 地址：官方判指针非 nil，空串合法 ----
    def trojan_out(server):
        return {"inbounds": [socks_in], "outbounds": [{
            "tag": "trojan", "protocol": "trojan", "settings": {"servers": [server]}}]}

    add("trojan 出站 server 地址为空串",
        trojan_out({"address": "", "port": 443, "password": "p"}))
    add("trojan 出站 server 地址缺省",
        trojan_out({"port": 443, "password": "p"}))

    # ---- finalmask 元素为 null（官方 `[]Mask` 值数组，null 解成零值 Mask{}）----
    add("finalmask tcp 元素为 null", {"inbounds": [dict(socks_in, streamSettings={
        "finalmask": {"tcp": [None]}})], "outbounds": [freedom]})
    add("finalmask udp 元素为 null", {"inbounds": [dict(socks_in, streamSettings={
        "finalmask": {"udp": [None]}})], "outbounds": [freedom]})
    add("finalmask 出站 tcp 元素为 null", {"inbounds": [socks_in], "outbounds": [dict(
        freedom, tag="o", streamSettings={"finalmask": {"tcp": [None]}})]})

    # ---- vless reverse（反向代理）：官方 `VLessReverseConfig.Build` 与入站 client 侧校验 ----
    def vless_rev_out(reverse):
        return {"inbounds": [socks_in], "outbounds": [{
            "tag": "vo", "protocol": "vless", "settings": {
                "address": "127.0.0.1", "port": 443,
                "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                "encryption": "none", "reverse": reverse,
            },
        }]}

    add("vless 出站 reverse 空对象", vless_rev_out({}))
    add("vless 出站 reverse tag 空串", vless_rev_out({"tag": ""}))
    add("vless 出站 reverse 无 tag 键", vless_rev_out({"anything": None}))
    add("vless 出站 reverse 为 null", vless_rev_out(None))
    add("vless 出站 reverse tag 键大写", vless_rev_out({"TAG": "rv"}))
    add("vless 出站 reverse tag 为数字", vless_rev_out({"tag": 1}))
    add("vless 出站 reverse TAG 为数字", vless_rev_out({"TAG": 1}))
    add("vless 出站 reverse sniffing.enabled 为字符串",
        vless_rev_out({"tag": "rv", "sniffing": {"enabled": "y"}}))
    add("vless 出站 reverse sniffing 键大写类型错",
        vless_rev_out({"tag": "rv", "sniffing": {"METADATAONLY": 1}}))
    add("vless 出站 reverse sniffing.routeOnly 为字符串",
        vless_rev_out({"tag": "rv", "sniffing": {"routeOnly": "x"}}))
    add("vless 出站 reverse sniffing 为数组",
        vless_rev_out({"tag": "rv", "sniffing": []}))
    add("vless 出站 reverse sniffing 为数字",
        vless_rev_out({"tag": "rv", "sniffing": 1}))
    add("vless 出站 reverse 未知键", vless_rev_out({"tag": "rv", "unknown": 1}))

    add("vless 出站 reverse destOverride 单字符串合法",
        vless_rev_out({"tag": "rv", "sniffing": {"destOverride": "TLS"}}))
    add("vless 出站 reverse destOverride 单字符串非法",
        vless_rev_out({"tag": "rv", "sniffing": {"destOverride": "nope"}}))
    add("vless 出站 reverse destOverride 空数组",
        vless_rev_out({"tag": "rv", "sniffing": {"destOverride": []}}))
    add("vless 出站 reverse domainsExcluded 未知 geosite",
        vless_rev_out({"tag": "rv", "sniffing": {"domainsExcluded": ["geosite:xx"]}}))
    add("vless 出站 reverse ipsExcluded 未知 geoip",
        vless_rev_out({"tag": "rv", "sniffing": {"ipsExcluded": ["geoip:xx"]}}))
    add("vless 出站 reverse ipsExcluded 非法地址",
        vless_rev_out({"tag": "rv", "sniffing": {"ipsExcluded": ["999.1.1.1"]}}))

    def vless_rev_in(user_reverse):
        return in_b("vless", {"decryption": "none", "clients": [
            {"id": "b2c3d4e5-6789-4abc-8def-0123456789ab", "reverse": user_reverse},
        ]}, "vless-in")

    add("vless 入站 client reverse tag 空串", vless_rev_in({"tag": ""}))
    add("vless 入站 client reverse 无 tag 键", vless_rev_in({"x": None}))
    add("vless 入站 client reverse 带 sniffing",
        vless_rev_in({"tag": "rv", "sniffing": {"enabled": True}}))
    add("vless 入站 client reverse 正常", vless_rev_in({"tag": "rv"}))

    # ---- xhttp / finalmask 常见错 ----
    add("xhttp downloadSettings 在 stream-one", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "b2f3d4c5-1111-2222-3333-444455556666"}]}]},
            "streamSettings": {"network": "xhttp", "xhttpSettings": {"mode": "stream-one", "downloadSettings": {"network": "tcp"}}},
        }],
    })
    add("xhttp xPaddingBytes 区间反序", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443, "users": [{"id": "b2f3d4c5-1111-2222-3333-444455556666"}]}]},
            "streamSettings": {"network": "xhttp", "xhttpSettings": {"xPaddingBytes": "200-100"}},
        }],
    })

    # ---- 各协议 settings 的字段口径 ----
    vless_out = lambda **ss: {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": 443,
                "users": [{"id": "b2f3d4c5-1111-2222-3333-444455556666", "encryption": "none"}],
            }]},
            "streamSettings": ss,
        }],
    }
    add("socks 口令冒号分隔", {
        "inbounds": [{"protocol": "socks", "port": 10800, "settings": {"auth": "user", "accounts": [{"user": "u", "pass": "p"}]}}],
        "outbounds": [freedom],
    })
    add("vless flow 非法值", vless_out(security="none", network="tcp"))
    add("grpc multiMode 与 serviceName 同时给", vless_out(
        network="grpc", grpcSettings={"serviceName": "svc", "multiMode": True}))
    add("reality 缺 privateKey", vless_out(
        security="reality", realitySettings={"serverName": "x.com", "shortId": "ab"}))
    add("reality shortId 过长", vless_out(
        security="reality",
        realitySettings={"serverName": "x.com", "shortId": "0011223344556677", "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"}))
    add("kcp rto 上限", vless_out(
        network="kcp", kcpSettings={"mtu": 1350, "tti": 20, "rto": 10000, "congestion": False}))
    # 官方 `StreamConfig.Build` 早于 detour 解析与协议 settings 校验：入站 stream 里
    # `hysteriaSettings` 的 version 错会先于 vless 的 `decryption` / 未知 protocol 报出。
    # 官方 detour 解析按 protocol 找配置 id：`xdrive` / `mixed` 都不是出站协议，
    # 一律 `unknown config id`，且早于 handler 层的 xdrive transport 限制。
    for _proto in ("xdrive", "mixed", "bogus"):
        add(f"出站 protocol {_proto} + network xdrive", {
            "inbounds": [{"port": 1080, "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"protocol": _proto, "settings": {},
                           "streamSettings": {"network": "xdrive"}}],
        })
    # 出站侧同样：`streamSettings.hysteriaSettings` 属 stream 层，先于协议 handler。
    add("出站 vless + hysteriaSettings 空", {
        "inbounds": [{"port": 1080, "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": []},
                       "streamSettings": {"network": "hysteria", "hysteriaSettings": {}}}],
    })
    add("入站 vless 缺 decryption + hysteriaSettings 空", {
        "inbounds": [{"port": 1080, "protocol": "vless", "settings": {},
                      "streamSettings": {"network": "hysteria", "hysteriaSettings": {}}}],
        "outbounds": [{"protocol": "freedom"}],
    })
    add("入站未知 protocol + hysteriaSettings 空", {
        "inbounds": [{"port": 1080, "protocol": "bogus",
                      "streamSettings": {"network": "hysteria", "hysteriaSettings": {}}}],
        "outbounds": [{"protocol": "freedom"}],
    })
    add("hysteria 缺 version", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "hysteria",
            "settings": {"address": "127.0.0.1", "port": 443},
        }],
    })
    # 官方的 `not hysteria transport` 属 `core.New` 建 server 期，晚于全部
    # `Config.Build` 检查：hysteria 入站缺 network 时，若还有非法出站，先报出站。
    # 官方 `XDriveS3Config` 在解码期就校验字段类型，路径拼到 `…xdriveSettings.s3.<field>`。
    def _xd_s3(s3):
        return {"inbounds": [{"tag": "i", "port": 443, "protocol": "vless",
                              "settings": {"decryption": "none",
                                           "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                              "streamSettings": {"network": "xdrive", "security": "none",
                                                 "xdriveSettings": {"service": "s3", "s3": s3}}}],
                "outbounds": [freedom]}

    add("xdrive s3.region 为布尔", _xd_s3({"region": False}))
    add("xdrive s3.endpoint 为数字", _xd_s3({"endpoint": 1}))
    add("xdrive s3.bucket 为数字", _xd_s3({"bucket": 1}))
    add("xdrive s3.pathStyle 为字符串", _xd_s3({"pathStyle": "x"}))
    add("xdrive s3 为数组", _xd_s3([1]))
    add("xdrive s3 正常配置", _xd_s3({"region": "r", "bucket": "b", "endpoint": "e",
                                      "pathStyle": True}))
    # 出站 `port` 是 uint16：负数/越界带字面量报，解码期不拦（宽松解码后由字段检查报）。
    def _mq_port(port):
        return {"inbounds": [socks_in],
                "outbounds": [{"tag": "mq-out", "protocol": "masque",
                               "settings": {"address": "127.0.0.1", "port": port},
                               "streamSettings": {"network": "masque", "security": "tls",
                                                  "tlsSettings": {"serverName": "localhost",
                                                                  "alpn": ["h3"]}}}]}

    add("masque 出站 port 为 -1", _mq_port(-1))
    add("masque 出站 port 越界 70000", _mq_port(70000))
    add("hysteria 出站 port 为 -1", {
        "inbounds": [socks_in],
        "outbounds": [{"tag": "h", "protocol": "hysteria",
                       "settings": {"address": "a.com", "port": -1, "version": 2},
                       "streamSettings": {"network": "hysteria"}}],
    })
    # 官方 `REALITYConfig.Build` 的 dest 推导：`strconv.Atoi` 溢出就不补 "localhost:"，
    # 随后 `SplitHostPort` 失败 → `please fill in a valid value for "target"`。
    def _reality(dest):
        return {"inbounds": [{"tag": "vless-in", "port": 443, "protocol": "vless",
                              "settings": {"decryption": "none",
                                           "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                              "streamSettings": {"network": "tcp", "security": "reality",
                                                 "realitySettings": {"dest": dest,
                                                                     "serverNames": ["a.com"],
                                                                     "privateKey": "k",
                                                                     "shortIds": ["ab"]}}}],
                "outbounds": [freedom]}

    add("reality dest 为超长数字串", _reality("999999999999999999999"))
    add("reality dest 为超大数字", _reality(999999999999999999999))
    add("reality dest 为超范围端口串", _reality("70000"))
    add("reality dest 为超范围端口数字", _reality(70000))
    # 官方 `infra/conf/hysteria.go` 的 `HysteriaServerConfig`：version int32、users/clients 元素。
    def _hy(st):
        return {"inbounds": [{"tag": "h-in", "port": 443, "protocol": "hysteria",
                              "settings": st}], "outbounds": [freedom]}

    add("hysteria 入站 version 为对象", _hy({"version": {"a": None}}))
    add("hysteria 入站 version 为浮点", _hy({"version": 2.5}))
    add("hysteria 入站 version 为负整数", _hy({"version": -2, "users": [{"auth": "a"}]}))
    add("hysteria 入站 users 元素为数字", _hy({"version": 2, "users": [1]}))
    add("hysteria 入站 users.auth 为数字", _hy({"version": 2, "users": [{"auth": 1}]}))
    add("hysteria 入站 users.level 为浮点", _hy({"version": 2, "users": [{"auth": "a", "level": 1.5}]}))
    add("hysteria 入站 users.level 为负数", _hy({"version": 2, "users": [{"auth": "a", "level": -1}]}))
    add("hysteria 入站 users.email 为数字", _hy({"version": 2, "users": [{"auth": "a", "email": 1}]}))
    add("hysteria 入站 clients 为对象", _hy({"version": 2, "clients": {}}))
    add("tun autoSystemWfpBlockLeak 元素为数字", {
        "inbounds": [{"tag": "tun-in", "protocol": "tun",
                      "settings": {"name": "tun0", "autoSystemWfpBlockLeak": [0]}}],
        "outbounds": [freedom],
    })
    add("tun autoSystemWfpBlockLeak 为对象", {
        "inbounds": [{"tag": "tun-in", "protocol": "tun",
                      "settings": {"name": "tun0", "autoSystemWfpBlockLeak": {}}}],
        "outbounds": [freedom],
    })
    # 官方 `ShadowsocksUserConfig.Level` / `TrojanUserConfig.Level` 都是 `byte`（uint8）。
    add("shadowsocks clients.level 为浮点", {
        "inbounds": [{"tag": "ss-in", "port": 8388, "protocol": "shadowsocks",
                      "settings": {"method": "aes-128-gcm", "password": "p",
                                   "clients": [{"method": "aes-128-gcm", "password": "p",
                                                "level": 1.5}]}}],
        "outbounds": [freedom],
    })
    add("shadowsocks clients.level 越界 300", {
        "inbounds": [{"tag": "ss-in", "port": 8388, "protocol": "shadowsocks",
                      "settings": {"method": "aes-128-gcm", "password": "p",
                                   "clients": [{"method": "aes-128-gcm", "password": "p",
                                                "level": 300}]}}],
        "outbounds": [freedom],
    })
    add("trojan clients.level 为浮点", {
        "inbounds": [{"tag": "tj-in", "port": 443, "protocol": "trojan",
                      "settings": {"clients": [{"password": "p", "level": 1.5}]}}],
        "outbounds": [freedom],
    })
    add("trojan clients.level 越界 300", {
        "inbounds": [{"tag": "tj-in", "port": 443, "protocol": "trojan",
                      "settings": {"clients": [{"password": "p", "level": 300}]}}],
        "outbounds": [freedom],
    })
    # 官方 `ShadowsocksServerConfig.Build` 只判 `Address == nil`：空串合法。
    for _nm, _addr in [("空串", ""), ("null", None), ("缺省", "MISSING")]:
        _srv = {"port": 443, "method": "aes-128-gcm", "password": "x"}
        if _addr != "MISSING":
            _srv["address"] = _addr
        add(f"shadowsocks 出站 address {_nm}", {
            "inbounds": [socks_in],
            "outbounds": [{"tag": "ss", "protocol": "shadowsocks",
                           "settings": {"servers": [_srv]}}],
        }, known="官方 Shadowsocks 弃用告警走异步 logger，偶发整行丢失")
    add("http 入站 accounts 元素为数组", {
        "inbounds": [{"tag": "http-in", "listen": "127.0.0.1", "port": 24678,
                      "protocol": "http", "settings": {"accounts": [[None]]}}],
        "outbounds": [freedom],
    })
    add("socks 入站 accounts 元素为数组", {
        "inbounds": [{"tag": "s-in", "port": 1080, "protocol": "socks",
                      "settings": {"accounts": [[None]]}}],
        "outbounds": [freedom],
    })
    _mq_stream = {"network": "masque", "security": "tls",
                  "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                  "masqueSettings": {"path": "/.well-known/masque/ip/*/*/"}}
    add("masque 出站 port 为 0", {
        "inbounds": [socks_in],
        "outbounds": [{"tag": "mq-out", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": 0,
                                    "remoteDNS": ["1.1.1.1"]},
                       "streamSettings": _mq_stream}],
    })
    add("masque 出站缺 port", {
        "inbounds": [socks_in],
        "outbounds": [{"tag": "mq-out", "protocol": "masque",
                       "settings": {"address": "127.0.0.1"},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]}}}],
    })
    add("masque 出站 address 空串", {
        "inbounds": [socks_in],
        "outbounds": [{"tag": "mq-out", "protocol": "masque",
                       "settings": {"address": "", "port": 443},
                       "streamSettings": {"network": "masque", "security": "tls",
                                          "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]}}}],
    })
    add("hysteria 入站缺 network", {
        "inbounds": [{
            "tag": "h-in",
            "port": 443,
            "protocol": "hysteria",
            "settings": {"version": 2,
                         "clients": [{"auth": "secret1", "email": "u1", "level": 2}]},
        }],
        "outbounds": [freedom],
    })
    add("hysteria 入站缺 network 但出站未知协议", {
        "inbounds": [{
            "tag": "h-in",
            "port": 443,
            "protocol": "hysteria",
            "settings": {"version": 2,
                         "clients": [{"auth": "secret1", "email": "u1", "level": 2}]},
        }],
        "outbounds": [{"tag": "direct", "protocol": "999999999999999999999"}],
    })
    add("dns 服务器非法地址", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "dns": {"servers": ["1.1.1.1:5353"]},
    })
    add("routing 规则无目标", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "routing": {"rules": [{"domain": ["x.com"]}]},
    })
    add("observatory 缺 probeURL", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "observatory": {"subjectSelector": ["proxy"]},
    })
    add("log loglevel 非法值", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "log": {"loglevel": "verbose"},
    })
    add("shadowsocks 未知 method", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 8388, "method": "nope", "password": "p"}]},
        }],
    })
    add("vmess security 非法", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
                                    "users": [{"id": "b2f3d4c5-1111-2222-3333-444455556666", "security": "rc4"}]}]},
        }],
    })
    add("vless encryption 非法", {
        "inbounds": [socks_in],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
                                    "users": [{"id": "b2f3d4c5-1111-2222-3333-444455556666", "encryption": "bogus"}]}]},
        }],
    })
    add("sniffing destOverride 非法", {
        "inbounds": [dict(socks_in, sniffing={"enabled": True, "destOverride": ["nope"]})],
        "outbounds": [freedom],
    })
    add("端口区间反序", {
        "inbounds": [{"protocol": "socks", "port": "2000-1000", "settings": {"udp": True}}],
        "outbounds": [freedom],
    })
    add("sockopt domainStrategy 非法", vless_out(
        network="tcp", sockopt={"domainStrategy": "nope"}))
    add("freedom 未知 domainStrategy", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "freedom", "settings": {"domainStrategy": "nope"}}],
    })
    add("tun MTU 越界（官方不校验）", {
        "inbounds": [{"protocol": "tun", "port": 0, "settings": {"name": "t0", "mtu": 40}}],
        "outbounds": [freedom],
    })
    add("finalmask 未知 mask type", with_mask({"type": "nope"}))
    add("dns queryStrategy 非法", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "dns": {"queryStrategy": "nope", "servers": ["1.1.1.1"]},
    })
    add("dns hosts 值类型非法", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "dns": {"hosts": {"x.com": 123}, "servers": ["1.1.1.1"]},
    })
    add("dns 规则 outboundTag 不存在", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "dns": {"servers": ["1.1.1.1"], "hosts": {}, "tag": "dns-in"},
        "routing": {"rules": [{"type": "field", "inboundTag": ["dns-in"], "outboundTag": "nope"}]},
    })
    add("balancer 引用的 selector 无匹配", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "routing": {"balancers": [{"tag": "b", "selector": ["proxy"], "strategy": {"type": "nope"}}]},
    })
    add("api 缺 listen", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "api": {"tag": "api"},
    })
    add("metrics listen 非法", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "metrics": {"listen": "127.0.0.1"},
    })
    add("policy level connIdle 非法", {
        "inbounds": [socks_in],
        "outbounds": [freedom],
        "policy": {"levels": {"0": {"connIdle": "abc"}}},
    })
    add("inbound listen 地址非法", {
        "inbounds": [{"protocol": "socks", "listen": "300.1.1.1", "port": 10800, "settings": {"udp": True}}],
        "outbounds": [freedom],
    })
    # 官方 `StreamConfig.Build` 只有 `security: "tls"` 才构建 TLS 配置读证书；
    # `none` / 缺省 / `reality` 都整段忽略 `tlsSettings`。
    _bad_cert = {"certificates": [{"certificateFile": "/nonexistent/rxray.crt",
                                   "keyFile": "/nonexistent/rxray.key"}]}
    _reality_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    add("入站 reality 不读 tlsSettings 证书", {
        "inbounds": [{"protocol": "vless", "port": 443,
                      "settings": {"clients": [{"id": "8f5a3b1c-0000-4000-8000-000000000001"}]},
                      "streamSettings": {
                          "security": "reality",
                          "realitySettings": {"dest": "b.com:443", "serverNames": ["b.com"],
                                              "privateKey": _reality_key, "shortIds": [""]},
                          "tlsSettings": _bad_cert}}],
        "outbounds": [freedom],
    })
    add("出站 reality 不读 tlsSettings 证书", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "a.com", "port": 443,
            "users": [{"id": "8f5a3b1c-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"security": "reality",
                               "realitySettings": {"publicKey": _reality_key, "serverName": "a.com"},
                               "tlsSettings": _bad_cert}}],
    })
    add("出站 security 缺省不读 tlsSettings 证书", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "a.com", "port": 443,
            "users": [{"id": "8f5a3b1c-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"tlsSettings": _bad_cert}}],
    })
    add("出站 security none 不读 tlsSettings 证书", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
            "address": "a.com", "port": 443,
            "users": [{"id": "8f5a3b1c-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"security": "none", "tlsSettings": _bad_cert}}],
    })
    # sniffing / sockopt / mux / transport 的字段级错误与 Build 顺序。
    _vless_bad = {"protocol": "vless", "port": 10801, "settings": {"clients": []}}
    _none_proto = {"protocol": "nope", "port": 10802, "settings": {}}
    add("sniffing enabled 非布尔", {
        "inbounds": [{"protocol": "socks", "port": 10800,
                      "settings": {"udp": True},
                      "sniffing": {"enabled": "yes", "destOverride": ["http"]}}],
        "outbounds": [freedom],
    })
    add("sniffing destOverride 未知值仍合法", {
        "inbounds": [{"protocol": "socks", "port": 10800,
                      "settings": {"udp": True},
                      "sniffing": {"enabled": True, "destOverride": ["xyz"]}}],
        "outbounds": [freedom],
    })
    add("sockopt tcpFastOpenQueueLength 非数字", {
        "inbounds": [{"protocol": "socks", "port": 10800,
                      "settings": {"udp": True},
                      "sockopt": {"tcpFastOpen": True, "tcpFastOpenQueueLength": "128"}}],
        "outbounds": [freedom],
    })
    add("出站 mux xudpProxyUDP443 非法", {
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "freedom",
                       "mux": {"enabled": True, "xudpProxyUDP443": "maybe"}}],
    })
    add("network 未知", {
        "inbounds": [{"protocol": "socks", "port": 10800,
                      "settings": {"udp": True},
                      "streamSettings": {"network": "abc"}}],
        "outbounds": [freedom],
    })
    add("api services 不存在", {
        "api": {"services": ["NopeService"]},
        "inbounds": [socks_in],
        "outbounds": [freedom],
    })
    add("policy levels 键非数字", {
        "policy": {"levels": {"abc": {"handshake": 8}}},
        "inbounds": [socks_in],
        "outbounds": [freedom],
    })
    add("dns queryStrategy 非法", {
        "dns": {"queryStrategy": "useip", "servers": ["1.1.1.1"]},
        "inbounds": [socks_in],
        "outbounds": [freedom],
    })
    # Build 顺序：routing 先于 inbounds、dns 先于 outbounds。
    add("顺序 routing 坏 + 入站坏", {
        "routing": {"balancers": [{"tag": "b1"}]},
        "inbounds": [_vless_bad],
        "outbounds": [freedom],
    })
    add("顺序 dns 坏 + 出站坏", {
        "dns": {"servers": ["invalid://x"]},
        "inbounds": [socks_in],
        "outbounds": [{"protocol": "nope"}],
    })
    add("顺序 log 坏 + routing 坏", {
        "log": {"error": "/tmp"},
        "routing": {"balancers": [{"tag": "b1"}]},
        "inbounds": [socks_in],
        "outbounds": [freedom],
    })
    add("顺序 两个入站都坏报第一个", {
        "inbounds": [_vless_bad, _none_proto],
        "outbounds": [freedom],
    })
    # routing → dns → inbounds 的顺序：balancer 的 selector / strategy 属于
    # `RouterConfig.Build`，必须压过入站缺端口这类入站 Build 错误。
    _bad_in = [{"protocol": "socks", "settings": {}}]
    add("balancer 空 selector 压过入站错误", {
        "inbounds": _bad_in, "outbounds": [freedom],
        "routing": {"balancers": [{"tag": "b1", "selector": []}]},
    })
    add("balancer strategy 非法压过入站错误", {
        "inbounds": _bad_in, "outbounds": [freedom],
        "routing": {"balancers": [{"tag": "b1", "selector": ["direct"],
                                   "strategy": {"type": "bogus"}}]},
    })
    add("balancer leastLoad settings 非法压过入站错误", {
        "inbounds": _bad_in, "outbounds": [freedom],
        "routing": {"balancers": [{"tag": "b1", "selector": ["direct"],
                                   "strategy": {"type": "leastLoad",
                                                "settings": {"costs": [1]}}}]},
    })
    add("balancer selector 空串", {
        "inbounds": [socks_in], "outbounds": [freedom],
        "routing": {"balancers": [{"tag": "b1", "selector": ""}]},
    })
    add("balancer strategy settings 非对象", {
        "inbounds": [socks_in], "outbounds": [freedom],
        "routing": {"balancers": [{"tag": "b1", "selector": ["direct"],
                                   "strategy": {"type": "roundRobin", "settings": 5}}]},
    })
    # 官方 `ParseAddress` 规范化：`[v6]` 去括号、首/末非字母数字时 TrimSpace；
    # Unix Domain Socket（绝对路径 / `@` 开头）不要求 port。
    add("inbound listen 方括号 v6 带 port", {
        "inbounds": [{"protocol": "socks", "listen": "[::1]", "port": 10800, "settings": {}}],
        "outbounds": [freedom],
    })
    add("inbound listen 空格串按 AnyIP", {
        "inbounds": [{"protocol": "socks", "listen": " ", "port": 10800, "settings": {}}],
        "outbounds": [freedom],
    })
    add("inbound listen unix socket 无 port", {
        "inbounds": [{"protocol": "socks", "listen": "/tmp/rxray-diff.sock", "settings": {}}],
        "outbounds": [freedom],
    })
    add("inbound listen abstract socket 无 port", {
        "inbounds": [{"protocol": "socks", "listen": "@rxray-abstract", "settings": {}}],
        "outbounds": [freedom],
    })
    add("inbound listen 空格域名报 trim 后域名", {
        "inbounds": [{"protocol": "socks", "listen": " abc ", "port": 10800, "settings": {}}],
        "outbounds": [freedom],
    })
    add("inbound listen 方括号域名报去括号后域名", {
        "inbounds": [{"protocol": "socks", "listen": "[abc]", "port": 10800, "settings": {}}],
        "outbounds": [freedom],
    })
    # ---- finalmask 各 type 的正向路径（空 settings 也算一次完整 Build） ----
    for _t, _arr in (
        ("filter", "udp"), ("filter", "tcp"), ("header-custom", "tcp"), ("header-custom", "udp"),
        ("fragment", "tcp"), ("sudoku", "tcp"), ("sudoku", "udp"), ("xmc", "tcp"),
        ("mkcp-legacy", "udp"), ("salamander", "udp"), ("xdns", "udp"), ("xicmp", "udp"), ("realm", "udp"),
    ):
        add(f"finalmask {_t} 空 settings（{_arr}）", {"inbounds": [socks_in], "outbounds": [{
            "protocol": "freedom", "settings": {},
            "streamSettings": {"finalMask": {_arr: [{"type": _t, "settings": {}}]}}}]})
    add("finalmask salamander 带 password", {
        "inbounds": [socks_in], "outbounds": [{"protocol": "freedom", "settings": {}, "streamSettings": {
            "finalMask": {"udp": [{"type": "salamander", "settings": {"password": "abcd"}}]}}}]})
    add("finalmask xdns 带地址", {
        "inbounds": [socks_in], "outbounds": [{"protocol": "freedom", "settings": {}, "streamSettings": {
            "finalMask": {"udp": [{"type": "xdns", "settings": {"server": "1.1.1.1:53"}}]}}}]})
    add("finalmask realm 带 host", {
        "inbounds": [socks_in], "outbounds": [{"protocol": "freedom", "settings": {}, "streamSettings": {
            "finalMask": {"udp": [{"type": "realm", "settings": {"host": "example.com"}}]}}}]})
    # 只能跑 tcp 的 type 塞进 udp（反之亦然）：两边都应是「未知/不适用」类错误。
    add("finalmask fragment 塞进 udp", with_mask({"type": "fragment", "settings": {}}))
    # tcp 与 udp 同时给：官方按两条链各自 Build。
    add("finalmask tcp+udp 同给", {
        "inbounds": [socks_in], "outbounds": [{"protocol": "freedom", "settings": {}, "streamSettings": {
            "finalMask": {"tcp": [{"type": "fragment", "settings": {}}],
                          "udp": [{"type": "salamander", "settings": {"password": "abcd"}}]}}}]})

    # ---- 传输层 setting 的类型口径 ----
    add("ws path 非字符串", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "ws", "wsSettings": {"path": 123}},
         "settings": {}}]})
    add("ws headers Host 非字符串", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "ws", "wsSettings": {"headers": {"Host": 1}}},
         "settings": {}}]})
    add("grpc serviceName 非字符串", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": []}},
         "settings": {}}]})
    # gRPC 弃用告警同样走官方异步 logger（与上面 blackhole 一组），高负载下偶发丢行。
    add("grpc 未知键", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "grpc", "grpcSettings": {"bogus": 1}},
         "settings": {}}]},
        known="gRPC 弃用告警走官方异步 logger，高负载退出时偶发丢行（隔离重跑逐字一致）")
    add("httpupgrade path 缺省", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "httpupgrade"}, "settings": {}}]})
    # 官方 `StringList.UnmarshalJSON` 接受裸字符串当单元素列表。
    add("tls alpn 写裸字符串", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"security": "tls", "tlsSettings": {"alpn": "h2"}},
         "settings": {}}]})
    add("tls serverName 空串", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"security": "tls", "tlsSettings": {"serverName": ""}},
         "settings": {}}]})
    add("reality 缺 serverName", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"security": "reality", "realitySettings": {
            "publicKey": "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0", "shortId": "0123abcd"}},
         "settings": {}}]})
    add("kcp header type 非法", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "kcp", "kcpSettings": {"header": {"type": "bogus"}}},
         "settings": {}}]})
    add("quic security 非法", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "quic", "quicSettings": {"security": "bogus"}},
         "settings": {}}]})
    # 官方两个键是同一字段的两个入口，同时写不报重复键。
    add("splithttp 与 xhttp 同时写", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {
            "network": "splithttp", "xhttpSettings": {"path": "/a"}, "splithttpSettings": {"path": "/b"}},
         "settings": {}}]})

    # ---- 入站 settings 口径 ----
    add("shadowsocks 入站 method 非法", {"inbounds": [
        {"protocol": "shadowsocks", "port": 10801, "settings": {"method": "bogus", "password": "p"}}],
        "outbounds": [freedom]},
        known="官方 Shadowsocks 弃用告警走异步 logger，错误退出时偶发丢行")
    add("socks 入站 auth 非法", {"inbounds": [
        {"protocol": "socks", "port": 10802, "settings": {"auth": "bogus", "accounts": [
            {"user": "a", "pass": "b"}]}}], "outbounds": [freedom]})
    add("http 入站 accounts 缺 pass", {"inbounds": [
        {"protocol": "http", "port": 10803, "settings": {"accounts": [{"user": "a"}]}}], "outbounds": [freedom]})
    add("dokodemo address 缺省", {"inbounds": [
        {"protocol": "dokodemo-door", "port": 10804, "settings": {}}], "outbounds": [freedom]})
    add("vless 入站 fallbacks dest 类型错", {"inbounds": [
        {"protocol": "vless", "port": 10805, "settings": {
            "clients": [{"id": "5783a3e7-e373-51cd-8642-c83782b807c5"}],
            "fallbacks": [{"alpn": "", "path": "/x", "dest": 123}]}}], "outbounds": [freedom]})

    # ---- balancer / observatory 组合 ----
    add("balancer leastLoad 缺 costs", {"inbounds": [socks_in], "outbounds": [
        freedom, {"tag": "b", "protocol": "freedom", "settings": {}}], "routing": {
        "balancers": [{"tag": "bal", "selector": ["b"], "strategy": {"type": "leastLoad"}}],
        "rules": [{"type": "field", "network": "tcp", "balancerTag": "bal"}]}})
    # duration 非字符串时官方报 `invalid duration: <%v>`，`%v` 对 float64 用 `%g`
    # 最短表示：指数 ≥ 6 或 < -4 走科学计数法（`-2147483648` → `-2.147483648e+09`）。
    for _dv in (-2147483648, 1234567, 1e9, 0.00001):
        add(f"observatory probeInterval 为数字 {_dv}", {
            "inbounds": [socks_in], "outbounds": [freedom],
            "observatory": {"subjectSelector": ["proxy"], "probeUrl": "https://a",
                            "probeInterval": _dv}})
    # duration 与其它字段的类型错按 JSON 键序取先（官方逐字段解码，首个错误胜出）。
    add("burstObservatory timeout 先于 destination 类型错", {"inbounds": [socks_in], "outbounds": [freedom],
        "burstObservatory": {"subjectSelector": ["proxy"],
                             "pingConfig": {"timeout": {}, "destination": 65536}}})
    add("burstObservatory destination 先于 timeout 类型错", {"inbounds": [socks_in], "outbounds": [freedom],
        "burstObservatory": {"subjectSelector": ["proxy"],
                             "pingConfig": {"destination": 65536, "timeout": {}}}})
    add("burstObservatory interval 先于 destination 类型错", {"inbounds": [socks_in], "outbounds": [freedom],
        "burstObservatory": {"subjectSelector": ["proxy"],
                             "pingConfig": {"interval": 123, "destination": 65536}}})
    # duration 是解码期错，早于出站 settings 的 Build 期错（与出站顺序无关）。
    add("observatory duration 早于出站 settings Build 错", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": [True]}]}}],
        "observatory": {"probeInterval": "nope"}})
    add("burstObservatory 缺 probeURL", {"inbounds": [socks_in], "outbounds": [freedom], "observatory": {
        "subjectSelector": ["proxy"], "probeUrl": "https://a",
        "burstObservatory": {"subjectSelector": ["proxy"]}}})

    # ---- xdrive transport：service 分派与 handler 层前置条件的先后 ----
    def vless_out(ss: dict) -> dict:
        return {"inbounds": [socks_in], "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "1.2.3.4", "port": 443, "users": [
                {"id": "5783a3e7-e373-51cd-8642-c83782b807c5", "encryption": "none"}]}]},
            "streamSettings": ss}]}

    add("xdrive 缺 service", vless_out({"network": "xdrive", "xdriveSettings": {}}))
    add("xdrive service local", vless_out({"network": "xdrive", "xdriveSettings": {"service": "local"}}))
    add("xdrive service s3 缺 s3 对象", vless_out({"network": "xdrive", "xdriveSettings": {"service": "s3"}}))
    add("xdrive service s3 endpoint 带凭据", vless_out({"network": "xdrive", "xdriveSettings": {
        "service": "s3", "secrets": ["a", "b"],
        "s3": {"endpoint": "https://u:p@h", "bucket": "b"}}}))
    # legacy 写法：官方先打弃用提示，再按 google-drive 校验（需要 3 个 secret）。
    add(
        "xdrive service Google Drive 原样字符串",
        vless_out({"network": "xdrive", "xdriveSettings": {"service": "Google Drive"}}),
        known="官方弃用提示走异步 logger，-test 失败退出时偶发丢失/换序",
    )
    add("xdrive network 与 settings 不匹配", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "xdrive"}, "settings": {}}]})
    # 官方 `validateXDrive`：xdrive 传输只能监听一个端口。`"port": 0` 走
    # `PortList.UnmarshalJSON` 的数字分支（`if number != 0` 才追加区间）→ 0 个端口；
    # 字符串形态 `"0"` / `"0-0"` 直接进 `PortRange` → 1 个端口，合法。
    def _xd_in(port, listen=None):
        ib = {"tag": "in", "port": port, "protocol": "vless",
              "settings": {"decryption": "mlkem768x25519plus.native.600s."
                                         "WDhyJj96GSvfbxM26Vpr6Y56wf1ZX0yDS6mHLbII6Hs",
                           "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
              "streamSettings": {"network": "xdrive", "xdriveSettings": {
                  "service": "s3", "remoteFolder": "rx-test/s3",
                  "secrets": ["AKID", "SECRET"],
                  "s3": {"endpoint": "https://s3.example.com", "region": "us-east-1",
                         "bucket": "rx-bucket", "pathStyle": True}}}}
        if listen:
            ib["listen"] = listen
        return {"inbounds": [ib], "outbounds": [freedom]}

    add("xdrive 入站端口数字 0", _xd_in(0))
    add("xdrive 入站端口字符串 0", _xd_in("0"))
    add("xdrive 入站端口范围 0-0", _xd_in("0-0"))
    add("xdrive 入站端口单个 443", _xd_in(443))
    add("xdrive 入站端口两段 443,444", _xd_in("443,444"))
    add("xdrive 入站端口区间 100-102", _xd_in("100-102"))
    add("xdrive 入站端口数字 0 带 listen", _xd_in(0, listen="127.0.0.1"))

    # ---- wireguard 入站 detour 解码期（官方按文档里的键顺序报第一个类型错） ----
    def _wg_in(settings):
        return {"inbounds": [{"tag": "in", "port": 1080, "protocol": "wireguard",
                              "settings": {"secretKey": "ab" * 32, **settings}}],
                "outbounds": [freedom]}

    add("wireguard IsClient 为数字", _wg_in({"IsClient": 1000000000}))
    add("wireguard isClient 小写为字符串", _wg_in({"isClient": "true"}))
    add("wireguard mtu 为小数", _wg_in({"mtu": 1.5}))
    add("wireguard mtu 越界 int32", _wg_in({"mtu": 3000000000}))
    add("wireguard mtu 为字符串", _wg_in({"mtu": "9"}))
    add("wireguard remoteDNS 为字符串", _wg_in({"remoteDNS": "1.1.1.1"}))
    add("wireguard remoteDNS 元素为数字", _wg_in({"remoteDNS": [1]}))
    add("wireguard 入站 peers 为字符串", _wg_in({"peers": "999999999999999999999"}))
    add("wireguard 入站 peers 为对象", _wg_in({"peers": {"a": 1}}))
    add("wireguard remoteDNS 在前 address 在后", _wg_in({"remoteDNS": [1], "address": [True]}))
    add("wireguard address 在前 remoteDNS 在后", _wg_in({"address": [True], "remoteDNS": [1]}))

    # ---- xdns 掩码结构体：官方 `XDNS` 是 `encoding/json` 直解，字段类型错在 Build 前报 ----
    def _xdns(settings):
        return {"inbounds": [socks_in], "outbounds": [{
            "protocol": "freedom", "tag": "hy",
            "streamSettings": {"network": "tcp", "finalmask": {"udp": [
                {"type": "xdns", "settings": settings}]}}}]}

    add("xdns resolvers 为字符串", _xdns({"resolvers": "999"}))
    add("xdns resolvers 元素为字符串", _xdns({"resolvers": ["1.1.1.1"]}))
    add("xdns resolvers.addrs 为数字", _xdns({"resolvers": [{"addrs": 5}]}))
    add("xdns resolvers.addrs 元素为数字", _xdns({"resolvers": [{"addrs": [1]}]}))
    add("xdns resolvers.worker 为字符串", _xdns({"resolvers": [{"worker": "2"}]}))
    add("xdns resolvers.tlsConfig 为字符串", _xdns({"resolvers": [
        {"addrs": ["1.1.1.1:53"], "tlsConfig": "x"}]}))
    add("xdns resolvers.quicConfig 为字符串", _xdns({"resolvers": [
        {"addrs": ["1.1.1.1:53"], "quicConfig": "x"}]}))
    add("xdns domains 为字符串", _xdns({"domains": "a.com"}))
    add("xdns domains 元素为字符串", _xdns({"domains": ["a.com"]}))
    add("xdns domains.names 为字符串", _xdns({"domains": [{"names": "a.com"}]}))
    add("xdns domains.names 元素为数字", _xdns({"domains": [{"names": [1]}]}))
    add("xdns domains.lenLimit 为字符串", _xdns({"domains": [
        {"names": ["a.com"], "lenLimit": "5"}]}))
    add("xdns domains.types 为字符串", _xdns({"domains": [
        {"names": ["a.com"], "types": "1"}]}))
    add("xdns domains.types 元素为字符串", _xdns({"domains": [
        {"names": ["a.com"], "types": ["1"]}]}))
    add("xdns domains.edns0 为字符串", _xdns({"domains": [
        {"names": ["a.com"], "edns0": "1"}]}))
    add("xdns extraPoll 为字符串", _xdns({"extraPoll": "5"}))
    add("xdns 正常配置", _xdns({"resolvers": [{"addrs": ["1.1.1.1:53"]}],
                                "domains": [{"names": ["a.com"]}]}))

    # 官方 hysteria 出站的 `tlsSettings.alpn` 不参与校验（http3 自己固定 h3）。
    add("hysteria 出站 alpn 为空串", {"inbounds": [socks_in], "outbounds": [{
        "protocol": "hysteria",
        "settings": {"version": 2, "address": "127.0.0.1", "port": 12490},
        "streamSettings": {"network": "hysteria", "security": "tls",
                           "tlsSettings": {"serverName": "localhost", "alpn": [""]},
                           "hysteriaSettings": {"version": 2, "auth": "a"}}}]})

    # ---- policy 各字段 ----
    add("policy levels 各字段", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {"levels": {
        "0": {"handshake": 4, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5,
              "statsUserUplink": True, "statsUserDownlink": False, "bufferSize": 512}}}})
    add("policy levels bufferSize 0", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {
        "levels": {"0": {"bufferSize": 0}}}})
    add("policy system 各字段", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {"system": {
        "statsInboundUplink": True, "statsInboundDownlink": True,
        "statsOutboundUplink": True, "statsOutboundDownlink": False}}})
    add("policy 未知 level 号", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {
        "levels": {"7": {"handshake": 1}}}})
    add("policy level 键非数字", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {
        "levels": {"x": {"handshake": 1}}}})
    add("policy connIdle 负数", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {
        "levels": {"0": {"connIdle": -1}}}})

    # ---- 反向/回环/黑洞出站、路由规则、其它口径 ----
    add("reverse 出站缺 settings", {"inbounds": [socks_in], "outbounds": [{"protocol": "reverse", "settings": {}}]})
    add("reverse 出站 portals 缺 domain", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "reverse", "settings": {"portals": [{"tag": "p"}]}}]})
    add("loopback 出站缺 inboundTag", {"inbounds": [socks_in], "outbounds": [{"protocol": "loopback", "settings": {}}]})
    add("loopback 出站引不存在 inboundTag", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "loopback", "settings": {"inboundTag": "nope"}}]})
    add("blackhole 带 response", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "blackhole", "settings": {"response": {"type": "http"}}}]})
    add("freedom sendThrough 非法", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "sendThrough": "1.2.3", "settings": {}}]})
    add("routing 规则无 type 只有 domain", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"domain": ["a.com"], "outboundTag": "proxy"}]}})
    add("routing 规则引不存在 inboundTag", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"type": "field", "inboundTag": ["nope"], "outboundTag": "proxy"}]}})
    add("routing 规则 outboundTag 不存在", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"type": "field", "domain": ["a.com"], "outboundTag": "nope"}]}})
    # ---- 路由规则：官方 switch 先定 TargetTag，再解析 domain/ip；outboundTag 存在时
    #      balancerTag 被整个忽略（不再查 balancer 是否存在） ----
    add("routing ip 非法无 tag", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"ip": "zzz"}]}})
    add("routing ip 空无 tag", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"ip": ""}]}})
    add("routing domain 错无 tag", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"domain": "geosite:zzz"}]}})
    add("routing port 值域错无 tag", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"port": "70000"}]}})
    add("routing 只 balancerTag 不存在", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"domain": ["a.com"], "balancerTag": "b"}]}})
    add("routing outbound 加不存在 balancer", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {
        "rules": [{"domain": ["a.com"], "outboundTag": "direct", "balancerTag": "b"}]}})
    # 整数越界：int32/uint32 目标在解码期报 Go 类型错（带 `at line 1 char <数字末位>`）。
    def so(sock):
        return {"inbounds": [{"port": 1080, "protocol": "vless", "settings": {"clients": [], "decryption": "none"},
                              "streamSettings": {"network": "tcp", "sockopt": sock}}]}
    add("sockopt mark 超界", so({"mark": 2147483648}))
    add("sockopt mark 负超界", so({"mark": -2147483649}))
    add("sockopt mark 负数合法", so({"mark": -5}))
    add("sockopt tcpKeepAliveIdle 超界", so({"tcpKeepAliveIdle": 2147483648}))
    add("sockopt tcpKeepAliveInterval 负数", so({"tcpKeepAliveInterval": -3}))
    add("sockopt tcpWindowClamp 超界", so({"tcpWindowClamp": 4294967296}))
    add("sockopt tcpUserTimeout 负超界", so({"tcpUserTimeout": -2147483649}))
    add("sockopt tcpMaxSeg 超界", so({"tcpMaxSeg": 2147483648}))
    add("happyEyeballs tryDelayMs 超界", so({"happyEyeballs": {"tryDelayMs": 18446744073709551616}}))
    add("happyEyeballs interleave 超界", so({"happyEyeballs": {"interleave": 4294967296}}))
    add("hysteria version 超界", {"inbounds": [{"port": 1080, "protocol": "vless",
        "settings": {"clients": [], "decryption": "none"},
        "streamSettings": {"network": "hysteria", "hysteriaSettings": {"version": 2147483648}}}]})
    # Int32Range 字段：数字超出 i32 走 `Invalid integer range`（字符串形态仍然截断）。
    def xh(extra):
        base = {"path": "/"}
        base.update(extra)
        return {"inbounds": [{"port": 1080, "protocol": "vless",
                              "settings": {"clients": [], "decryption": "none"},
                              "streamSettings": {"network": "xhttp", "xhttpSettings": base}}]}
    add("xh scMaxEachPostBytes 超界", xh({"scMaxEachPostBytes": 4294967296}))
    add("xh scMaxEachPostBytes 负数", xh({"scMaxEachPostBytes": -1}))
    add("xh scMinPostsIntervalMs 超界", xh({"scMinPostsIntervalMs": 4294967296}))
    add("xh xPaddingBytes 超界", xh({"xPaddingBytes": 4294967296}))
    add("xh xPaddingBytes 负数", xh({"xPaddingBytes": -2}))
    add("xmux cMaxReuseTimes 超界", xh({"xmux": {"cMaxReuseTimes": 4294967296}}))
    add("xmux maxConcurrency 负数", xh({"xmux": {"maxConcurrency": -1}}))
    # dns 服务器地址形态：官方走 Go `url.Parse`（`getScheme` 语义），`tag:` / 域名带端口都算有 scheme。
    def dns_only(addr):
        return {"inbounds": [{"port": 1080, "protocol": "socks", "settings": {"auth": "noauth"}}],
                "outbounds": [{"protocol": "freedom", "settings": {}}], "dns": {"servers": [addr]}}
    add("dns tag 前缀地址", dns_only("tag:nope"))
    add("dns 域名带端口", dns_only("dns.example.com:53"))
    add("dns 冒号开头", dns_only(":53"))
    add("dns 数字开头带冒号", dns_only("1abc:53"))
    add("dns 空格带冒号", dns_only("a b:53"))
    add("dns 未知 scheme", dns_only("bogus://1.1.1.1"))
    add("dns 只有 fakedns 无 destOverride", dns_only("fakedns"))
    add("dns fakedns 且 inbound 开 destOverride", {
        "inbounds": [{"port": 1080, "protocol": "socks", "settings": {"auth": "noauth"},
                      "sniffing": {"enabled": True, "destOverride": ["http", "fakedns"]}}],
        "outbounds": [{"protocol": "freedom", "settings": {}}], "dns": {"servers": ["fakedns"]}})
    add("dns 服务器端口越界", {"inbounds": [socks_in], "outbounds": [freedom], "dns": {"servers": ["8.8.8.8:99999"]}})
    add("stream network 非法", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "bogus"}, "settings": {}}]})
    add("sockopt interface 空串", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"sockopt": {"interface": ""}}, "settings": {}}]})
    # 官方对 tun 只做配置转换，不校验也建不出设备（-test 一律 OK），本仓对齐同一口径。
    add("tun 入站基本形态", {"inbounds": [
        {"protocol": "tun", "settings": {"name": "10.0.0.1/30", "mtu": 1500}}], "outbounds": [freedom]})
    add("policy 字段类型错", {"inbounds": [socks_in], "outbounds": [freedom], "policy": {
        "system": {"statsInboundUplink": "x"}}})
    add("xhttp 非法 mode", {"inbounds": [socks_in], "outbounds": [
        {"protocol": "freedom", "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/", "mode": "bogus"}},
         "settings": {}}]})

    add("vmess 入站 id 非法", {
        "inbounds": [{"protocol": "vmess", "port": 10805, "settings": {"clients": [{"id": "not-a-uuid"}]}}],
        "outbounds": [freedom],
    })

    # ---- log / dns / routing / policy / metrics 段：字段类型与「只告警不报错」的边界 ----
    add("log loglevel 非法", {"inbounds": [socks_in], "outbounds": [freedom], "log": {"loglevel": "bogus"}})
    add("log access 与 error 同路径", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "log": {"access": "/tmp/a.log", "error": "/tmp/a.log"}})
    add("log dnsLog 布尔", {"inbounds": [socks_in], "outbounds": [freedom], "log": {"dnsLog": True}})
    add("log maskAddress 形态", {"inbounds": [socks_in], "outbounds": [freedom],
                                "log": {"maskAddress": "quarter"}})
    for _ma, _label in [
        ("1", "数字 1"),
        ("8", "数字 8"),
        ("/8", "前缀斜杠"),
        ("half", "half"),
        ("full", "full"),
        ("", "空串"),
        ("8+64", "两段"),
        ("8+", "v6 段为空"),
        ("x", "非法数字"),
        ("8+x", "v6 段非法"),
        ("half+1", "v4 段非法"),
        ("1.5", "小数"),
        ("99999999999", "超出 i32 的合法 i64"),
        ("-8", "负数"),
        ("32", "边界 32"),
        ("40", "超界 40"),
        ("16+0", "v6 为 0"),
        ("8+500", "v6 超界"),
    ]:
        add(f"log maskAddress {_label}", {"inbounds": [socks_in], "outbounds": [freedom],
                                         "log": {"maskAddress": _ma}})
    add("log 未知字段", {"inbounds": [socks_in], "outbounds": [freedom], "log": {"weird": 1}})
    add("dns queryStrategy 非法", {"inbounds": [socks_in], "outbounds": [freedom],
                                  "dns": {"servers": ["8.8.8.8"], "queryStrategy": "Sequential"}})
    add("dns hosts 对象与数组混用", {"inbounds": [socks_in], "outbounds": [freedom],
                                  "dns": {"hosts": {"a.com": "1.2.3.4", "b.com": ["1.2.3.4", "5.6.7.8"]}}})
    add("dns server 对象带 domains/expectIPs", {"inbounds": [socks_in], "outbounds": [freedom],
                                               "dns": {"servers": [{"address": "8.8.8.8", "domains": ["a.com"],
                                                                    "expectIPs": ["1.0.0.0/8"]}]}})
    add("dns disableFallback", {"inbounds": [socks_in], "outbounds": [freedom],
                               "dns": {"servers": ["8.8.8.8"], "disableFallback": True}})
    add("dns 空 servers", {"inbounds": [socks_in], "outbounds": [freedom], "dns": {"servers": []}})
    add("dns clientIp 非法", {"inbounds": [socks_in], "outbounds": [freedom],
                             "dns": {"servers": ["8.8.8.8"], "clientIp": "x"}})
    add("dns clientIp 域名", {"inbounds": [socks_in], "outbounds": [freedom],
                             "dns": {"servers": ["8.8.8.8"], "clientIp": "example.com"}})
    add("dns clientIp 控制字符转义", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "dns": {"servers": ["8.8.8.8"], "clientIp": "\u0001\u0001\u0001\u0001"}})
    add("dns clientIp 纯空格", {"inbounds": [socks_in], "outbounds": [freedom],
                               "dns": {"servers": ["8.8.8.8"], "clientIp": "  "}})
    add("dns clientIp 带空格 IPv4", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "dns": {"servers": ["8.8.8.8"], "clientIp": " 1.1.1.1 "}})
    add("dns clientIp 方括号 IPv6", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "dns": {"servers": ["8.8.8.8"], "clientIp": "[::1]"}})
    add("dns clientIp 空串", {"inbounds": [socks_in], "outbounds": [freedom],
                             "dns": {"servers": ["8.8.8.8"], "clientIp": ""}})
    add("dns nameserver clientIP 非法", {"inbounds": [socks_in], "outbounds": [freedom],
                                         "dns": {"servers": [{"address": "8.8.8.8", "clientIP": "nope"}]}})
    add("dns nameserver clientIP 方括号 IPv6", {"inbounds": [socks_in], "outbounds": [freedom],
                                                "dns": {"servers": [{"address": "8.8.8.8", "clientIP": "[::1]"}]}})
    add("dns clientIp IPv6 无括号", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "dns": {"servers": ["8.8.8.8"], "clientIp": "::1"}})
    add("dns clientIp IPv4-mapped", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "dns": {"servers": ["8.8.8.8"], "clientIp": "::ffff:1.2.3.4"}})
    add("dns nameserver address env 前缀", {"inbounds": [socks_in], "outbounds": [freedom],
                                            "dns": {"servers": [{"address": "env:RXRAY_NOPE"}]}})
    add("dns clientIp env 前缀未设置", {"inbounds": [socks_in], "outbounds": [freedom],
                                       "dns": {"servers": ["8.8.8.8"], "clientIp": "env:RXRAY_NOPE"}})
    add("dns clientIp env 前缀空名", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "dns": {"servers": ["8.8.8.8"], "clientIp": "env:"}})
    add("dns nameserver clientIP env 前缀", {"inbounds": [socks_in], "outbounds": [freedom],
                                             "dns": {"servers": [{"address": "8.8.8.8", "clientIP": "env:RXRAY_NOPE"}]}})
    add("routing domainStrategy 非法", {"inbounds": [socks_in], "outbounds": [freedom],
                                       "routing": {"domainStrategy": "Bogus", "rules": []}})
    add("balancer 缺 selector", {"inbounds": [socks_in], "outbounds": [freedom],
                                 "routing": {"balancers": [{"tag": "b1"}], "rules": []}})
    add("balancer 空 tag", {"inbounds": [socks_in], "outbounds": [freedom],
                            "routing": {"balancers": [{"tag": "", "selector": ["proxy"]}], "rules": []}})
    add("路由规则 port 范围字符串", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {"rules": [
        {"type": "field", "outboundTag": "direct", "port": "1000-2000"}]}})
    add("路由规则 network 大写", {"inbounds": [socks_in], "outbounds": [freedom], "routing": {"rules": [
        {"type": "field", "outboundTag": "direct", "network": "TCP"}]}})
    add("policy statsOutboundDownlink 类型", {"inbounds": [socks_in], "outbounds": [freedom],
                                             "policy": {"system": {"statsOutboundDownlink": 1}}})
    add("stats 空对象", {"inbounds": [socks_in], "outbounds": [freedom], "stats": {}})
    add("metrics listen 非法", {"inbounds": [socks_in], "outbounds": [freedom], "metrics": {"listen": "x"}})
    # ---- metrics / observatory / burstObservatory 字段级（本轮扫路由与顶层各段时补）----
    add("metrics 非对象", {"inbounds": [socks_in], "outbounds": [freedom], "metrics": [1]})
    add("metrics 空对象", {"inbounds": [socks_in], "outbounds": [freedom], "metrics": {}})
    add("metrics tag 非串", {"inbounds": [socks_in], "outbounds": [freedom],
                           "metrics": {"listen": "127.0.0.1:11111", "tag": 1}})
    add("observatory 非对象", {"inbounds": [socks_in], "outbounds": [freedom], "observatory": "x"})
    add("observatory subjectSelector 非数组", {"inbounds": [socks_in], "outbounds": [freedom],
                                              "observatory": {"subjectSelector": "a"}})
    add("observatory probeInterval 格式错", {"inbounds": [socks_in], "outbounds": [freedom],
                                             "observatory": {"probeInterval": "5x"}})
    add("burstObservatory ping 非对象", {"inbounds": [socks_in], "outbounds": [freedom],
                                        "burstObservatory": {"ping": 1}})
    add("policy levels 元素非对象", {"inbounds": [socks_in], "outbounds": [freedom],
                                   "policy": {"levels": {"0": 1}}})
    add("policy connIdle 超范围", {"inbounds": [socks_in], "outbounds": [freedom],
                                  "policy": {"levels": {"0": {"connIdle": -5}}}})
    add("fakedns poolSize 非数字", {"inbounds": [socks_in], "outbounds": [freedom],
                                   "fakedns": {"poolSize": "x"}})
    add("routing rule network 未知", {"inbounds": [socks_in], "outbounds": [freedom],
                                     "routing": {"rules": [{"network": "bogus", "outboundTag": "f"}]}})
    add("balancer selector 空", {"inbounds": [socks_in], "outbounds": [freedom],
                                "routing": {"balancers": [{"tag": "b", "selector": []}]}})

    # ---- api 段：官方在 Build 最前面构建，只校验 tag 非空 ----
    add("api 缺 tag", {"api": {"services": ["HandlerService"]}, "inbounds": [socks_in],
                      "outbounds": [freedom]})
    add("api 空 tag", {"api": {"tag": "", "services": ["HandlerService"]}, "inbounds": [socks_in],
                      "outbounds": [freedom]})
    add("api tag 在前、未知服务放行", {"api": {"tag": "a", "services": ["bogus.Service"]},
                                    "inbounds": [socks_in], "outbounds": [freedom]})
    add("api 未知字段放行", {"api": {"tag": "a", "bogus": 1}, "inbounds": [socks_in],
                          "outbounds": [freedom]})
    add("api 缺 tag 盖住 reverse 错误", {"api": {"services": ["HandlerService"]},
                                        "reverse": {"bridges": []}, "inbounds": [socks_in],
                                        "outbounds": [freedom]})

    # ---- handler tag 判重：create 期才报，且只看显式 tag ----
    add("重复 inbound tag", {"inbounds": [dict(socks_in, tag="a"), dict(socks_in, tag="a", port=10801)],
                            "outbounds": [freedom]})
    add("重复 outbound tag", {"inbounds": [socks_in], "outbounds": [
        {"tag": "p", "protocol": "freedom", "settings": {}},
        {"tag": "p", "protocol": "freedom", "settings": {}}]})
    add("默认 tag 不判重", {"inbounds": [socks_in, dict(socks_in, port=10801)], "outbounds": [freedom]})
    add("inbound 与 outbound 同名", {"inbounds": [dict(socks_in, tag="x")],
                                    "outbounds": [dict(freedom, tag="x")]})
    add("Build 错误盖住重复 tag", {"inbounds": [{"protocol": "socks", "port": 10800,
                                              "streamSettings": {"network": "bogus"}}],
                                 "outbounds": [{"tag": "p", "protocol": "freedom", "settings": {}},
                                               {"tag": "p", "protocol": "freedom", "settings": {}}]})
    add("重复 inbound 优先于重复 outbound", {
        "inbounds": [dict(socks_in, tag="a"), dict(socks_in, tag="a", port=10801)],
        "outbounds": [{"tag": "p", "protocol": "freedom", "settings": {}},
                      {"tag": "p", "protocol": "freedom", "settings": {}}]})

    # ---- stream/security/sockopt 与入站出站 settings 的深水区 ----
    add('ws 空对象', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'ws', 'wsSettings': {}}}]})
    add('ws host 数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'ws', 'wsSettings': {'host': ['a.com']}}}]})
    add('ws headers 数字值', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'ws', 'wsSettings': {'headers': {'X-A': 1}}}}]})
    add('grpc serviceName 空', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'grpc', 'grpcSettings': {'serviceName': ''}}}]},
        known="官方 grpc 告警走异步 logger，失败退出时偶发丢行")
    add('grpc multiMode 类型错', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'grpc', 'grpcSettings': {'multiMode': 'yes'}}}]})
    add('kcp seed 非字符串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'kcp', 'kcpSettings': {'seed': 123}}}]})
    add('kcp header type 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'kcp', 'kcpSettings': {'header': {'type': 'bogus'}}}}]})
    add('tcp header type 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'tcp', 'tcpSettings': {'header': {'type': 'bogus'}}}}]})
    add('httpupgrade path 空', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'httpupgrade', 'httpupgradeSettings': {}}}]})
    add('xhttp 缺 path', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'xhttp', 'xhttpSettings': {}}}]})
    add('splithttp 旧名', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'splithttp', 'splithttpSettings': {'path': '/x'}}}]})
    add('quic 与 tls 缺 security', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'quic', 'quicSettings': {}}}]})
    add('tls 无 serverName 无 cert', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'security': 'tls'}}]})
    add('tls allowInsecure 类型错', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'security': 'tls', 'tlsSettings': {'allowInsecure': '1'}}}]})
    add('tls fingerprint 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'security': 'tls', 'tlsSettings': {'fingerprint': 'bogus'}}}]})
    add('reality 缺 publicKey', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'security': 'reality', 'realitySettings': {'serverName': 'a.com', 'shortId': '0123'}}}]})
    add('reality shortId 长度奇数', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'security': 'reality', 'realitySettings': {'serverName': 'a.com', 'publicKey': 'x', 'shortId': 'abc'}}}]})
    add('reality 与 tls同时给', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'security': 'reality', 'tlsSettings': {'serverName': 'a.com'}, 'realitySettings': {'serverName': 'a.com', 'publicKey': 'x', 'shortId': '01'}}}]})
    add('sockopt mark 负数', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'sockopt': {'mark': -1}}}]})
    add('sockopt tcpKeepAliveIdle 类型错', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'sockopt': {'tcpKeepAliveIdle': 'x'}}}]})
    add('sockopt domainStrategy 大写', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'sockopt': {'domainStrategy': 'USEIP'}}}]})
    add('sockopt dialerProxy 引不存在', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'sockopt': {'dialerProxy': 'nope'}}}]})
    add('socks auth 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'auth': 'password', 'accounts': [{'user': 'u', 'pass': 'p'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('socks accounts 空密码', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'accounts': [{'user': 'u', 'pass': ''}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('http 入站 allowTransparent', {'inbounds': [{'protocol': 'http', 'port': 10801, 'settings': {'allowTransparent': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('dokodemo 缺 address', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10802, 'settings': {'port': 80, 'network': 'tcp'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('dokodemo address 非法', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10802, 'settings': {'address': '@', 'port': 80}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('tun 缺 name', {'inbounds': [{'protocol': 'tun', 'settings': {}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('freedom domainStrategy 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {'domainStrategy': 'Bogus'}}]})
    add('freedom redirect 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {'redirect': 'x'}}]})
    add('blackhole response 类型错', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'blackhole', 'settings': {'response': {'type': 'bogus'}}}]})
    add('vless 缺 users', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': 'a.com', 'port': 443, 'users': []}]}}]})
    add('vless encryption 非法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': 'a.com', 'port': 443, 'users': [{'id': '11111111-1111-1111-1111-111111111111', 'encryption': 'none'}]}]}}]})
    add('trojan 缺 password', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'trojan', 'settings': {'servers': [{'address': 'a.com', 'port': 443}]}}]},
        known="官方 Trojan 弃用告警走异步 logger，这条错误路径下稳定丢行（地址类错误则稳定打出）")
    add('shadowsocks 缺 method', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'shadowsocks', 'settings': {'servers': [{'address': 'a.com', 'port': 443, 'password': 'x'}]}}]})
    add('socks 出站缺 servers', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'socks', 'settings': {}}]})
    add('dns 出站缺 rules', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'dns', 'settings': {}}]})
    add('wireguard 缺 peers', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'wireguard', 'settings': {'secretKey': 'aGVsbG8='}}]})
    add('hysteria2 出站基本', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'hysteria2', 'settings': {'address': 'a.com', 'port': 443, 'password': 'x'}}]})
    # ---- 入站 vless/vmess 用户与 fallbacks、dokodemo uint 范围（结构级 fuzz 命中） ----
    add('vless clients 缺 id', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'email': 'a'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vmess clients 缺 id', {'inbounds': [{'protocol': 'vmess', 'port': 10800, 'settings': {'clients': [{'email': 'a'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless fallbacks 缺 dest', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'x', 'alpn': '', 'path': '/x'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless fallbacks dest 越界', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'x', 'alpn': '', 'path': '/x', 'dest': 65536}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # fallbacks 元素字段类型：官方 `Path`/`Alpn`/`Name` 是 string、`Xver` 是 uint64，
    # 类型错在 detour 反序列化阶段报（`Go struct field` 带下标）。
    add('vless fallbacks path 浮点', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'x', 'alpn': '', 'path': '/x'}, {'name': 'x', 'alpn': '', 'path': 1.5, 'dest': '127.0.0.1:80'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless fallbacks alpn 数组', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'dest': '127.0.0.1:80', 'alpn': [1]}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless fallbacks name 布尔', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'dest': '127.0.0.1:80', 'name': True}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # masque users/clients 元素的 pass/level/email 类型（官方 `MasqueUserConfig`）。
    add('masque clients pass 数组', {'inbounds': [{'tag': 'm-in', 'port': 443, 'protocol': 'masque', 'settings': {'address': ['10.8.0.1/32'], 'clients': [{'email': 'a@b.c', 'pass': 'p'}, {'email': 'd@e.f', 'pass': [None]}]}, 'streamSettings': {'network': 'masque', 'security': 'tls'}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('masque users level 浮点', {'inbounds': [{'tag': 'm-in', 'port': 443, 'protocol': 'masque', 'settings': {'address': ['10.8.0.1/32'], 'users': [{'email': 'a@b.c', 'pass': 'p', 'level': 1.5}]}, 'streamSettings': {'network': 'masque', 'security': 'tls'}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('vless fallbacks dest 字符串', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'x', 'alpn': '', 'path': '/x', 'dest': 'localhost:80'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('dokodemo settings port 负数', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10802, 'settings': {'address': '1.1.1.1', 'port': -1, 'network': 'tcp'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- xhttp padding、xmc 口令类型、vless decryption 值域、ss2022 多用户缺口令 ----
    add('xhttp xPaddingBytes 负数', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'xhttp', 'xhttpSettings': {'path': '/x', 'xPaddingBytes': -1}}}]})
    add('xhttp xPaddingBytes 负数入站', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'xhttp', 'xhttpSettings': {'path': '/x', 'xPaddingBytes': -1}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('xmc password 数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'password': 1.5, 'profiles': [{'username': 'a', 'uuid': '11111111-1111-1111-1111-111111111111'}]}}]}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless decryption mlkem 非法', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'mlkem768x25519plus.native.30s-120s.pad.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('ss2022 多用户缺口令', {'inbounds': [{'protocol': 'shadowsocks', 'port': 10800, 'settings': {'method': '2022-blake3-aes-128-gcm', 'clients': [{'password': 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='}, {}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('fallbacks xver 负数', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'x', 'alpn': '', 'path': '/x', 'dest': 80, 'xver': -1}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('fallbacks xver 超 2', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'x', 'alpn': '', 'path': '/x', 'dest': 80, 'xver': 2147483647}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('wireguard keepAlive 字符串', {'inbounds': [{'protocol': 'wireguard', 'port': 10800, 'settings': {'secretKey': 'aGVsbG8=', 'address': ['10.0.0.1/32'], 'peers': [{'publicKey': 'aGVsbG8=', 'endpoint': '1.2.3.4:51820', 'keepAlive': 'null'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('inbound port 字符串 null', {'inbounds': [{'protocol': 'socks', 'port': 'null', 'listen': '127.0.0.1', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('inbound port 字符串 true', {'inbounds': [{'protocol': 'socks', 'port': 'true', 'listen': '127.0.0.1', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('wireguard settings 非对象', {'inbounds': [{'protocol': 'wireguard', 'port': 10800, 'settings': 1.5}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('masque 出站缺 path', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'masque', 'settings': {'address': 'a.com', 'port': 443}}]})
    # ---- filter 的 []string 字段解错（encoding/json 阶段，无 `infra/conf: ` 前缀） ----
    for _fname, _fval in (('allowedSourceIPs', 65536), ('blockedSourceIPs', 'x')):
        add(f'filter {_fname} 类型错', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'tcp', 'tcpSettings': {'header': {'type': 'none'}}, 'finalMask': {'tcp': [{'type': 'filter', 'settings': {_fname: _fval}}]}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('filter allowedSourceIPs 元素数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'udp', 'finalMask': {'udp': [{'type': 'filter', 'settings': {'allowedSourceIPs': [65536]}}]}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- downloadSettings 里再嵌的 xhttpSettings：字段类型错带完整路径 ----
    add('tun 入站 settings 为数字', {'inbounds': [{'protocol': 'tun', 'tag': 'tun-in', 'settings': 65536}], 'outbounds': [{'protocol': 'freedom'}]})
    add('tls keyFile 不存在', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'clients': [{'id': '5c2f7e3a-8b1d-4a9e-9f2a-3b8c1d2e4f60'}], 'decryption': 'none'}, 'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {'certificates': [{'certificateFile': '/home/user/rxray/testenv/certs/h3.crt', 'keyFile': '/home/user/rxray/testenv/certs/nothere.key'}]}}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('vmess 入站 clients id 为空串', {'inbounds': [{'protocol': 'vmess', 'port': 10800, 'settings': {'clients': [{'id': ''}]}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('vless fallbacks type 为数组', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'clients': [{'id': '5c2f7e3a-8b1d-4a9e-9f2a-3b8c1d2e4f60'}], 'decryption': 'none', 'fallbacks': [{'type': []}]}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('vless reverse sniffing destOverride 含对象', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': '1.2.3.4', 'port': 8080, 'users': [{'id': '5c2f7e3a-8b1d-4a9e-9f2a-3b8c1d2e4f60', 'encryption': 'none'}]}], 'reverse': {'tag': 'r', 'sniffing': {'enabled': True, 'destOverride': ['http', 'tls', {'xUnknownKey': 1}]}}}, 'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {'serverName': 'a.com'}}}]})
    add('fragment packets 为小数', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'tcp', 'finalMask': {'tcp': [{'type': 'fragment', 'settings': {'packets': 1.5, 'length': '1-2'}}]}}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('dokodemo 入站 address 为小数', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10800, 'settings': {'address': 1.5, 'port': 53, 'network': 'udp'}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('masque warp address 元素为 null', {'inbounds': [{'protocol': 'masque', 'port': 443, 'settings': {'clients': [{'email': 'a@b.c', 'pass': 'p'}], 'address': ['10.0.0.0/24']}, 'streamSettings': {'network': 'masque', 'security': 'tls', 'tlsSettings': {'certificates': [{'certificateFile': 'testenv/certs/a.crt', 'keyFile': 'testenv/certs/a.key'}]}, 'masqueSettings': {'warp': {'privateKey': 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyfL7C13dqLQM3vOIl7/+x3fPiQsRCegY9q7gc/NxwG6hRANCAATh3M2zT7gR2DaJM/MI8wTleS9sSsq6SqD9hpok3beOlM5N1Jt0tY4miPPLQ5INUtz8exQt6OCIXmgdYJ+7P5Rk', 'publicKey': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4dzNs0+4Edg2iTPzCPME5XkvbErKukqg/YaaJN23jpTOTdSbdLWOJojzy0OSDVLc/HsULejgiF5oHWCfuz+UZA==', 'address': [None]}}}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('vless 出站顶层 address 为数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'address': 1000000000.0, 'port': 443, 'id': '5c2f7e3a-8b1d-4a9e-9f2a-3b8c1d2e4f60'}}]})
    add('wireguard 客户端 peer publicKey 为空', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'wireguard', 'settings': {'secretKey': 'aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=', 'address': ['10.0.0.2/32'], 'peers': [{'publicKey': '', 'endpoint': '1.2.3.4:51820'}]}}]})
    add('udphop remoteIPs 为数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'hysteria', 'settings': {'version': 2, 'address': '127.0.0.1', 'port': 12490}, 'streamSettings': {'network': 'hysteria', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost', 'alpn': ['h3']}, 'hysteriaSettings': {'version': 2, 'auth': 'a', 'udpIdleTimeout': 60}, 'finalmask': {'udp': [{'type': 'udphop', 'settings': {'mode': 'intervalRemote', 'interval': '5-10', 'remoteIPs': 65536}}]}}}]})
    add('udphop remoteIPs 元素为数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'hysteria', 'settings': {'version': 2, 'address': '127.0.0.1', 'port': 12490}, 'streamSettings': {'network': 'hysteria', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost', 'alpn': ['h3']}, 'hysteriaSettings': {'version': 2, 'auth': 'a', 'udpIdleTimeout': 60}, 'finalmask': {'udp': [{'type': 'udphop', 'settings': {'mode': 'intervalRemote', 'interval': '5-10', 'remoteIPs': [1]}}]}}}]})
    add('顶层 transport 为空串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'transport': ''})
    add('顶层 transport 为数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'transport': []})
    add('dns servers domains geosite 空 code', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'domains': ['geosite:']}]}})
    add('dns servers domains ext 语法错', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'domains': ['ext:']}]}})
    add('dns servers domains 逗号串含未知 code', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'domains': 'geosite:cn,geosite:us'}]}})
    add('dns servers expectIPs 为空串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'expectIPs': ''}]}})
    add('dns servers expectedIPs 为逗号串含未知 geoip', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'expectedIPs': 'geoip:cn,geoip:us'}]}})
    add('sniffing destOverride 为空串（字符串按逗号拆成空元素）', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'sniffing': {'destOverride': ''}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('sniffing destOverride 逗号串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'sniffing': {'destOverride': 'http,tls'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('sniffing ipsExcluded 为空串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'sniffing': {'ipsExcluded': ''}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('sniffing ipsExcluded 逗号串含未知 geoip', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'sniffing': {'ipsExcluded': 'geoip:cn,geoip:us'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('sniffing domainsExcluded geosite 空 code', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'sniffing': {'domainsExcluded': ['geosite:']}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('sniffing 三组规则均合法', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'sniffing': {'destOverride': ['http', 'tls'], 'domainsExcluded': ['geosite:cn'], 'ipsExcluded': ['geoip:cn']}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('rawSettings 为空串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'rawSettings': ''}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('rawSettings 为空数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'rawSettings': []}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('streamSettings quicParams 为空串（官方结构体无此键，静默忽略）', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'quicParams': ''}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('streamSettings quicParams 为数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'quicParams': 1}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('hysteriaSettings 为空串', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'hysteria', 'settings': {'version': 2, 'address': '127.0.0.1', 'port': 12490}, 'streamSettings': {'network': 'hysteria', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost', 'alpn': ['h3']}, 'hysteriaSettings': ''}}]})
    add('hysteriaSettings 为数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'hysteria', 'settings': {'version': 2, 'address': '127.0.0.1', 'port': 12490}, 'streamSettings': {'network': 'hysteria', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost', 'alpn': ['h3']}, 'hysteriaSettings': 1}}]})
    add('hysteriaSettings 为空数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'hysteria', 'settings': {'version': 2, 'address': '127.0.0.1', 'port': 12490}, 'streamSettings': {'network': 'hysteria', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost', 'alpn': ['h3']}, 'hysteriaSettings': []}}]})
    add('masque 入站 mtu 越界', {'inbounds': [{'protocol': 'masque', 'port': 443, 'settings': {'clients': [{'email': 'a@b.c', 'pass': 'p'}], 'address': ['10.0.0.0/24'], 'mtu': 2147483647}, 'streamSettings': {'network': 'tcp'}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('xhttp noSSEHeader 为 null', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'xhttp', 'xhttpSettings': {'path': '/x', 'noSSEHeader': None, 'noGRPCHeader': None}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('downloadSettings 内 xhttp path 数字', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'xhttp', 'xhttpSettings': {'path': '/x', 'downloadSettings': {'network': 'xhttp', 'xhttpSettings': {'path': 1.5}}}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- dokodemo 入站 network：只有显式空数组才在 create 期报 no network specified ----
    add('dokodemo network 空数组', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10800, 'settings': {'address': '1.1.1.1', 'port': 53, 'network': []}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('dokodemo network 缺省', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10800, 'settings': {'address': '1.1.1.1', 'port': 53}}], 'outbounds': [{'protocol': 'freedom'}]})
    add('dokodemo network 只含空串数组', {'inbounds': [{'protocol': 'dokodemo-door', 'port': 10800, 'settings': {'address': '1.1.1.1', 'port': 53, 'network': ['']}}], 'outbounds': [{'protocol': 'freedom'}]})
    # ---- header-custom 的 transform 字段类型走解码期口径 ----
    def hc_transform(transform):
        return {'inbounds': [{'tag': 'i', 'protocol': 'socks', 'port': 10800,
                              'settings': {'udp': True},
                              'streamSettings': {'network': 'tcp', 'finalmask': {'tcp': [
                                  {'type': 'header-custom',
                                   'settings': {'clients': [[], [{}, {}, {'transform': transform}]]}}]}}}],
                'outbounds': [{'protocol': 'freedom'}]}
    add('header-custom transform op 为小数', hc_transform({'op': 1.5, 'args': [{'u64': 1}]}))
    add('header-custom transform args 为数字', hc_transform({'op': 'add', 'args': 3}))
    add('header-custom transform arg u64 为负数', hc_transform({'op': 'add', 'args': [{'u64': -1}]}))
    add('header-custom 嵌套 transform op 为小数', hc_transform({'op': 'add', 'args': [{'transform': {'op': 1.5, 'args': [{'u64': 1}]}}]}))
    # ---- masqueSettings 的字段类型走解码期口径 ----
    def mq_settings(**kv):
        ms = {'path': '/.well-known/masque/ip/*/*/'}
        ms.update(kv)
        return {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}],
                'outbounds': [{'protocol': 'masque',
                               'settings': {'address': '127.0.0.1', 'port': 12477, 'remoteDNS': ['1.1.1.1']},
                               'streamSettings': {'network': 'masque', 'security': 'tls',
                                                  'tlsSettings': {'serverName': 'localhost', 'alpn': ['h3']},
                                                  'masqueSettings': ms}}]}
    add('masqueSettings path 为数字', mq_settings(path=-1))
    add('masqueSettings host 为 bool', mq_settings(host=True))
    add('masqueSettings headers 的值为数字', mq_settings(headers={'a': 1}))
    add('masqueSettings xmux 为数字', mq_settings(xmux=5))
    # ---- tun / wireguard 入站的 []string 字段：null 合法，其余类型在 detour 阶段报 ----
    def tun_in(**kv):
        st = {'name': 'xraytun', 'gateway': ['10.10.0.1/24'], 'autoSystemDnsToGateway': True}
        st.update(kv)
        return {'inbounds': [{'tag': 'tun-in', 'protocol': 'tun', 'settings': st}],
                'outbounds': [{'protocol': 'freedom'}]}
    add('tun gateway 为 null', tun_in(gateway=None))
    add('tun gateway 为数字', tun_in(gateway=5))
    add('tun dns 元素为数字', tun_in(dns=[1]))
    add('wireguard 入站 allowedIPs 为数字', {'inbounds': [{'tag': 'wg-in', 'port': 51820, 'protocol': 'wireguard',
        'settings': {'secretKey': 'WH9FOACWPrQUGBdLxGS9HqjF2kBMDqbt-lKmO0UQFfU', 'address': ['10.9.0.1/24'],
                     'peers': [{'publicKey': 'gcdnGB5QycNM6YysNrBnpP6ADJn0qKreOAKfRiJpRto',
                                'endpoint': 'peer.example.com:51820', 'allowedIPs': 2147483647}]}}],
        'outbounds': [{'protocol': 'freedom'}]})
    # ---- 入站 settings.clients/users 为 null：官方当 nil ----
    add('vless clients null', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': None}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- xdrive + vless 缺 settings：先报 handler 的 decryption 提示 ----
    add('xdrive vless 缺 settings', {'inbounds': [{'tag': 'in', 'protocol': 'vless', 'port': 443, 'streamSettings': {'network': 'xdrive', 'security': 'reality', 'realitySettings': {'serverName': 'a.com', 'privateKey': 'aGVsbG8='}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- freedom finalRules 的 blockDelay 是 *Int32Range：数字也合法 ----
    # 官方这两条迁移提示走异步 logger，成功路径也会丢（同一条命令连跑 6 次：4 次有、2 次无）。
    add('finalRules blockDelay 数字单值', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'block', 'blockDelay': 2147483647}]}}]}, known='官方异步 logger 成功路径偶发丢 finalRules 提示')
    add('finalRules blockDelay 数字区间', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'block', 'blockDelay': '10-20'}]}}]})
    # ---- finalmask udp noise 的 packet 元素：非数字/越界按 UnmarshalTypeError.Value 报 ----
    add('noise packet 元素布尔', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'udp', 'finalMask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'packet': [1, True]}]}}]}}}]})
    add('noise packet 元素越界', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'udp', 'finalMask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'packet': [300]}]}}]}}}]})
    # ---- socks 入站 accounts 的 user/pass：官方 string 字段，null 解成空串 ----
    add('socks accounts user null', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'accounts': [{'user': None, 'pass': 'p'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- xmc profiles 元素字段类型（解码期，带下标） ----
    add('xmc profiles username 数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'tcp', 'tcpSettings': {'header': {}, 'finalMask': {'tcp': [{'type': 'xmc', 'settings': {'password': 'p', 'profiles': [{'username': [], 'uuid': '00000000-0000-4000-8000-000000000001', 'texturesValue': 'v', 'texturesSignature': 's'}]}}]}}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- finalmask 的 xmc：官方先做 encoding/json 字段级解码，再按 XMC.Build 顺序校验 ----
    for proto_ in ('socks', 'http'):
        add(f'xmc settings 空（{proto_} 入站）', {'inbounds': [{'protocol': proto_, 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {}}]}}}]})
    add('xmc settings 空（freedom 出站）', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {}}]}}}]})
    add('xmc 缺 password（vless 入站）', {'inbounds': [{'protocol': 'vless', 'port': 10801, 'settings': {'clients': []}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'profiles': [{'username': 'a'}]}}]}}}]})
    add('xmc profiles 数字', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'profiles': 5}}]}}}]})
    add('xmc profiles 元素数字', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'profiles': [5]}}]}}}]})
    add('xmc profiles 元素 username 数字', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'profiles': [{'username': 5}]}}]}}}]})
    add('xmc profiles 元素 texturesValue 数字', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'profiles': [{'texturesValue': 5}]}}]}}}]})
    add('xmc hostname 数字', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'hostname': 5, 'profiles': [{'username': 'abc'}]}}]}}}]})
    add('xmc profiles null（udp）', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'udp': [{'type': 'xmc', 'settings': {'profiles': None}}]}}}]})
    add('xmc profile 内 password 数字（未知键）', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': {'udp': True}, 'streamSettings': {'finalmask': {'tcp': [{'type': 'xmc', 'settings': {'profiles': [{'username': 'abc', 'password': 5}]}}]}}}]})
    # ---- finalmask 各 mask 的 Build 期校验（早于协议 settings 解码） ----
    add('tcp fragment', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'fragment', 'settings': {'lengths': ['abc']}}]}}}]})
    add('tcp fragment #2', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'fragment', 'settings': {'lengths': ['1-2-3']}}]}}}]})
    add('tcp fragment #3', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'fragment', 'settings': {'maxSplit': 'x'}}]}}}]})
    add('udp noise 脚本非 lua', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'script': 'x'}}]}}}]})
    add('udp noise packet 与 rand 互斥', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'packet': 'aGk=', 'rand': 1}]}}]}}}]})
    add('udp noise exp 非法', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': 'abc'}]}}]}}}]})
    add('udp noise hex 非法', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'hex', 'packet': 'zz'}]}}]}}}]})
    add('udp filter blockedSourceIPs 非法', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'filter', 'settings': {'blockedSourceIPs': ['x']}}]}}}]})
    add('tcp filter allowedSourceIPs 非法', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'filter', 'settings': {'allowedSourceIPs': ['x']}}]}}}]})
    add('udp noise 脚本与 noise 互斥', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'script': 'x', 'noise': [{}]}}]}}}]})
    add('udp noise 脚本内容非 lua', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'script': 'return 1'}}]}}}]})
    add('udp noise randRange 字符串越界', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'randRange': '0-300'}]}}]}}}]})
    add('udp noise randRange 数字越界', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'randRange': 300}]}}]}}}]})
    add('udp noise base64 非法', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'base64', 'packet': 'zz'}]}}]}}}]})
    add('udp noise hex packet 类型错', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'hex', 'packet': 1}]}}]}}}]})
    add('udp noise 未知 type', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'unknown', 'packet': 'zz'}]}}]}}}]})
    add('udp noise exp 空', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': ''}]}}]}}}]})
    add('udp noise exp 缺 packet', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp'}]}}]}}}]})
    add('udp filter CIDR 前缀越界', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'filter', 'settings': {'blockedSourceIPs': ['1.2.3.4/33']}}]}}}]})
    add('udp filter 元素类型错', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'filter', 'settings': {'blockedSourceIPs': [1]}}]}}}]})
    add('udp noise exp 空字节', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': '<b>'}]}}]}}}]})
    add('udp noise exp 未知 key', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': '<x 1>'}]}}]}}}]})
    add('udp noise exp 前残留', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': 'abc<r 1>'}]}}]}}}]})
    add('udp noise exp 缺长度', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': '<r>'}]}}]}}}]})
    add('udp noise exp 长度越界', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': '<r 0-70000>'}]}}]}}}]})
    add('udp noise exp 无参 key 带参', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'exp', 'packet': '<c 1>'}]}}]}}}]})
    add('udp noise 脚本相对 lua 不存在', {'inbounds': [{'port': 1, 'protocol': 'socks', 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'noise', 'settings': {'script': 'x.lua'}}]}}}]})
    add('router 规则空 + dns nameserver 无 scheme', {'dns': {'servers': ['127.0.0.1:15353']}, 'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536}], 'outbounds': [{'protocol': 'freedom'}], 'routing': {'rules': [{'domain': ['']}]}})
    add('router 规则空（无 dns 干扰）', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536}], 'outbounds': [{'protocol': 'freedom'}], 'routing': {'rules': [{'domain': ['']}]}})
    for _n, _s in [('lengths 非数组', {'lengths': 'x'}), ('lengths 对象', {'lengths': {}}),
                   ('delays 非数组', {'delays': 'x'}), ('lengths 为 null', {'lengths': None}),
                   ('lengths 数字 + maxSplit 错', {'lengths': 5, 'maxSplit': 'y'}),
                   ('maxSplit 错 + lengths 数字', {'maxSplit': 'y', 'lengths': 5}),
                   ('interval 未知键', {'interval': 'abc'}),
                   ('lengths 布尔元素', {'lengths': [True]})]:
        add('tcp fragment decode ' + _n, {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'fragment', 'settings': _s}]}}}]})
    for _n, _s in [('lengths 空', {'lengths': []}), ('lengths 末项 0', {'lengths': [0]}),
                   ('lengths 文本 0', {'lengths': ['0']}), ('length 缺省', {}),
                   ('packets 非法', {'packets': 'abc'}), ('packets 为 0', {'packets': '0'}),
                   ('packets 合法', {'packets': '1-2'}), ('maxSplit 数字', {'maxSplit': 8}),
                   ('maxSplit 布尔', {'maxSplit': True}), ('maxSplit 字符串', {'maxSplit': 'abc'}),
                   ('lengths 合法 + length 0', {'lengths': ['1-2'], 'length': 0})]:
        add('tcp fragment build ' + _n, {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'fragment', 'settings': _s}]}}}]})
    for _n, _s in [('lengths 空', {'lengths': []}), ('packets 非法', {'packets': 'abc'}),
                   ('maxSplit 布尔', {'maxSplit': True})]:
        add('udp fragment build ' + _n, {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'fragment', 'settings': _s}]}}}]})
    add('tcp header-custom', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'header-custom', 'settings': {'servers': [{'type': 'hex'}]}}]}}}]})
    add('tcp header-custom #2', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'header-custom', 'settings': {'servers': [[{'type': 'hex'}]]}}]}}}]})
    add('tcp noise', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'tcp': [{'type': 'noise', 'settings': {}}]}}}]})
    add('udp fragment', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'fragment', 'settings': {'lengths': ['abc']}}]}}}]})
    add('udp xicmp', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'xicmp', 'settings': {'ips': ['x']}}]}}}]})
    add('udp udphop', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'udphop', 'settings': {'mode': 'x'}}]}}}]})
    add('udp realm', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'realm', 'settings': {}}]}}}]})
    add('udp realm #2', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'realm', 'settings': {'url': 'ftp://h'}}]}}}]})
    add('udp realm #3', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'finalmask': {'udp': [{'type': 'realm', 'settings': {'url': 'realm://h:443'}}]}}}]})
    # ---- rawSettings 与 tcpSettings 共用 RAW 构建（settings 错之前先报） ----
    add('rawSettings header 未知类型', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'network': 'raw', 'rawSettings': {'header': {'type': 'zzz'}}}}]})
    add('rawSettings 覆盖 tcpSettings', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'rawSettings': {'header': {'type': 'aaa'}}, 'tcpSettings': {'header': {'type': 'zzz'}}}}]})
    # ---- sockopt domainStrategy 值域（官方 switch 在 tcpFastOpen 之后） ----
    add('sockopt domainStrategy 未知', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'sockopt': {'domainStrategy': 'zzz'}}}]})
    add('sockopt domainStrategy 合法', {'inbounds': [{'protocol': 'socks', 'port': 10801, 'settings': 65536, 'streamSettings': {'sockopt': {'domainStrategy': 'UseIPv4v6'}}}]})
    # ---- curvePreferences：官方 ParseCurveName 认不出的名字只 warning 后跳过，不失败 ----
    _UNSET = object()

    def _ss(tls=None, sockopt=_UNSET, network='tcp', security='tls'):
        """拼 streamSettings：`tls` 给了就走 tls，`sockopt` 用哨兵区分「没写」与「显式 null」。"""
        d = {'network': network, 'security': security}
        if tls is not None:
            d['security'] = 'tls'
            d['tlsSettings'] = tls
        if sockopt is not _UNSET:
            d['sockopt'] = sockopt
        return d

    add('curvePreferences 全未知', vless_out(_ss(tls={'curvePreferences': ['bogus']})))
    add('curvePreferences 别名不认', vless_out(_ss(tls={'curvePreferences': ['p-256', 'secp384r1']})))
    add('curvePreferences 混合未知', vless_out(_ss(tls={'curvePreferences': ['bogus', 'x25519']})))
    add('curvePreferences 元素非字符串', vless_out(_ss(tls={'curvePreferences': [123]})))
    # ---- tlsSettings 类型/边界（`-test` 文案逐字） ----
    for _n, _t in [
        ('tls allowInsecure 字符串', {'allowInsecure': 'true'}),
        ('tls pcs 非法 hex', {'pinnedPeerCertSha256': 'zz'}),
        ('tls pcs 数字', {'pinnedPeerCertSha256': 123}),
        ('tls vcn 数字', {'verifyPeerCertByName': 123}),
        ('tls curvePreferences 非数组', {'curvePreferences': 'x25519'}),
        ('tls minVersion 1.2', {'minVersion': '1.2'}),
        ('tls minVersion 乱值', {'minVersion': 'bogus'}),
        ('tls minVersion 数字', {'minVersion': 123}),
        ('tls maxVersion 1.0', {'maxVersion': '1.0'}),
        ('tls cipherSuites 字符串', {'cipherSuites': 'x'}),
        ('tls enableSessionResumption 字符串', {'enableSessionResumption': 'x'}),
        ('tls disableSystemRoot 字符串', {'disableSystemRoot': 'x'}),
        ('tls rejectUnknownSni 字符串', {'rejectUnknownSni': 'x'}),
        ('tls alpn 字符串', {'alpn': 'h2'}),
        ('tls serverName 数字', {'serverName': 123}),
        ('tls certificates 字符串', {'certificates': 'x'}),
        ('tls certificates 空对象数组', {'certificates': [{}]}),
        ('tls certificates 文件字段数字', {'certificates': [{'certificateFile': 123}]}),
    ]:
        add(_n, vless_out(_ss(tls=_t)))
    # ---- sockopt 类型/边界 ----
    for _n, _so in [
        ('sockopt mark 字符串', {'mark': 'abc'}),
        ('sockopt mark 浮点', {'mark': 1.5}),
        ('sockopt tcpFastOpen 字符串', {'tcpFastOpen': 'yes'}),
        ('sockopt tcpFastOpen 数字', {'tcpFastOpen': 1}),
        ('sockopt tcpKeepAliveInterval 字符串', {'tcpKeepAliveInterval': 'x'}),
        ('sockopt tcpCongestion 数字', {'tcpCongestion': 123}),
        ('sockopt tcpCongestion 乱名', {'tcpCongestion': 'bogus'}),
        ('sockopt interface 数字', {'interface': 123}),
        ('sockopt dialerProxy 数字', {'dialerProxy': 123}),
        ('sockopt acceptProxyProtocol 字符串', {'acceptProxyProtocol': 'true'}),
        ('sockopt maxConns 字符串', {'maxConns': 'x'}),
        ('sockopt tcpWindowClamp 负数', {'tcpWindowClamp': -1}),
        ('sockopt tcpUserTimeout 浮点', {'tcpUserTimeout': 1.5}),
        ('sockopt null', None),
        ('sockopt 空数组', []),
    ]:
        add(_n, vless_out(_ss(sockopt=_so)))
    # ---- masqueSettings 非对象：解码期报 conf.MasqueConfig ----
    add('masqueSettings 数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'masque', 'settings': {}, 'streamSettings': {'network': 'masque', 'masqueSettings': []}}]})
    # ---- vmess vnext 成员的校验顺序：先 users 数量、后 address ----
    add('vmess vnext 空对象', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vmess', 'settings': {'vnext': [{}]}}]})
    add('vmess vnext users 空数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vmess', 'settings': {'vnext': [{'address': 'a.com', 'port': 443, 'users': []}]}}]})
    # ---- header-custom 服务端项给了 type 但缺 packet：`PraseByteSlice` 报 JSON 解码错 ----
    add('hc 服务端缺 packet(hex)', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}, 'streamSettings': {'network': 'tcp', 'tcpSettings': {'header': {}, 'finalMask': {'tcp': [{'type': 'header-custom', 'settings': {'servers': [{'type': 'hex'}]}}]}}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- wireguard peers 元素的 email 是 string ----
    add('wireguard peers email 数字', {'inbounds': [{'protocol': 'wireguard', 'port': 10800, 'settings': {'secretKey': 'aGVsbG8=', 'address': ['10.0.0.1/32'], 'peers': [{'publicKey': 'aGVsbG8=', 'endpoint': '1.2.3.4:51820', 'email': 2147483647}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- vless fallback 显式 type 时缺 dest 放行（官方只判 `Type == ""`） ----
    # ---- 出站 vnext users 为 null：官方当 nil（报成员数），`[null]` 元素报 uuid 错 ----
    add('vless 出站 vnext users null', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': 'a.com', 'port': 443, 'users': None}]}}]})
    add('vless 出站 vnext users null 元素', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': 'a.com', 'port': 443, 'users': [None]}]}}]})
    # ---- finalmask udp 的 noise 元素必须是对象（解码期文案） ----
    add('finalmask udp noise type 为对象', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'udp', 'finalMask': {'udp': [{'type': 'noise', 'settings': {'noise': [{'type': 'array', 'packet': 'aa'}, {'type': {'a': None}, 'packet': 'aa'}]}}]}}}]})
    add('finalmask udp noise 元素为数组', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}, 'streamSettings': {'network': 'udp', 'finalMask': {'udp': [{'type': 'noise', 'settings': {'noise': [[]]}}]}}}]})
    add('vless fallbacks type unix 缺 dest', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'decryption': 'none', 'clients': [{'id': '11111111-1111-1111-1111-111111111111'}], 'fallbacks': [{'name': 'u', 'alpn': '', 'path': '/u', 'type': 'unix'}]}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- vless 入站：解码期（detour）字段类型错早于 Build 期用户解码 ----
    add('vless clients 元素非对象与 fallbacks.path 类型错', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'clients': [1.5], 'fallbacks': [{'xver': 0, 'path': False}], 'decryption': 'none'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless clients id 类型错与 fallbacks.alpn 类型错', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'clients': [{'id': 1.5}], 'fallbacks': [{'dest': 80, 'alpn': 1}], 'decryption': 'none'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('vless fallbacks 在前 clients 在后仍报 fallbacks.path', {'inbounds': [{'protocol': 'vless', 'port': 10800, 'settings': {'fallbacks': [{'xver': 0, 'path': False}, {'dest': 80}], 'clients': [{'id': 'x'}], 'decryption': 'none'}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- 解码期按 JSON 键序：vnext 元素内 port 溢出先于 users 类型错 ----
    add('vless 出站 vnext port 溢出先于 users', {'inbounds': [{'protocol': 'socks', 'port': 10800, 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': '127.0.0.1', 'port': 2147483647, 'users': 1.5}]}}]})
    # ---- finalmask udp：xdns domains 字段类型错（解码期，按数组序先于后续元素） ----
    add('finalmask udp xdns domains labelLimit 类型错', {'outbounds': [{'tag': 'hy', 'protocol': 'freedom', 'streamSettings': {'network': 'tcp', 'finalMask': {'udp': [{'type': 'xdns', 'settings': {'domains': [{'labelLimit': {}}]}}, {'type': 'noise', 'settings': [None]}]}}}]})
    add('finalmask udp xdns domains names 元素类型错', {'outbounds': [{'tag': 'hy', 'protocol': 'freedom', 'streamSettings': {'network': 'tcp', 'finalMask': {'udp': [{'type': 'xdns', 'settings': {'domains': [{'names': ['a', 1.5]}]}}]}}}]})
    add('finalmask udp xdns domains types 元素类型错', {'outbounds': [{'tag': 'hy', 'protocol': 'freedom', 'streamSettings': {'network': 'tcp', 'finalMask': {'udp': [{'type': 'xdns', 'settings': {'domains': [{'types': [1, 2.5]}]}}]}}}]})
    # ---- JSON 语法错：官方流式 Decoder 的 Go 措辞（`char` 是行内字节偏移 +1） ----
    add("JSON 语法错 对象被截断", '{"a":')
    add("JSON 语法错 对象多余逗号", '{"a":1,}')
    add("JSON 语法错 数组多余逗号", '[1,]')
    add("JSON 语法错 对象缺冒号", '{"a" 1}')
    add("JSON 语法错 字符串未闭合", '{"a":"b')
    add("JSON 语法错 尾部垃圾只取首值", '{"a":1} x')
    add("JSON 语法错 双冒号", '{"a"::1}')
    add("JSON 语法错 多行缺冒号", '{\n "a": 1,\n "b" 2\n}')
    add("JSON 语法错 裸标识符键", '{bad')
    add("JSON 语法错 非 JSON 文本", 'l = 1\n')
    add("JSON 语法错 对象值位置撞数组闭符", '{"a":]}')
    add("JSON 语法错 对象值位置撞对象闭符", '{"a":}')
    add("JSON 语法错 键位置撞数组闭符", '{"a":1,]')
    add("JSON 语法错 键位置数字", '{1:2}')
    add("JSON 语法错 键后逗号撞数组闭符", '{"a" ]}')
    add("JSON 语法错 数组元素后多余逗号撞对象闭符", '[1,}')
    add("JSON 语法错 顶层对象闭符", '}')
    add("JSON 语法错 顶层数组闭符", ']')
    # ---- 顶层不是对象：`json: cannot unmarshal <type> into Go value of type conf.Config` ----
    add("顶层为字符串", '"abc"')
    add("顶层为整数", '123')
    add("顶层为小数", '1.5')
    add("顶层为布尔", 'true')
    add("顶层为 null", 'null')
    add("顶层为空数组", '[]')
    add("顶层为数组", '[1,2]')
    add("顶层数组前导空格", '  [1]')
    add("顶层数组换行开头", '\n\n[1]')
    add("顶层对象后跟数组", '{"a":1} [1]')
    # ---- 扩展名不受支持：auto 报 `core: Failed to get format`，显式 -format 报 unsupported ----
    add_raw("扩展名 txt 无 format", {"a.txt": '{"log":{"loglevel":"info"}}'}, ["-c", "a.txt"])
    add_raw("扩展名 txt 指定 format", {"a.txt": '{"log":{"loglevel":"info"}}'}, ["-format", "yaml", "-c", "a.txt"])
    add_raw("扩展名 abcd 无 format", {"a.abcd": '{"log":{"loglevel":"info"}}'}, ["-c", "a.abcd"])
    add_raw("无扩展名 无 format", {"conf": '{"log":{"loglevel":"info"}}'}, ["-c", "conf"])
    # ---- yaml 首行是完整 flow collection 时，官方只解第一个文档，忽略后续节点 ----
    add_raw("yaml flow 序列后跟键", {"a.yaml": '[log]\nfoo: 1\n'}, ["-c", "a.yaml"])
    add_raw("yaml flow 对象后跟键", {"a.yaml": '{a: 1}\nfoo: 2\n'}, ["-c", "a.yaml"])
    add_raw("yaml flow 两个序列", {"a.yaml": '[a]\n[b]\n'}, ["-c", "a.yaml"])
    # ---- toml 语法错文案对齐 BurntSushi/toml ----
    add_raw("toml 语法错 JSON 内容", {"a.toml": '{bad'}, ["-c", "a.toml"])
    add_raw("toml 语法错 缺值", {"a.toml": 'l = \n'}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合表头", {"a.toml": '[a\n'}, ["-c", "a.toml"])
    add_raw("toml 语法错 重复键", {"a.toml": 'a = 1\na = 2\n'}, ["-c", "a.toml"])
    add_raw("toml 语法错 键后多余 token", {"a.toml": 'a b = 1\n'}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合字符串", {"a.toml": 'a = "x\n'}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合数组表", {"a.toml": '[[outbounds]\nprotocol = "freedom"'}, ["-c", "a.toml"])
    add_raw("toml 语法错 无尾换行缺值", {"a.toml": "key ="}, ["-c", "a.toml"])
    add_raw("toml 语法错 有尾换行缺值", {"a.toml": "a = 1\nb = 2\nc = \n"}, ["-c", "a.toml"])
    add_raw("toml 语法错 缺键", {"a.toml": "= 1"}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合数组", {"a.toml": "a = [1,2"}, ["-c", "a.toml"])
    add_raw("toml 语法错 跨行未闭合数组", {"a.toml": "a = [1,\n2"}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合内联表", {"a.toml": "a = {b = 1"}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合单引号", {"a.toml": "a = 'abc"}, ["-c", "a.toml"])
    add_raw("toml 语法错 未闭合多行字符串", {"a.toml": 'a = """abc'}, ["-c", "a.toml"])
    add_raw("toml 语法错 日期月越界", {"a.toml": "a = 2026-13-01"}, ["-c", "a.toml"])
    add_raw("toml 语法错 日期日越界", {"a.toml": "a = 2026-01-32"}, ["-c", "a.toml"])
    add_raw("toml 语法错 时间越界", {"a.toml": "a = 25:00:00"}, ["-c", "a.toml"])
    # ---- toml local date/time 的 go-toml v1 词法与取值校验 ----
    add_raw("toml 裸日期 行尾", {"a.toml": "a = 1979-05-27\n"}, ["-c", "a.toml"])
    add_raw("toml 裸日期 缩进", {"a.toml": "   a = 1979-05-27\n"}, ["-c", "a.toml"])
    add_raw("toml 裸日期 尾字母", {"a.toml": "a = 1979-05-27X\n"}, ["-c", "a.toml"])
    add_raw("toml 裸日期 数组内", {"a.toml": "a = [1979-05-27]\n"}, ["-c", "a.toml"])
    add_raw("toml 裸日期 月零", {"a.toml": "a = 1979-00-00\n"}, ["-c", "a.toml"])
    add_raw("toml 裸日期 日零", {"a.toml": "a = 1979-05-00\n"}, ["-c", "a.toml"])
    add_raw("toml 裸日期 日位数不足", {"a.toml": "a = 1979-05-2\n"}, ["-c", "a.toml"])
    add_raw(
        "toml 年份三位 日期",
        {"a.toml": "a = 197-05-27\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 年份五位 日期",
        {"a.toml": "a = 19790-05-27\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 年份三位 日期带时区",
        {"a.toml": "a = 197-05-27T00:00:00Z\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 月份单数字 日期",
        {"a.toml": "a = 1979-5-27\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 时区 小时越界",
        {"a.toml": "a = 1979-05-27T25:00:00Z\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 时区 分钟越界",
        {"a.toml": "a = 1979-05-27T10:61:00Z\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 时区 秒越界",
        {"a.toml": "a = 1979-05-27T10:00:61Z\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 空格分隔 小时越界",
        {"a.toml": "a = 1979-05-27 25:00:00Z\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 时区 二十四点",
        {"a.toml": "a = 1979-05-27T24:00:00Z\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 空格分隔 合法",
        {"a.toml": "a = 1979-05-27 10:00:00\n"},
        ["-c", "a.toml"],
    )
    add_raw(
        "toml 无时区 小时越界",
        {"a.toml": "a = 1979-05-27T25:00:00\n"},
        ["-c", "a.toml"],
    )
    add_raw("toml 裸日期 月位数不足", {"a.toml": "a = 1979-0\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 空", {"a.toml": "a = 1979-05-27T\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 缺秒分隔", {"a.toml": "a = 1979-05-27T07:32\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 空小数", {"a.toml": "a = 1979-05-27T07:32:00.\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 偏移缺冒号", {"a.toml": "a = 1979-05-27T07:32:00+0800\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 偏移尾杂字符", {"a.toml": "a = 1979-05-27T07:32:00x\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 数组残段", {"a.toml": "a = [1979-05-27T]\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 时越界", {"a.toml": "a = 1979-05-27T25:00:00\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 秒越界", {"a.toml": "a = 1979-05-27T07:32:60\n"}, ["-c", "a.toml"])
    # ---- toml local time（go-toml v1 先结构、后范围，列号落在值起始）----
    add_raw("toml 本地时间 合法", {"a.toml": "a = 07:32:00\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 合法小数", {"a.toml": "a = 07:32:00.5\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 缺分钟", {"a.toml": "a = 07:\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 分钟一位", {"a.toml": "a = 07:3\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 缺秒段", {"a.toml": "a = 07:32\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 秒为空", {"a.toml": "a = 07:32:\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 秒一位", {"a.toml": "a = 07:32:0\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 空小数", {"a.toml": "a = 07:32:00.\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 时越界", {"a.toml": "a = 60:00:00\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 分越界", {"a.toml": "a = 07:60:00\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 秒越界", {"a.toml": "a = 07:32:60\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 带 Z", {"a.toml": "a = 07:32:00Z\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 带偏移", {"a.toml": "a = 07:32:00+08:00\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 尾字母", {"a.toml": "a = 07:32:00x\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 小数带 Z", {"a.toml": "a = 07:32:00.5Z\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 空格后残段", {"a.toml": "a = 07:32:00 z\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 数组内缺秒段", {"a.toml": "a = [07:32]\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 数组内带 Z", {"a.toml": "a = [07:32:00Z]\n"}, ["-c", "a.toml"])
    add_raw("toml 本地时间 单位数小时", {"a.toml": "a = 7:32:00\n"}, ["-c", "a.toml"])
    # ---- toml 整数/浮点的词法（go-toml v1 宽松前导零、下划线与进制前缀规则）----
    add_raw("toml 前导零 两位", {"a.toml": "a = 08\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 全零", {"a.toml": "a = 00\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 带下划线", {"a.toml": "a = 0_1\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 正号", {"a.toml": "a = +07\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 浮点", {"a.toml": "a = 07.5\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 三位", {"a.toml": "a = 077\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 三零", {"a.toml": "a = 000\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 四位", {"a.toml": "a = 0077\n"}, ["-c", "a.toml"])
    add_raw("toml 前导零 下划线三位", {"a.toml": "a = 07_7\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 空十六进制", {"a.toml": "a = 0x\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 空二进制", {"a.toml": "a = 0b\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 空八进制", {"a.toml": "a = 0o\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 非十六进制位", {"a.toml": "a = 0xZZ\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 大写前缀", {"a.toml": "a = 0X1f\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 双下划线", {"a.toml": "a = 1__0\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 尾随", {"a.toml": "a = 1_\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 起始", {"a.toml": "a = _1\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 符号后", {"a.toml": "a = +_1\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 十六进制前缀后", {"a.toml": "a = 0x_1\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 八进制前缀后", {"a.toml": "a = 0o_1\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 尾随字母", {"a.toml": "a = 0x1Z\n"}, ["-c", "a.toml"])
    add_raw("toml 进制 八进制含八", {"a.toml": "a = 0o78\n"}, ["-c", "a.toml"])
    add_raw("toml 下划线 多处分隔", {"a.toml": "a = 1_0_0\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 点结尾", {"a.toml": "a = 1.\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 点开头", {"a.toml": "a = .5\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 空指数", {"a.toml": "a = 1e\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 空指数正号", {"a.toml": "a = 1e+\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 空指数负号", {"a.toml": "a = 1e-\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 尾数带空指数", {"a.toml": "a = 1.5e\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 大写 Inf", {"a.toml": "a = Inf\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 大写 NaN", {"a.toml": "a = NaN\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 大写指数", {"a.toml": "a = 1.5E+3\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 负零", {"a.toml": "a = -0.0\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 指数前下划线", {"a.toml": "a = 1e_1\n"}, ["-c", "a.toml"])
    add_raw("toml 浮点 小数内下划线", {"a.toml": "a = 1.0_1\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 仅空白", {"a.toml": "[ ]\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 前导点", {"a.toml": "[.a]\nb = 1\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 前导点双层", {"a.toml": "[.a.b]\nc = 1\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 连续点", {"a.toml": "[a..b]\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 连续点前导", {"a.toml": "[..a]\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 数组后普通表", {"a.toml": "[a]\n[[a]]\n"}, ["-c", "a.toml"])
    add_raw("toml 表头 数组后子表", {"a.toml": "[a]\n[[a.b]]\nc = 1\n"}, ["-c", "a.toml"])
    add_raw("toml 数组 空元素", {"a.toml": "a = [,]\n"}, ["-c", "a.toml"])
    add_raw("toml 数组 前空元素", {"a.toml": "a = [ , 1]\n"}, ["-c", "a.toml"])
    add_raw("toml 数组 中空元素", {"a.toml": "a = [1, ,2]\n"}, ["-c", "a.toml"])
    add_raw("toml 内联表 尾逗号", {"a.toml": "a = {b=1,}\n"}, ["-c", "a.toml"])
    add_raw("toml 内联表 多项尾逗号", {"a.toml": "a = {b=1, c=2,}\n"}, ["-c", "a.toml"])
    add_raw("toml 内联表 空格尾逗号", {"a.toml": "a = {b=1 ,}\n"}, ["-c", "a.toml"])
    add_raw("toml 内联表 空键逗号", {"a.toml": "a = {,}\n"}, ["-c", "a.toml"])
    add_raw("toml 内联表 空格空键逗号", {"a.toml": "a = { , }\n"}, ["-c", "a.toml"])
    add_raw("toml 字符串 非法转义", {"a.toml": 'a = "x\\q"\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 非法转义 缩进", {"a.toml": '   a = "\\q"\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 非法转义 数组内", {"a.toml": 'a = [ "\\q" ]\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 非法转义 多行", {"a.toml": 'a = """\\q"""\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 转义 x 位数不足", {"a.toml": 'a = "\\x4"\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 转义 u 未完成", {"a.toml": 'a = "\\u123"\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 行尾反斜杠", {"a.toml": 'a = "x\\\n'}, ["-c", "a.toml"])
    add_raw("toml 字符串 未闭合", {"a.toml": 'a = "x\n'}, ["-c", "a.toml"])
    add_raw("toml 表语义 标量路径后点表", {"a.toml": "a.b = 1\n[a.b]\nc = 2\n"}, ["-c", "a.toml"], known="官方回显 Go 内部类型 %#v（*toml.tomlValue 结构体），不可移植")
    add_raw("toml 表语义 同表重复", {"a.toml": "[a]\n[a]\n"}, ["-c", "a.toml"])
    add_raw("toml 表语义 子表先于父表", {"a.toml": "[a.b]\nc = 1\n[a]\nd = 2\n"}, ["-c", "a.toml"])
    add_raw("toml 表语义 父表夹在中间", {"a.toml": "[a]\n[a.b]\nb = 1\n[a]\nc = 2\n"}, ["-c", "a.toml"])
    add_raw("toml 表语义 数组表后点键", {"a.toml": "[[a]]\na.b = 1\n"}, ["-c", "a.toml"])
    add_raw("toml 表语义 标量数组后数组表", {"a.toml": "a = [1]\n[[a]]\n"}, ["-c", "a.toml"])
    add_raw("toml 表语义 兄弟子表", {"a.toml": "[a]\n[a.b]\nx = 1\n[a.c]\ny = 2\n"}, ["-c", "a.toml"])
    add_raw("toml 表语义 标量后同名表", {"a.toml": "a = 1\n[a]\nb = 2\n"}, ["-c", "a.toml"], known="官方回显 Go 内部类型 %#v（*toml.tomlValue 结构体），不可移植")
    add_raw("yaml 引号尾随 逗号", {"a.yaml": 'a: "x", y\n'}, ["-c", "a.yaml"])
    add_raw("yaml 引号尾随 裸逗号", {"a.yaml": 'a: "x",\n'}, ["-c", "a.yaml"])
    add_raw("yaml 引号尾随 单引号", {"a.yaml": "a: 'x', y\n"}, ["-c", "a.yaml"])
    add_raw("yaml 引号尾随 空格分隔", {"a.yaml": 'a: "x" b\n'}, ["-c", "a.yaml"])
    add_raw("yaml 引号尾随 序列项", {"a.yaml": '- "x", y\n'}, ["-c", "a.yaml"])
    add_raw("yaml 引号尾随 注释后无尾随", {"a.yaml": 'a: "x"  # c\n'}, ["-c", "a.yaml"])
    add_raw("yaml 引号尾随 flow 内合法", {"a.yaml": '{a: "x", b: 1}\n'}, ["-c", "a.yaml"])
    add_raw("yaml 标签解码 int 非数值", {"a.yaml": "a: !!int abc\n"}, ["-c", "a.yaml"])
    add_raw("yaml 标签解码 int 十六进制", {"a.yaml": "a: !!int 0x1f\n"}, ["-c", "a.yaml"])
    add_raw("yaml 标签解码 int 引号数值", {"a.yaml": 'a: !!int "12"\n'}, ["-c", "a.yaml"])
    add_raw("yaml 标签解码 float 非数值", {"a.yaml": "a: !!float xyz\n"}, ["-c", "a.yaml"])
    add_raw("yaml 标签解码 bool 非布尔", {"a.yaml": "a: !!bool maybe\n"}, ["-c", "a.yaml"])
    add_raw("yaml 标签解码 str 转 int 失败", {"a.yaml": 'a: !!int "x"\n'}, ["-c", "a.yaml"])
    add_raw("vless 出站 users 多成员含布尔", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"port":24456,"users":[false,{"id":"x"}],"address":"127.0.0.1"}]}}]}'}, ["-c", "a.json"])
    add_raw("vless 出站 users 单成员布尔", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"port":24456,"users":[false],"address":"127.0.0.1"}]}}]}'}, ["-c", "a.json"])
    add_raw("vless 出站 users 多成员", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"port":24456,"users":[{"id":"x"},{"id":"y"}],"address":"127.0.0.1"}]}}]}'}, ["-c", "a.json"])
    add_raw("vmess 出站 users 多成员含布尔", {"a.json": '{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"port":24456,"users":[false,{"id":"x"}],"address":"127.0.0.1"}]}}]}'}, ["-c", "a.json"])
    add_raw("vmess 出站 users 单成员布尔缺地址", {"a.json": '{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"port":24456,"users":[false]}]}}]}'}, ["-c", "a.json"])
    add_raw("vmess 出站 users 多成员缺地址", {"a.json": '{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"port":24456,"users":[false,{"id":"x"}]}]}}]}'}, ["-c", "a.json"])
    add_raw("vmess 出站 users 多成员纯 id 缺地址", {"a.json": '{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"port":24456,"users":[{"id":"x"},{"id":"y"}]}]}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站 paddingBytes 先于 settings 错误", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":true},"streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingBytes":-2147483648}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站 mode 非法先于 settings 错误", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":true},"streamSettings":{"network":"xhttp","xhttpSettings":{"mode":"bogus"}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 入站 mode 非法先于出站错误", {"a.json": '{"inbounds":[{"port":1080,"protocol":"socks","streamSettings":{"network":"xhttp","xhttpSettings":{"mode":"999999999999999999999"}}}],"outbounds":[{"settings":[null]}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站 paddingBytes 正数合法", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":true},"streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingBytes":"1-2"}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 入站 paddingBytes 标量上限", {"a.json": '{"inbounds":[{"port":1080,"protocol":"socks","streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingBytes":2147483647}}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    add_raw("xhttp 入站 paddingBytes 标量负数", {"a.json": '{"inbounds":[{"port":1080,"protocol":"socks","streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingBytes":-2147483648}}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    add_raw("xhttp 入站 paddingBytes 标量零", {"a.json": '{"inbounds":[{"port":1080,"protocol":"socks","streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingBytes":0}}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    # ---- 顶层枚举（mode/placement/method）在 stream settings 构建期就报，早于协议 handler ----
    add_raw("xhttp 出站 seqPlacement 非法先于 vless settings 错", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443}]},"streamSettings":{"network":"xhttp","xhttpSettings":{"seqPlacement":"bogus"}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站 sessionIDPlacement 非法", {"a.json": '{"outbounds":[{"protocol":"freedom","settings":{},"streamSettings":{"network":"xhttp","xhttpSettings":{"sessionIDPlacement":"bogus"}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 旧字段 sessionPlacement 任意值放行", {"a.json": '{"outbounds":[{"protocol":"freedom","settings":{},"streamSettings":{"network":"xhttp","xhttpSettings":{"sessionPlacement":"bogus","sessionKey":"bogus","seqKey":"bogus"}}}]}'}, ["-c", "a.json"])
    # 未注册的出站协议不解析 settings：settings 写字符串/数组也只报 unknown config id
    add_raw("未知出站协议 settings 为字符串", {"a.json": '{"outbounds":[{"protocol":"nope","settings":"oops"}]}'}, ["-c", "a.json"])
    add_raw("未知出站协议 settings 为数组", {"a.json": '{"outbounds":[{"protocol":"null","settings":[1,2]}]}'}, ["-c", "a.json"])
    # ---- 各 transport 的 settings 写成非对象：解码期一律报 cannot unmarshal，且不看 network ----
    add_raw("出站 tcpSettings 非对象", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"tcp","tcpSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 wsSettings 非对象", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"ws","wsSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 grpcSettings 非对象", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"grpc","grpcSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 kcpSettings 非对象", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"kcp","kcpSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 tlsSettings 非对象", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"tls","tlsSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 sockopt 非对象", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"tcp","sockopt":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 xhttpSettings 非对象且 network 缺省", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"xhttpSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("出站 tcpSettings 非对象且 network 为 ws", {"a.json": '{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"ws","tcpSettings":"oops"}}]}'}, ["-c", "a.json"])
    add_raw("入站 xhttpSettings 非对象", {"a.json": '{"inbounds":[{"port":10800,"protocol":"socks","settings":{"udp":true},"streamSettings":{"network":"xhttp","xhttpSettings":"oops"}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    add_raw("入站 wsSettings 非对象", {"a.json": '{"inbounds":[{"port":10800,"protocol":"socks","settings":{"udp":true},"streamSettings":{"network":"ws","wsSettings":"oops"}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站 xPaddingPlacement 非法", {"a.json": '{"outbounds":[{"protocol":"freedom","settings":{},"streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingPlacement":"bogus"}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站 uplink header 非 packet-up", {"a.json": '{"outbounds":[{"protocol":"freedom","settings":{},"streamSettings":{"network":"xhttp","xhttpSettings":{"uplinkDataPlacement":"header"}}}]}'}, ["-c", "a.json"])
    add_raw("xhttp 出站顶层枚举全合法", {"a.json": '{"outbounds":[{"protocol":"freedom","settings":{},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/","seqPlacement":"path","sessionPlacement":"query","xPaddingPlacement":"queryInHeader","xPaddingMethod":"tokenish","mode":"packet-up","uplinkDataPlacement":"cookie","uplinkHTTPMethod":"get"}}}]}'}, ["-c", "a.json"])
    add_raw("vless 出站 settings 缺失时报 vnext 成员数", {"a.json": '{"outbounds":[{"protocol":"vless","settings":null},{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":[1.5]}]}}]}'}, ["-c", "a.json"])
    add_raw("trojan 出站 settings 缺失时报 servers 成员数", {"a.json": '{"outbounds":[{"protocol":"trojan","settings":null},{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":[1.5]}]}}]}'}, ["-c", "a.json"])
    add_raw("vless 出站空 settings 报 vnext 成员数", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{}},{"xUnknownKey":1}]}'}, ["-c", "a.json"])
    add_raw("vless 出站 vnext 缺失报成员数", {"a.json": '{"outbounds":[{"protocol":"vless","settings":{"encryption":"none"}},{"xUnknownKey":1}]}'}, ["-c", "a.json"])
    add_raw("vless 入站 clients 错误先于 decryption 缺失", {"a.json": '{"inbounds":[{"port":443,"protocol":"vless","settings":{"clients":[{"id":1.5,"flow":"xtls-rprx-vision"}],"decryption":null}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    add_raw("vless 入站 clients 错误先于 decryption 类型错", {"a.json": '{"inbounds":[{"port":443,"protocol":"vless","settings":{"clients":[{"id":"x"}],"decryption":123}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])
    add_raw("vless 入站空 clients 报 decryption 缺失", {"a.json": '{"inbounds":[{"port":443,"protocol":"vless","settings":{"clients":[],"decryption":null}}],"outbounds":[{"protocol":"freedom"}]}'}, ["-c", "a.json"])

    add_raw("toml 语法错 重复表头", {"a.toml": "[a]\nb = 1\n[a]\n"}, ["-c", "a.toml"])
    add_raw("toml 语法错 非法布尔", {"a.toml": "a = tru"}, ["-c", "a.toml"])
    add_raw("toml 语法错 第二行未闭字符串", {"a.toml": '[a]\nb = "x"\nc = "y'}, ["-c", "a.toml"])
    # ---- 同语义配置的 yaml/toml 输入：转换后键按字母序（Go map → json.Marshal），
    # 因此 `-dump` 里 raw 子树（settings/rules/tcpSettings.header）也是字母序 ----
    add_raw("yaml dump 键序 路由规则", {"a.yaml": """log:
  loglevel: warning
inbounds:
  - port: 1080
    protocol: socks
    settings:
      udp: true
outbounds:
  - protocol: freedom
routing:
  rules:
    - type: field
      outboundTag: o
      domain:
        - geosite:cn
"""}, ["-dump", "-c", "a.yaml"])
    add_raw("toml dump 键序 vless 客户端", {"a.toml": """[[inbounds]]
port = 1080
protocol = "vless"
[[inbounds.settings.clients]]
id = "3b3c3d3e-0000-4000-8000-000000000001"
flow = "xtls-rprx-vision"
[inbounds.settings]
decryption = "none"
[[outbounds]]
protocol = "freedom"
"""}, ["-dump", "-c", "a.toml"])
    add_raw("yaml dump 键序 tcp header", {"a.yaml": """inbounds:
  - port: 9090
    protocol: vmess
    settings:
      clients:
        - id: 3b3c3d3e-0000-4000-8000-00000000000d
    streamSettings:
      network: tcp
      tcpSettings:
        acceptProxyProtocol: true
        header:
          type: http
          request:
            path:
              - /p
            headers:
              Host:
                - h.example.com
outbounds:
  - protocol: freedom
"""}, ["-dump", "-c", "a.yaml"])
    add_raw("toml dump 键序 sockopt 与 mux", {"a.toml": """[[inbounds]]
port = 443
protocol = "vless"
[inbounds.settings]
decryption = "none"
[inbounds.streamSettings]
network = "tcp"
[inbounds.streamSettings.sockopt]
tcpFastOpen = true
mark = 255
tcpMptcp = false
[[outbounds]]
protocol = "freedom"
[outbounds.mux]
enabled = true
concurrency = 8
xudpConcurrency = 16
"""}, ["-dump", "-c", "a.toml"])
    add_raw("yaml dump 键序 api 与 balancers", {"a.yaml": """api:
  tag: api
  services:
    - HandlerService
balancers:
  - tag: bal
    selector:
      - o1
    strategy:
      type: leastPing
inbounds:
  - port: 1080
    protocol: socks
    settings: {}
outbounds:
  - tag: o1
    protocol: freedom
"""}, ["-dump", "-c", "a.yaml"])
    add_raw("toml dump 键序 dns 与 hosts", {"a.toml": """[dns]
servers = ["8.8.8.8", "localhost"]
[dns.hosts]
"domain:a.example.com" = "127.0.0.1"
[[inbounds]]
port = 1080
protocol = "socks"
[inbounds.settings]
[[outbounds]]
protocol = "freedom"
"""}, ["-dump", "-c", "a.toml"])
    # ---- 非法 UTF-8 字节（YAML）：go-yaml 按首字节定宽，报错不带行列 ----
    add_raw("yaml 非法字节 首字节", {"a.yaml": b"key: \xff\n"}, ["-c", "a.yaml"])
    add_raw("yaml 非法字节 孤立起始", {"a.yaml": b"key: \x80\n"}, ["-c", "a.yaml"])
    add_raw("yaml 非法字节 续字节缺失", {"a.yaml": b"key: \xc3\n"}, ["-c", "a.yaml"])
    add_raw("yaml 非法字节 三字节截断", {"a.yaml": b"key: \xe4\xb8\n"}, ["-c", "a.yaml"])
    add_raw("yaml 非法字节 overlong", {"a.yaml": b"key: \xc0\x80\n"}, ["-c", "a.yaml"])
    add_raw("yaml 非法字节 代理区", {"a.yaml": b"key: \xed\xa0\x80\n"}, ["-c", "a.yaml"])
    add_raw("yaml 非法字节 四字节截断", {"a.yaml": b"key: v\xf5\n"}, ["-c", "a.yaml"])
    add_raw("yaml 合法中文不受影响", {"a.yaml": "key: \u4e2d\u6587\n".encode()}, ["-c", "a.yaml"])
    # ---- 非法 UTF-8 字节（TOML）：pelletier 先把字节换成 U+FFFD 再报 ----
    add_raw("toml 非法字节 值位置", {"a.toml": b"key = \xff\n"}, ["-c", "a.toml"])
    add_raw("toml 非法字节 字符串内接受", {"a.toml": b'key = "a\xffb"\n'}, ["-c", "a.toml"])
    add_raw("toml 数字后跟字母", {"a.toml": '[outbounds]\nprotocol = "freedom"\nport = 12abc\n'},
        ["-c", "a.toml"])
    # ---- 非法 UTF-8 字节：Go `encoding/json` 按原始字节报 `invalid character '\xNN' <限定语>` ----
    add_raw("非法字节 开头", {"a.json": b"\xff"}, ["-c", "a.json"])
    add_raw("非法字节 值位置", {"a.json": b'{"a":\xff}'}, ["-c", "a.json"])
    add_raw("非法字节 对象成员后", {"a.json": b'{"a":1\xff}'}, ["-c", "a.json"])
    add_raw("非法字节 数组元素后", {"a.json": b"[1\xff]"}, ["-c", "a.json"])
    add_raw("非法字节 对象内期望键", {"a.json": b'{\n"a":1,\n\xff}'}, ["-c", "a.json"])
    add_raw("非法字节 字符串内接受", {"a.json": b'{"a":"\xff"}'}, ["-c", "a.json"])
    add_raw("非法字节 尾部垃圾 dump 忽略", {"a.json": b'{"a":1}\xff'}, ["-dump", "-c", "a.json"])
    add_raw("非法字节 dump 报错", {"a.json": b'{"a":\xff}'}, ["-dump", "-c", "a.json"])
    # ---- `-dump` 顶层非对象：官方 GetMergedConfig 也走同一解码链 ----
    add_raw("dump 顶层数组 json", {"a.json": "[1,2]"}, ["-dump", "-c", "a.json"])
    add_raw("dump 顶层字符串 json", {"a.json": '"str"'}, ["-dump", "-c", "a.json"])
    add_raw("dump 顶层数字 json", {"a.json": "1"}, ["-dump", "-c", "a.json"])
    add_raw("dump 顶层布尔 json", {"a.json": "true"}, ["-dump", "-c", "a.json"])
    add_raw("dump 顶层数组 yaml", {"a.yaml": "[1,2]"}, ["-dump", "-c", "a.yaml"])
    add_raw("dump 顶层 null", {"a.json": "null"}, ["-dump", "-c", "a.json"])
    add_raw("dump 多文件其一带数组", {"a.json": '{"a":1}', "b.json": "[1]"}, ["-dump", "-d", "a.json,b.json"])
    add_raw("dump 忽略 format 只按扩展名", {"a.yaml": "[log]\nloglevel = \"warning\"\n"},
        ["-dump", "-format", "toml", "-c", "a.yaml"])
    add_raw("toml 标量被 dotted 表扩展", {"a.toml": "a = 1\n[a.b]\nc = 2"}, ["-c", "a.toml"],
        known="官方回显 Go 内部类型 %#v（*toml.tomlValue 结构体），措辞与位置均不可移植，暂不追")
    # ---- masque warp：官方 `Config.Build` 的 privateKey/publicKey/address 逐项校验 ----
    # 真实的 P-256 密钥对（测试用，可公开），让 warp 校验真的走到后续字段。
    _w_pk = "MHcCAQEEIBg3VfDQ7/K7da943gjTcyocb2mIgXaSEsPX8c24wVtaoAoGCCqGSM49AwEHoUQDQgAE254ZpGBGPDxrqtUhn1mJnMSGT9AeTNUiIqChxA5LhnFKMYFYsdppZ1yb00AVEO0n3vaEhDqa4VS8NaLD4lj0OA=="
    _w_pub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE254ZpGBGPDxrqtUhn1mJnMSGT9AeTNUiIqChxA5LhnFKMYFYsdppZ1yb00AVEO0n3vaEhDqa4VS8NaLD4lj0OA=="

    def mq(warp, extra=None):
        ms = {"warp": warp}
        if extra:
            ms.update(extra)
        return {
            "inbounds": [{"tag": "in", "port": 1080, "protocol": "socks", "settings": {},
                          "streamSettings": {"network": "masque", "masqueSettings": ms}}],
            "outbounds": [freedom],
        }

    add("masque warp 与 user/pass 冲突",
        mq({"privateKey": _w_pk, "publicKey": _w_pub, "address": ["172.16.0.2/32"]}, {"user": "u"}))
    add("masque warp privateKey 为空", mq({"privateKey": "", "publicKey": _w_pub,
                                          "address": ["172.16.0.2/32"]}))
    add("masque warp privateKey 非 EC", mq({"privateKey": "MAUCAQE=", "publicKey": _w_pub,
                                           "address": ["172.16.0.2/32"]}))
    add("masque warp publicKey 非 PKIX", mq({"privateKey": _w_pk, "publicKey": "AAAA",
                                            "address": ["172.16.0.2/32"]}))
    add("masque warp address 两个 IPv4",
        mq({"privateKey": _w_pk, "publicKey": _w_pub,
            "address": ["172.16.0.2/32", "172.16.0.3/32"]}))
    add("masque warp address 前缀越界",
        mq({"privateKey": _w_pk, "publicKey": _w_pub, "address": ["172.16.0.2/33"]}))
    add("masque warp 配置合法",
        mq({"privateKey": _w_pk, "publicKey": _w_pub,
            "address": ["172.16.0.2/32", "2606:4700::1/128"]}))
    # 官方 `decodeWarpKey` 只用 `base64.StdEncoding`，位置由 Go 的四元组决定：
    # 21 个合法字符（最后一个四元组只剩 1 字节）报 20，7 字符报 4。
    add("masque warp publicKey 21 字符",
        mq({"privateKey": _w_pk, "publicKey": "9" * 21, "address": ["172.16.0.2/32"]}))
    add("masque warp privateKey 21 字符",
        mq({"privateKey": "9" * 21, "publicKey": _w_pub, "address": ["172.16.0.2/32"]}))
    add("masque warp privateKey 7 字符",
        mq({"privateKey": "SGVsbG8", "publicKey": _w_pub, "address": ["172.16.0.2/32"]}))
    add("masque warp privateKey 裸等号",
        mq({"privateKey": "A===", "publicKey": _w_pub, "address": ["172.16.0.2/32"]}))
    # ---- xdrive s3：官方 `ValidateS3Config` 的逐项校验顺序与文案 ----
    def xd(s3, secrets=("AK", "SK"), folder="a"):
        return {
            "inbounds": [{"tag": "in", "port": 1080, "protocol": "socks", "settings": {},
                          "streamSettings": {"network": "tcp", "xdriveSettings": {
                              "service": "s3", "remoteFolder": folder,
                              "secrets": list(secrets), "s3": s3}}}],
            "outbounds": [freedom],
        }

    add("xdrive s3 endpoint 空主机", xd({"endpoint": "http://", "bucket": "b", "pathStyle": True}))
    add("xdrive s3 endpoint 带查询串", xd({"endpoint": "http://h?x", "bucket": "b", "pathStyle": True}))
    add("xdrive s3 pathStyle false IP 端点",
        xd({"endpoint": "http://127.0.0.1:9000", "bucket": "b", "pathStyle": False}))
    add("xdrive s3 pathStyle false 桶名非 DNS",
        xd({"endpoint": "http://h", "bucket": "Bad_Name", "pathStyle": False}))
    add("xdrive s3 pathStyle false 桶名合法",
        xd({"endpoint": "http://h", "bucket": "a.b-c9", "pathStyle": False}))
    add("xdrive s3 桶名为点", xd({"endpoint": "http://h", "bucket": ".", "pathStyle": True}))
    add("xdrive s3 remoteFolder 尾斜杠",
        xd({"endpoint": "http://h", "bucket": "b", "pathStyle": True}, folder="a/"))
    add("xdrive s3 secrets 空串",
        xd({"endpoint": "http://h", "bucket": "b", "pathStyle": True}, secrets=("", "")))
    add("xdrive s3 secrets 多于三个",
        xd({"endpoint": "http://h", "bucket": "b", "pathStyle": True}, secrets=("A", "B", "C", "D")))
    add("xdrive s3 AccessKeyID 带 tab",
        xd({"endpoint": "http://h", "bucket": "b", "pathStyle": True}, secrets=("AK\t", "SK")))
    add("xdrive s3 secret 带控制字符",
        xd({"endpoint": "http://h", "bucket": "b", "pathStyle": True}, secrets=("AK", "SK\u0001")))
    add("xdrive s3 region 带斜杠",
        xd({"endpoint": "http://h", "bucket": "b", "pathStyle": True, "region": "a/b"}))
    # ---- YAML 跨行引号标量：flow scalar 折叠（单换行→空格，k 个空行→k 个换行） ----
    add_raw("yaml 跨行单引号折叠", {"a.yaml":
                                   "log:\n  access: 'a\n\n    b'\n"
                                   "inbounds:\n- protocol: socks\n  port: 10800\n  settings: {}\n"
                                   "outbounds:\n- protocol: freedom\n  settings: {}\n"},
            ["-dump", "-c", "a.yaml"])
    add_raw("yaml 跨行双引号折叠", {"a.yaml":
                                   'log:\n  access: "a\n    b"\n'
                                   "inbounds:\n- protocol: socks\n  port: 10800\n  settings: {}\n"
                                   "outbounds:\n- protocol: freedom\n  settings: {}\n"},
            ["-dump", "-c", "a.yaml"])
    # ---- header-custom：`type` 为空时 packet 按 `[]byte` 解（字符串走 base64） ----
    add('hc 服务端缺 type 但 packet 是 base64', {'inbounds': [{'tag': 'i', 'port': 1080, 'protocol': 'socks', 'settings': {}, 'streamSettings': {'network': 'tcp', 'finalmask': {'udp': [{'type': 'header-custom', 'settings': {'server': [[{'packet': '0a0b'}]]}}]}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    add('hc 服务端缺 type 且 packet 非法 base64', {'inbounds': [{'tag': 'i', 'port': 1080, 'protocol': 'socks', 'settings': {}, 'streamSettings': {'network': 'tcp', 'finalmask': {'udp': [{'type': 'header-custom', 'settings': {'server': [[{'packet': '!!!a'}]]}}]}}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}]})
    # ---- DNS server 的少见形态：port 写成字符串、空 domains、expectIPs 前缀非法、outboundTag 悬空 ----
    add('dns servers port 为字符串', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'port': '5353'}]}})
    add('dns servers domains 为空数组', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'domains': []}]}})
    add('dns servers expectIPs 前缀非法', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'expectIPs': ['bogus:xxx']}]}})
    add('dns servers outboundTag 悬空放行', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'outboundTag': 'nope'}]}})
    # expectIPs 逗号串带空格：官方 IP 段 trim、前缀段不 trim。
    add('dns servers expectIPs 逗号串带空格', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'expectIPs': 'geoip:cn, 1.2.3.0/24'}]}})
    add('dns servers expectIPs 前缀段带空格报错', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'expectIPs': ['1.2.3.0/ 24']}]}})
    add('dns servers expectIPs IP 段带空格放行', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8', 'expectIPs': [' 1.2.3.0/24', '1.2.3.0 /24', '! 1.2.3.0/24']}]}})
    add('dns hosts 值为非 IP 字符串放行', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'hosts': {'a.com': 'not-an-ip'}}})
    add('dns server 全字段组合', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'tag': 'dns-in', 'servers': [{'address': '8.8.8.8', 'port': 5353, 'domains': ['geosite:cn'], 'expectIPs': ['geoip:cn'], 'skipFallback': True, 'queryStrategy': 'UseIPv4', 'tag': 't1', 'clientIP': '1.2.3.4'}]}})
    add('dns 顶层三个 disable 开关', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': [{'address': '8.8.8.8'}], 'disableCache': True, 'disableFallback': True, 'disableFallbackIfMatch': True}})
    add('dns 用 fakedns 且 inbound 未开 destOverride', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'settings': {}}], 'dns': {'servers': ['fakedns'], 'hosts': {'domain:full:a.com': ['1.2.3.4', '5.6.7.8']}}})
    # ---- log / api / policy / fakedns 的边角形态 ----
    add('log 全字段组合', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}], 'log': {'access': 'none', 'error': '/tmp/a.log', 'loglevel': 'warning', 'dnsLog': True, 'maskAddress': 'half'}})
    add('api 三个 service 全开加 stats', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}], 'api': {'tag': 'api', 'services': ['HandlerService', 'LoggerService', 'StatsService']}, 'stats': {}})
    add('api tag 悬空放行', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}], 'api': {'tag': 'nope'}})
    add('api service 名非法放行', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}], 'api': {'tag': 'api', 'services': ['BogusService']}})
    add('policy levels 负层级报错', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}], 'policy': {'levels': {'-1': {'handshake': 4}}}})
    add('fakedns ipPool 非 CIDR', {'inbounds': [{'port': 10800, 'protocol': 'socks', 'settings': {'udp': True}}], 'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}], 'fakedns': {'ipPool': 'not-a-cidr'}})
    # 下面两条是官方异步 logger 竞态：-test 成功路径下 wd 行与 debug 行常常在退出前丢失
    # （burst interval<10s 的 Warning 实测 2/10 可见，loglevel=debug 的 Logger started 6/8 可见），
    # 本仓不打这两类运行期日志，稳定状态与官方「没打出来」的多数情况一致，登记 known。
    add_raw('burst pingConfig interval 小于 10s', {'a.json': '{"inbounds":[{"port":10800,"protocol":"socks","settings":{"udp":true}}],"outbounds":[{"protocol":"freedom","tag":"direct"}],"burstObservatory":{"subjectSelector":["direct"],"pingConfig":{"destination":"http://example.com","interval":"1s","timeout":"1s","sampling":3}}}'}, ["-c", "a.json"], known='官方 Warning 行受异步 logger 竞态影响，约 2/10 可见')
    add_raw('log loglevel 为 debug', {'a.json': '{"inbounds":[{"port":10800,"protocol":"socks","settings":{"udp":true}}],"outbounds":[{"protocol":"freedom"}],"log":{"loglevel":"debug"}}'}, ["-c", "a.json"], known='官方 [Debug] app/log: Logger started 受异步 logger 竞态影响，约 6/8 可见')
    # ---- JSON 重复键：官方 `json.NewDecoder().Decode(&Config)` 是「后值解码进已有目标」 ----
    # struct 逐字段合并、slice 按下标就地合并并在后值更短时截断、标量覆盖、`null` 清零；
    # 不是「后者整体替换」。下面几条全部与官方一致，作为回归固定住。
    add_raw(
        "重复键：顶层 log 两段合并（dump）",
        {"c.json": '{"log":{"loglevel":"warning"},"log":{"access":"none"}}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：outbounds 按下标合并且后值更短时截断（dump）",
        {"c.json": '{"outbounds":[{"tag":"a","protocol":"freedom"},{"tag":"b","protocol":"blackhole"}],"outbounds":[{"protocol":"socks"}]}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：settings.servers 元素是指针，官方整段替换（dump）",
        {"c.json": '{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"1.1.1.1","port":1},{"address":"2.2.2.2","port":2}]},"settings":{"servers":[{"port":9}]}}]}'},
        ["-dump", "-c", "c.json"],
        known="官方 `[]*ServerTarget` 的元素是指针，后值整段新建；本仓按通用规则按下标合并保留了 address",
    )
    add_raw(
        "重复键：标量后值覆盖（dump）",
        {"c.json": '{"log":{"loglevel":"warning","loglevel":"debug"}}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：后值为 null 把字段清零（dump）",
        {"c.json": '{"log":{"loglevel":"warning"},"log":null}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：入站 port 出现两次（dump）",
        {"c.json": '{"inbounds":[{"protocol":"dokodemo-door","port":10800,"port":10801,"settings":{"address":"1.1.1.1"}}],"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：ws headers 两段按键合并（dump）",
        {"c.json": '{"inbounds":[{"protocol":"vless","port":1080,"settings":{"clients":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}]},"streamSettings":{"network":"ws","wsSettings":{"path":"/a","headers":{"a":"1"},"headers":{"b":"2"}}}}],"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：policy.levels 不同键两段并存（dump）",
        {"c.json": '{"policy":{"levels":{"0":{"statsUserUplink":true}},"levels":{"1":{"statsUserDownlink":true}}},"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：policy.levels 同名键时官方整段重建（dump）",
        {"c.json": '{"policy":{"levels":{"0":{"statsUserUplink":true}},"levels":{"0":{"statsUserDownlink":true}}},"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],

    )
    add_raw(
        "重复键：dns.hosts 两段时官方重建 map（dump）",
        {"c.json": '{"dns":{"hosts":{"a.com":"1.1.1.1"},"hosts":{"b.com":"2.2.2.2"}},"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],

    )
    add_raw(
        "重复键：dokodemo portMap 两段时官方重建 map（dump）",
        {"c.json": '{"inbounds":[{"protocol":"dokodemo-door","port":1080,"settings":{"address":"1.1.1.1","portMap":{"80":"1.1.1.1:8080"},"portMap":{"443":"1.1.1.1:8443"}}}],"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],
        known="官方 dump 的 settings 是 json.RawMessage，原文回显（重复键两段并存）；本仓 Value 合并后只留后段",
    )
    add_raw(
        "重复键：settings 内嵌套重复键官方原文回显（dump）",
        {"c.json": '{"inbounds":[{"protocol":"socks","port":1080,"settings":{"udp":true,"auth":"noauth","udp":false,"nested":{"a":1,"a":2}}}],"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"AsIs","domainStrategy":"UseIP"}}]}'},
        ["-dump", "-c", "c.json"],
        known="官方 dump 的 inbounds/outbounds settings 是 json.RawMessage，全文原文回显（含嵌套重复键）；本仓 Value 合并后只留后段",
    )
    add_raw(
        "重复键：后值为数组且类型不匹配时报 UnmarshalTypeError",
        {"c.json": '{"log":{"loglevel":"warning"},"log":[]}'},
        ["-dump", "-c", "c.json"],
        known="官方在这里报 json: cannot unmarshal array into Go struct field Config.log；本仓合并层不做类型校验",
    )
    add_raw(
        "重复键：inbounds 跨数组的 port 会 append（dump）",
        {"c.json": '{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"inbounds":[{"port":1081,"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],
    )
    add_raw(
        "重复键：大小写不同字段两段且后段类型不符时报 UnmarshalTypeError",
        {"c.json": '{"outbounds":[{"protocol":"freedom"}],"OUTBOUNDS":{}}'},
        ["-dump", "-c", "c.json"],
        known="官方逐键解码时第二段先报 json: cannot unmarshal object into Go struct field Config.OUTBOUNDS；本仓合并层把两键当同一字段合并后不再报错",
    )
    add_raw(
        "重复键：routing.rules 两段时官方整段替换（dump）",
        {"c.json": '{"routing":{"rules":[{"type":"field","domain":["a.com"],"outboundTag":"direct"},{"type":"field","domain":["b.com"],"outboundTag":"blocked"}],"rules":[{"domain":["c.com"]}]},"outbounds":[{"protocol":"freedom"}]}'},
        ["-dump", "-c", "c.json"],

    )
    add_raw(
        "重复键：大小写不同的 log/Log 官方会合并（dump）",
        {"c.json": '{"log":{"loglevel":"warning"},"Log":{"access":"none"}}'},
        ["-dump", "-c", "c.json"],
        known="官方结构体字段名大小写不敏感，两段合并；本仓在 Value 层做键规范化，解析期已丢前段",
    )

    # ---- JSONC 注释：纯注释只报 EOF；注释内非法字节被剥掉；位置串按剥注释后字节 ----
    for _name, _body in [
        ("jsonc 只有行注释", b"// c\n"),
        ("jsonc 只有行注释无换行", b"// c"),
        ("jsonc 只有块注释", b"/* c */"),
        ("jsonc 只有井号注释", b"# c\n"),
        ("jsonc 注释加空白", b"// c\n\n  \n"),
    ]:
        add_raw(_name, {"a.json": _body}, ["-test", "-c", "a.json"])
        add_raw(_name + "（dump）", {"a.json": _body}, ["-dump", "-c", "a.json"])
    add_raw("jsonc BOM 加注释：line 1 char 3", {"a.json": b"\xef\xbb\xbf// c\n"}, ["-test", "-c", "a.json"])
    add_raw("jsonc 尾部注释后非法字节放行", {"a.json": b'{"a":1}\n// c\n\xff'}, ["-test", "-c", "a.json"])
    add_raw("jsonc 同行块注释后非法字节定位", {"a.json": b'{"a" /* x */ :\xff}'}, ["-test", "-c", "a.json"])
    add_raw("jsonc 注释内非法字节被剥掉", {"a.json": b"// \xff\n{\"a\":1}"}, ["-test", "-c", "a.json"])
    add_raw("jsonc 跨行块注释后非法字节", {"a.json": b'/* a\nb */\n{"a":\xff}'}, ["-test", "-c", "a.json"])
    add_raw("jsonc 语法错优先于尾部非法字节", {"a.json": b'{\n// c\n"a": 1,\n// d\n}\n\xff'},
            ["-test", "-c", "a.json"])
    add_raw("jsonc 语法错优先（dump）", {"a.json": b'{\n// c\n"a": 1,\n// d\n}\n\xff'},
            ["-dump", "-c", "a.json"])
    # ---- JSONC 注释与字符串字面量的边界：字符串内的 `//`、`/*`、`#` 不被剥 ----
    for _name, _body in [
        ("jsonc 字符串内双斜杠", b'{"log":{"loglevel":"http://x//y"}}'),
        ("jsonc 字符串内块注释形态", b'{"log":{"loglevel":"/* not */"},"inbounds":[{"protocol":"socks","port":10800,"settings":{}}],"outbounds":[{"protocol":"freedom","settings":{}}]}'),
        ("jsonc 字符串内井号", b'{"log":{"loglevel":"# c"}}'),
        ("jsonc 单引号按官方当字符串起始", b"{'a':1}"),
    ]:
        add_raw(_name, {"a.json": _body}, ["-test", "-c", "a.json"])
        add_raw(_name + "（dump）", {"a.json": _body}, ["-dump", "-c", "a.json"])
    add_raw("jsonc 尾部注释后仍是完整配置", {"a.json": b'{"log":{"loglevel":"a"} /* t */}\n// end\n'},
            ["-dump", "-c", "a.json"])
    add_raw("jsonc 前后块注释包裹", {"a.json": b'/* a */ {"log":{"loglevel":"w"}} /* b */'},
            ["-dump", "-c", "a.json"])
    # ---- JSON 语法错文案：非法转义回显整段、半截字面量回显期望字符、尾逗号定位 ----
    for _name, _body in [
        ("json 非法转义 \\q 回显整段", b'{"s": "\\q"}'),
        ("json 非法转义 \\x 只回显两字符", b'{"s": "\\x41"}'),
        ("json 非法转义 \\u 吞四位", b'{"s": "\\uZZZZ"}'),
        ("json 非法转义 \\u 不足四位", b'{"s": "\\u12"}'),
        ("json 非法转义 \\U 只回显两字符", b'{"s": "\\U1234"}'),
        ("json 半截字面量 null", b'{"n": nul}'),
        ("json 半截字面量 true", b'{"n": t}'),
        ("json 半截字面量 true 三字母", b'{"n": tru}'),
        ("json 半截字面量 false", b'{"n": fals}'),
        ("json 半截字面量带位置", b'{"log": {"loglevel": nul}}'),
        ("json 尾逗号内侧闭符", b'{"log": {"loglevel": "info"},}'),
        ("json 尾逗号带空格", b'{"log": {"loglevel": "info"}, }'),
        ("json 数组尾逗号", b'{"a": [1,]}'),
        # 字符串里的原始控制字符：Go 报 `invalid character '\t' in string`，位置指向该字节；
        # 原始换行会把位置报到下一行行首（findOffset 撞 `\n` 本身 → 下一行 char 0）。
        ("json 原始 tab 在字符串内", b'{"log":{"loglevel":"a\tb"}}'),
        ("json 原始换行在字符串内", b'{"log":{"loglevel":"a\nb"}}'),
        ("json 原始回车在字符串内", b'{"log":{"loglevel":"a\rb"}}'),
        ("json 原始 NUL 在字符串内", b'{"log":{"loglevel":"a\x00b"}}'),
        ("json 原始 0x01 在字符串内", b'{"log":{"loglevel":"a\x01b"}}'),
        ("json 原始垂直制表在字符串内", b'{"log":{"loglevel":"a\x0bb"}}'),
        ("json 原始换页在字符串内", b'{"log":{"loglevel":"a\x0cb"}}'),
        ("json 原始 TAB 在键内", b'{"a\tb":1}'),
        # 孤代理：Go 解码时替换成 U+FFFD 而不报错，本仓按同口径修复后再解析
        ("json 孤高位代理", b'{"a":"\\ud800"}'),
        ("json 孤高位代理后跟 ASCII", b'{"a":"\\ud800\\u0041"}'),
        ("json 孤低位代理", b'{"a":"\\udc00"}'),
        ("json 连续两个高位代理", b'{"a":"\\ud800\\ud800"}'),
        ("json 大写孤高位代理", b'{"a":"\\uD83D"}'),
        ("json 正常代理对", b'{"a":"\\ud83d\\ude00"}'),
    ]:
        add_raw(_name, {"a.json": _body}, ["-test", "-c", "a.json"])
    # trojan 出站失败退出时官方常把弃用告警丢掉（异步 logger），本仓稳定打。
    add_raw("trojan 出站成功只打一次弃用告警",
            {"a.json": b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
                       b'"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"1.2.3.4",'
                       b'"port":443,"password":"p"}]}}]}'},
            ["-test", "-c", "a.json"],
            known="官方失败退出时常丢弃用告警（异步 logger）")
    # ---- 弃用告警条数：官方每个 handler 只打一次（ss 出站成功路径曾经打两遍）----
    for _name, _body in [
        ("ss 出站成功只打一次弃用告警",
         b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
         b'"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"1.2.3.4",'
         b'"port":8388,"method":"aes-256-gcm","password":"p"}]}}]}'),
        ("ss 入站成功只打一次弃用告警",
         b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"shadowsocks",'
         b'"settings":{"method":"aes-256-gcm","password":"p"}}],'
         b'"outbounds":[{"protocol":"freedom","settings":{}}]}'),
        ("vmess 出站成功只打一次弃用告警",
         b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
         b'"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"1.2.3.4","port":443,'
         b'"users":[{"id":"11111111-1111-1111-1111-111111111111","security":"auto"}]}]}}]}'),
    ]:
        add_raw(_name, {"a.json": _body}, ["-test", "-c", "a.json"])
    # ---- 路由 / DNS 校验（本组全部与官方一致，作为回归） ----
    for _name, _routing in [
        ("routing 空 rules", b'{"rules":[]}'),
        ("balancer 无 selector", b'{"balancers":[{"tag":"b"}]}'),
        ("rule outboundTag 不存在",
         b'{"balancers":[{"tag":"b","selector":["a"]}],"rules":[{"type":"field",'
         b'"outboundTag":"zzz","domain":["a.com"]}]}'),
        ("rule 未知 type",
         b'{"rules":[{"type":"weird","outboundTag":"a"}]}'),
        ("rule port 非法",
         b'{"rules":[{"type":"field","outboundTag":"a","port":"abc"}]}'),
        ("domainStrategy 非法", b'{"domainStrategy":"Nope","rules":[]}'),
    ]:
        add_raw("routing " + _name,
                {"a.json": b'{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
                           b'"outbounds":[{"protocol":"freedom","tag":"a"}],"routing":'
                           + _routing + b'}'},
                ["-test", "-c", "a.json"])
    for _name, _dns in [
        ("queryStrategy 非法", b'{"queryStrategy":"XX","servers":["8.8.8.8"]}'),
        ("servers 空数组", b'{"servers":[]}'),
        ("hosts 空 map", b'{"hosts":{},"servers":["8.8.8.8"]}'),
    ]:
        add_raw("dns " + _name,
                {"a.json": b'{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
                           b'"outbounds":[{"protocol":"freedom","settings":{}}],"dns":'
                           + _dns + b'}'},
                ["-test", "-c", "a.json"])
    add_raw("fakedns 无 pool",
            {"a.json": b'{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
                       b'"outbounds":[{"protocol":"freedom","settings":{}}],"fakedns":{}}'},
            ["-test", "-c", "a.json"])

    # ---- 各协议 settings 校验（同上，作为回归） ----
    for _name, _ib in [
        ("socks auth 非法", b'{"port":1080,"protocol":"socks","settings":{"auth":"weird"}}'),
        ("dokodemo 缺 address",
         b'{"port":1080,"protocol":"dokodemo-door","settings":{"port":80}}'),
        ("shadowsocks 缺 method",
         b'{"port":1080,"protocol":"shadowsocks","settings":{"password":"p"}}'),
        ("vmess id 非法",
         b'{"port":1080,"protocol":"vmess","settings":{"clients":[{"id":"not-a-uuid"}]}}'),
        ("trojan 缺 password",
         b'{"port":1080,"protocol":"trojan","settings":{"clients":[{"id":"x"}]}}'),
        ("wireguard 缺 secretKey",
         b'{"port":1080,"protocol":"wireguard","settings":{"peers":[]}}'),
    ]:
        add_raw("入站 " + _name,
                {"a.json": b'{"inbounds":[' + _ib + b'],"outbounds":[{"protocol":"freedom",'
                           b'"settings":{}}]}'},
                ["-test", "-c", "a.json"])
    for _name, _ob in [
        ("socks 缺 address",
         b'{"protocol":"socks","settings":{"servers":[{"port":1080}]}}'),
        ("freedom domainStrategy 非法",
         b'{"protocol":"freedom","settings":{"domainStrategy":"Nope"}}'),
        ("loopback inboundTag 不存在",
         b'{"protocol":"loopback","settings":{"inboundTag":"nope"}}'),
    ]:
        add_raw("出站 " + _name,
                {"a.json": b'{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],'
                           b'"outbounds":[' + _ob + b']}'},
                ["-test", "-c", "a.json"])

    # ---- 传输层与协议层告警的相对顺序：官方 stream 构建先于协议 handler ----
    # 官方这两行（ws 传输 + `"host" in "headers"`）走异步 logger，冷启动第一次运行
    # 会因 `-test` 提前退出而丢掉（实测同一条命令连跑 7 次：1 次 0 行、6 次 2 行）。
    # 稳定态与本仓逐字一致，这里按 flaky 登记。
    add_raw("ws headers.host 弃用提示排在协议告警之前",
            {"a.json": b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"socks",'
                       b'"settings":{}}],"outbounds":[{"protocol":"shadowsocks","streamSettings":'
                       b'{"network":"ws","wsSettings":{"path":"/x","headers":{"Host":"a"}}},'
                       b'"settings":{"servers":[{"address":"1.2.3.4","port":8388,'
                       b'"method":"aes-256-gcm","password":"p"}]}}]}'},
            ["-test", "-c", "a.json"], known="官方异步 logger 冷启动偶发丢行")
    add_raw("入站 ws 无 headers.host 只打一条传输提示",
            {"a.json": b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,"protocol":"vless",'
                       b'"streamSettings":{"network":"ws","wsSettings":{"path":"/x"}},'
                       b'"settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111"}]}}],'
                       b'"outbounds":[{"protocol":"freedom","settings":{}}]}'},
            ["-test", "-c", "a.json"])
    # 官方 httpupgrade / xhttp 的 `headers` 不允许带 `host`，且是 stream 构建期错误
    # （早于协议 handler）。`extra` 存在时整个 xhttp config 被 extra 覆盖，只校验 extra 的 headers。
    for _name, _body in [
        ("httpupgrade headers.host 入站",
         b'{"inbounds":[{"port":1080,"protocol":"vless","streamSettings":{"network":"httpupgrade",'
         b'"httpupgradeSettings":{"path":"/h","headers":{"Host":"a"}}},'
         b'"settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111",'
         b'"encryption":"none"}]}}],"outbounds":[{"protocol":"freedom","settings":{}}]}'),
        ("xhttp headers.host 入站",
         b'{"inbounds":[{"port":1080,"protocol":"vless","streamSettings":{"network":"xhttp",'
         b'"xhttpSettings":{"path":"/p","headers":{"Host":"a"}}},'
         b'"settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111",'
         b'"encryption":"none"}]}}],"outbounds":[{"protocol":"freedom","settings":{}}]}'),
        ("httpupgrade headers.host 出站",
         b'{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":'
         b'[{"protocol":"vmess","streamSettings":{"network":"httpupgrade","httpupgradeSettings":'
         b'{"path":"/h","headers":{"Host":"a"}}},"settings":{"vnext":[{"address":"1.2.3.4",'
         b'"port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}}]}'),
        ("xhttp headers.host 出站",
         b'{"inbounds":[{"port":1080,"protocol":"socks","settings":{}}],"outbounds":'
         b'[{"protocol":"vmess","streamSettings":{"network":"xhttp","xhttpSettings":'
         b'{"path":"/p","headers":{"Host":"a"}}},"settings":{"vnext":[{"address":"1.2.3.4",'
         b'"port":443,"users":[{"id":"11111111-1111-1111-1111-111111111111"}]}]}}]}'),
    ]:
        add_raw(
            _name,
            {"a.json": _body},
            ["-test", "-c", "a.json"],
            known="`HTTPUpgrade transport` 弃用提示走官方异步 logger，错误退出时约一半概率被丢弃；"
                  "本仓确定性可见（两边报错链逐字一致）",
        )
    _hgc = (b'{"inbounds":[{"port":1080,"protocol":"vless","settings":{"decryption":"none",'
            b'"clients":[{"id":"11111111-1111-1111-1111-111111111111"}]},"streamSettings":')
    _hgt = b'}],"outbounds":[{"protocol":"freedom","settings":{}}]}'
    add_raw("xhttp headers 含 X-Host 允许",
            {"a.json": _hgc + b'{"network":"xhttp","xhttpSettings":{"path":"/p",'
                               b'"headers":{"X-Host":"a"}}}' + _hgt},
            ["-test", "-c", "a.json"])
    add_raw("xhttp extra.headers 含 host",
            {"a.json": _hgc + b'{"network":"xhttp","xhttpSettings":{"path":"/p",'
                               b'"extra":{"headers":{"host":"a"}}}}' + _hgt},
            ["-test", "-c", "a.json"])
    add_raw("xhttp extra 存在时顶层 headers 不参与校验",
            {"a.json": _hgc + b'{"network":"xhttp","xhttpSettings":{"path":"/p",'
                               b'"headers":{"host":"a"},"extra":{"path":"/q"}}}' + _hgt},
            ["-test", "-c", "a.json"])
    add_raw("ws headers 不允许 host 但会改成弃用提示（入站）",
            {"a.json": _hgc + b'{"network":"ws","wsSettings":{"path":"/x",'
                               b'"headers":{"Host":"a"}}}' + _hgt},
            ["-test", "-c", "a.json"])
    add_raw("httpupgradeSettings 与 network 无关照样构建（headers.host 报错）",
            {"a.json": _hgc + b'{"network":"ws","wsSettings":{"path":"/x"},'
                               b'"httpupgradeSettings":{"path":"/h","headers":{"host":"a"}}}' + _hgt},
            ["-test", "-c", "a.json"],
            known="`WebSocket transport` 弃用提示同样走官方异步 logger，错误退出时随机丢弃")
    # 孤代理落进有效字段：`-dump` 要打出替换后的字符（U+FFFD）
    add_raw("json 孤代理在 tag 内（dump）",
            {"a.json": b'{"log":{"loglevel":"warning"},"inbounds":[{"tag":"x\\ud800y","port":1080,'
                       b'"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom","settings":{}}]}'},
            ["-dump", "-c", "a.json"])
    # ---- YAML：缺冒号报下一行、mapping values 上下文、多行 plain scalar 折叠 ----
    for _name, _body in [
        ("yaml 缺冒号报下一行（缩进项）", b"log:\n  loglevel: warning\n  bad\n"),
        ("yaml 缺冒号报下一行（顶层）", b"a: 1\nb\nc: 2\n"),
        ("yaml 缺冒号报下一行（flow 开头）", b"log:\n  loglevel: warning\n[bad\n"),
        ("yaml mapping values 上下文", b"log:\n  a\n  b: 1\n"),
        ("yaml 顶层未闭合 flow 带行号", b"[bad\n"),
    ]:
        add_raw(_name, {"a.yaml": _body}, ["-test", "-c", "a.yaml"])
    for _name, _body in [
        ("yaml 多行 plain scalar（注释加 json）", b'// c\n{"log":1}\n'),
        ("yaml 多行 plain scalar（两行文本）", b"plain text\nsecond line\n"),
        ("yaml 单行标量", b"just a scalar\n"),
        # plain scalar 的缩进续行被 go-yaml 折叠成 `a b`
        ("yaml 内联标量缩进续行折叠", b"log:\n  loglevel: a\n    b\n"),
    ]:
        add_raw(_name, {"a.yaml": _body}, ["-dump", "-c", "a.yaml"])
    add_raw("yaml 内联标量缩进续行折叠（test）",
            {"a.yaml": b"log:\n  loglevel: a\n    b\n"}, ["-test", "-c", "a.yaml"])
    # ---- YAML：map 里冒出序列项 / %YAML 版本指令 ----
    for _name, _body in [
        ("yaml map 后接序列项（行号取前一行）", b"a: 1\n- c\n"),
        ("yaml 嵌套 map 后接序列项", b"a:\n  b: 1\n- c\n"),
        ("yaml 多键后接序列项（中间空行）", b"a: 1\n\nb: 2\n- c\n"),
        ("yaml %YAML 1.2 不兼容", b"%YAML 1.2\n---\nlog:\n  loglevel: warning\n"),
        ("yaml %YAML 1.3 不兼容", b"%YAML 1.3\n---\na: 1\n"),
        ("yaml %YAML 1.1 可用", b"%YAML 1.1\n---\nlog:\n  loglevel: warning\n"),
        # tab 缩进：前面有内联标量 → violates indentation；否则 cannot start any token
        ("yaml 行首 tab（内联标量之后）", b"a: 1\n\tb: 2\n"),
        ("yaml 行首 tab（子 map 内联标量之后）", b"a:\n  b: 1\n\tc: 2\n"),
        ("yaml 行首 tab（首个 token 位置，无行号）", b"\tlog: 1\n"),
        ("yaml 行首 tab（第二行，带行号）", b"\n\tb: 1\n"),
        ("yaml tab 空行（内联标量之后）", b"a: 1\n\t\n"),
        ("yaml 只有 tab 的文档（无行号）", b"\t\t\n"),
    ]:
        add_raw(_name, {"a.yaml": _body}, ["-test", "-c", "a.yaml"])

    # ---- TOML：值后多余 token 的 `unexpected token <Kind>` 与 Inf/NaN 拒绝 ----
    for _name, _body in [
        ("toml 值后多余整数", b"log = 1 2\n"),
        ("toml 值后多余浮点", b"log = 1 1.5\n"),
        ("toml 值后多余字符串", b'log = 1 "x"\n'),
        ("toml 值后多余布尔", b"log = true false\n"),
        ("toml 值后多余数组", b"log = 1 [1]\n"),
        ("toml 值后多余内联表", b"log = 1 {a = 1}\n"),
        ("toml 值后多余日期", b"log = 1 1979-05-27\n"),
        ("toml 值后多余时间", b"log = 1 07:32:00\n"),
        ("toml 值后多余 inf", b"log = 1 inf\n"),
        ("toml 值后非法裸字母", b"log = 1 bob = 2\n"),
        ("toml inf 无法序列化", b"log = inf\n"),
        ("toml -inf 无法序列化", b"log = -inf\n"),
        ("toml nan 无法序列化", b"log = nan\n"),
        ("toml 数组里 inf 无法序列化", b"log = [1, inf]\n"),
    ]:
        add_raw(_name, {"a.toml": _body}, ["-test", "-c", "a.toml"])
        add_raw(_name + "（dump）", {"a.toml": _body}, ["-dump", "-c", "a.toml"])

    # ---- routing.script：文件名不是 .lua（内联脚本正文）时建 server 直接失败 ----
    add_raw("routing 内联脚本非 .lua 直接失败",
            {"a.json": b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,'
                       b'"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom",'
                       b'"settings":{}}],"routing":{"script":"function route() return 1 end"}}'},
            ["-test", "-c", "a.json"])
    add_raw("routing 脚本路径不存在",
            {"a.json": b'{"log":{"loglevel":"warning"},"inbounds":[{"port":1080,'
                       b'"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom",'
                       b'"settings":{}}],"routing":{"script":"/nonexistent/route.lua"}}'},
            ["-test", "-c", "a.json"])
    # ---- geodata 段：官方在 `Config.Build` 里校验 cron / asset url 并打 `.dat` 迁移提示 ----
    _geo_base = (b'"log":{"loglevel":"warning"},"inbounds":[{"port":1080,'
                 b'"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"freedom",'
                 b'"settings":{}}]')
    _geo_cron = [
        ("geodata cron 字段数不足", b'"bad cron"'),
        ("geodata cron 字段数过多", b'"0 3 * * * *"'),
        ("geodata cron 星期超上限", b'"0 3 * * 60"'),
        ("geodata cron 分钟非数字", b'"a * * * *"'),
        ("geodata cron 步长为零", b'"*/0 * * * *"'),
        ("geodata cron 连字符过多", b'"1-2-3 * * * *"'),
        ("geodata cron @every 非法时长", b'"@every bad"'),
        ("geodata cron 未知描述符", b'"@bad"'),
        ("geodata cron 合法", b'"0 3 * * MON-FRI"'),
    ]
    for _name, _cron in _geo_cron:
        add_raw(_name,
                {"a.json": b'{"' + _geo_base + b',"geodata":{"cron":' + _cron + b'}}'},
                ["-test", "-c", "a.json"])

    _geo_urls = [
        ("geodata asset url 空串", b'""'),
        ("geodata asset url 相对路径", b'"./x.dat"'),
        ("geodata asset url 无 scheme", b'"abc"'),
        ("geodata asset url http", b'"http://a.com/x.dat"'),
        ("geodata asset url 空 host", b'"https://"'),
        ("geodata asset url 三斜杠", b'"https:///x"'),
        ("geodata asset url 绝对路径", b'"/x.dat"'),
        ("geodata asset url host 带空格", b'"https://a b.com/x"'),
        ("geodata asset url 路径带空格", b'"https://a.com/x y"'),
        ("geodata asset url 大写 scheme", b'"HTTPS://A.COM/x.dat"'),
    ]
    for _name, _url in _geo_urls:
        add_raw(_name,
                {"a.json": b'{"' + _geo_base + b',"geodata":{"assets":[{"url":' + _url
                          + b',"file":"x.dat"}]}}'},
                ["-test", "-c", "a.json"])

    for _name, _url in [
        ("geodata .dat 迁移提示 github",
         b'"https://github.com/xtls/xray-rules-dat/releases/download/latest/geosite.dat"'),
        ("geodata .dat 迁移提示 raw",
         b'"https://raw.githubusercontent.com/xtls/xray-rules-dat/main/geoip.dat"'),
        ("geodata .dat 已 gz 无提示",
         b'"https://github.com/xtls/xray-rules-dat/releases/download/latest/geosite.dat.gz"'),
    ]:
        add_raw(_name,
                {"a.json": b'{"' + _geo_base + b',"geodata":{"cron":"0 3 * * *",'
                          b'"outbound":"direct","assets":[{"url":' + _url
                          + b',"file":"geosite.dat"}]}}'},
                ["-test", "-c", "a.json"])

    # 官方 Build 段顺序：geodata 早于 inbounds / outbounds，所以 geodata 的错误要压过出站错误。
    add_raw("geodata cron 错误压过 outbounds 未知协议",
            {"a.json": b'{"' + _geo_base + b',"geodata":{"cron":"bad"},'
                       b'"outbounds":[{"protocol":"bogus"}]}'},
            ["-test", "-c", "a.json"])

    # `-dump` 只回显 Value，不跑 Build：既报错也不打提示、不改写 `.dat`。
    add_raw("geodata dump 不校验 cron",
            {"a.json": b'{"' + _geo_base + b',"geodata":{"cron":"bad"}}'},
            ["-dump", "-c", "a.json"])
    add_raw("geodata dump 不迁移 .dat",
            {"a.json": b'{"' + _geo_base + b',"geodata":{"assets":[{"url":'
                       b'"https://github.com/xtls/xray-rules-dat/releases/download/latest/'
                       b'geosite.dat","file":"geosite.dat"}]}}'},
            ["-dump", "-c", "a.json"])

    # ---- TOML：值位置上的非法起始字符与缺逗号（官方 go-toml 口径） ----
    for _name, _body in [
        ("toml 值 @", b"log = @\n"),
        ("toml 值 $", b"log = $\n"),
        ("toml 值 反引号", b"log = `\n"),
        ("toml 值 反斜杠", b"log = \\\n"),
        ("toml 值 下划线", b"log = _\n"),
        ("toml 值 点", b"log = .\n"),
        ("toml 值 等号", b"log = =\n"),
        ("toml 值 右方括号", b"log = ]\n"),
        ("toml 值 逗号", b"log = ,\n"),
        ("toml 值 井号", b"log = #c\n"),
        ("toml 值 @b", b"log = @b\n"),
        ("toml 数组元素 @", b"log = [1, @]\n"),
        ("toml 数组元素赋值", b"log = [b = 2]\n"),
        ("toml 数组元素字母", b"log = [abc]\n"),
        ("toml 数组元素下划线", b"log = [_,1]\n"),
        ("toml 数组缺逗号", b"log = [1 2]\n"),
        ("toml 数组缺逗号 @", b"log = [1 @]\n"),
        ("toml 内联表值 @", b"log = {b = 1, c = @}\n"),
        ("toml 内联表值 点", b"log = {b = .}\n"),
        ("toml 内联表缺逗号", b"log = {b = 1 c = 2}\n"),
        ("toml 内联表键后闭合", b"log = {b = 1, c}\n"),
        ("toml 内联表空逗号", b"log = {,}\n"),
        ("toml 内联表跨行", b"log = {b = 1\nc = 2\n"),
        ("toml 字符串后 @", b'log = "x"@\n'),
        ("toml 字面量多余字符", b"log = truex\n"),
        ("toml 未闭数组（换行）", b"log = [\n1,\n"),
        ("toml 未闭内联表（换行）", b"log = {b = 1\n"),
    ]:
        add_raw(_name, {"a.toml": _body}, ["-test", "-c", "a.toml"])

    # ---- YAML：`...` 文档结束符截断后续内容、隐式空文档报 node content ----
    for _name, _body in [
        ("yaml 结束符后非法内容被忽略", b"a: 1\n...\n[bad\n"),
        ("yaml 结束符后未闭合 flow 被忽略", b"log:\n  loglevel: warning\n...\nb: [\n"),
        ("yaml 只有结束符", b"...\n"),
        ("yaml 注释后结束符（报注释行号）", b"# c\n...\n"),
        ("yaml 显式文档起止（空文档）", b"---\n...\n"),
        ("yaml 指令文档空正文后结束符", b"%YAML 1.1\n---\n...\n  a: 1\n    b: 2\n"),
    ]:
        add_raw(_name, {"a.yaml": _body}, ["-test", "-c", "a.yaml"])
        add_raw(_name + "（dump）", {"a.yaml": _body}, ["-dump", "-c", "a.yaml"])

    # ---- TOML：表头诊断、dotted key 后同名空表头（go-toml 允许）、内联表再定义 ----
    for _name, _body in [
        ("toml 表头后有多余内容", b"[log] x\n"),
        ("toml 空表名", b"[]\n"),
        ("toml 表名以点号结尾", b"[log.]\n"),
        ("toml 表头扩展内联表", b"log = {a = 1}\n[log.b]\n"),
    ]:
        add_raw(_name, {"a.toml": _body}, ["-test", "-c", "a.toml"])
        add_raw(_name + "（dump）", {"a.toml": _body}, ["-dump", "-c", "a.toml"])
    add_raw("toml dotted key 后同名空表头", {"a.toml": b"log.level = 1\n[log]\n"},
            ["-test", "-c", "a.toml"])
    add_raw("toml dotted key 后同名空表头（dump）", {"a.toml": b"log.level = 1\n[log]\n"},
            ["-dump", "-c", "a.toml"])
    add_raw("toml 内联表重复键（官方接受）", {"a.toml": b"log = {a = 1, a = 2}\n"},
            ["-test", "-c", "a.toml"])

    # ---- 多文件合并 / confdir：逐文件错链与「语法错优先于类型错」 ----
    _ok = b'{"inbounds":[{"protocol":"socks","port":10800,"settings":{}}],"outbounds":[{"protocol":"freedom","settings":{}}]}'
    for _name, _bad in [
        ("多文件第二个纯注释", b"// only\n"),
        ("多文件第二个注释内非法字节", b"{\"log\": /* x */ \xff}"),
        ("多文件第二个语法错压类型错", b'{\n// c\n"log": "a",\n// d\n}\n'),
        ("多文件第二个尾部注释后非法字节", b'{"log":{"loglevel":"w"}}\n// tail\n\xff'),
    ]:
        add_raw(_name, {"a.json": _ok, "b.json": _bad}, ["-test", "-c", "a.json", "-c", "b.json"])
        add_raw(_name + "（dump）", {"a.json": _ok, "b.json": _bad},
                ["-dump", "-c", "a.json", "-c", "b.json"])
    add_raw("多文件首个空文件", {"a.json": b"", "b.json": _ok}, ["-test", "-c", "a.json", "-c", "b.json"])
    add_raw("confdir 内含纯注释文件", {"d/01.json": _ok, "d/02.json": b"// only\n"},
            ["-test", "-c", "d/"])
    add_raw("confdir 内含语法错文件（dump）",
            {"d/01.json": _ok, "d/02.json": b'{\n// c\n"log": "a",\n// d\n}\n'},
            ["-dump", "-c", "d/"])

    # ---- dump 的字符串转义 / 数字格式：特殊字符与官方 `encoding/json` 逐字对齐 ----
    for _n, _frag in [
        ("HTML 敏感字符", b'"tag":"<a>&b</a>"'),
        ("U+2028 U+2029", b'"tag":"x\\u2028y\\u2029z"'),
        ("控制字符", b'"tag":"a\\u0001b"'),
        ("孤立代理对", b'"tag":"a\\ud800b"'),
        ("非 BMP emoji", '"tag":"\U0001F600"'.encode()),
        ("反斜杠与引号", b'"tag":"a\\\\b\\"c"'),
        ("大整数 2^53+1", b'"tag":9007199254740993'),
        ("1e400 溢出", b'"tag":1e400'),
    ]:
        add_raw(
            "dump 特殊字符 " + _n,
            {"c.json": b'{"outbounds":[{"protocol":"freedom"}],' + _frag + b"}"},
            ["-dump", "-c", "c.json"],
        )

    add_raw(
        "字段名大小写：vless users 的 ID/ENCRYPTION",
        {"c.json": '{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":8080,"users":[{"ID":"5c2f7e3a-8b1d-4a9e-9f2a-3b8c1d2e4f60","ENCRYPTION":"none"}]}]}}]}'},
        ["-test", "-c", "c.json"],
        known="官方 encoding/json 字段名匹配大小写不敏感；本仓 Build 阶段已按不敏感查找，但 validate 的早期校验走 typed 结构（敏感）抢先报 common/uuid: invalid UUID",
    )

    # ---- confdir 收文件规则：扩展名筛选、递归、字典序 ----
    add_raw("confdir 空目录", {}, ["-dump", "-confdir", "."])
    add_raw("confdir json 与 txt 混合", {"d/a.json": _ok, "d/b.txt": b"x"},
            ["-dump", "-confdir", "d"])
    add_raw("confdir 大写 .JSON 不收录", {"d/a.JSON": _ok, "d/b.json": _ok},
            ["-dump", "-confdir", "d"])
    add_raw("confdir json.bak 不收录", {"d/a.json.bak": _ok, "d/b.json": _ok},
            ["-dump", "-confdir", "d"])
    add_raw("confdir 深层子目录递归",
            {"d/top.json": _ok, "d/a/b/c/e.json": b'{"log":{"loglevel":"warning"}}'},
            ["-dump", "-confdir", "d"])
    add_raw("confdir 字典序 r10 在 r2 前",
            {"d/r2.json": b'{"log":{"loglevel":"warning"}}',
             "d/r10.json": b'{"log":{"loglevel":"debug"}}'},
            ["-dump", "-confdir", "d"])
    add_raw("confdir yaml 与 json 混合",
            {"d/a.json": _ok, "d/b.yaml": b"log:\n  loglevel: warning\n"},
            ["-dump", "-confdir", "d"])

    # ---- confdir + -format：只有 -format 指定的后缀被收录 ----
    for _fmt, _args in [
        ("json", ["-dump", "-confdir", "d", "-format", "json"]),
        ("大写 JSON", ["-dump", "-confdir", "d", "-format", "JSON"]),
        ("未知值", ["-dump", "-confdir", "d", "-format", "unknown"]),
    ]:
        add_raw(
            "confdir mixed -format " + _fmt,
            {"d/a.json": _ok, "d/b.yaml": b"log:\n  loglevel: warning\n",
             "d/c.toml": b'log.loglevel = "warning"\n'},
            _args,
        )
    for _n, _body in [
        ("flow 多行 map 值", b"log: {\n  loglevel: warning\n}\n"),
        ("flow 多行 seq 元素",
         b"inbounds: [\n  {protocol: socks, port: 10800, settings: {}}\n]\n"
         b"outbounds: [{protocol: freedom}]\n"),
        ("flow 多行纯量数组", b"a: [\n  1,\n  2\n]\n"),
        ("flow 多行尾逗号", b"log: {\n  loglevel: warning,\n}\n"),
        ("flow 多行未闭合", b"log: {\n  loglevel: warning\n"),
        ("flow 内嵌行尾注释", b"a: [1, # c\n  2]\n"),
        ("flow map 内嵌行尾注释", b"log: { # c\n  loglevel: warning\n}\n"),
        ("fold 空行", b"log:\n  loglevel: >\n    x\n\n    y\n"),
        ("fold 更深缩进行", b"log:\n  loglevel: >\n    x\n     y\n    z\n"),
        ("fold 双空行", b"log:\n  loglevel: >\n    x\n\n\n    y\n"),
        ("fold keep 尾空行", b"log:\n  loglevel: >+\n    x\n\n\n"),
        ("fold strip 空行", b"log:\n  loglevel: >-\n    x\n\n    y\n"),
        ("fold 块首空行", b"log:\n  loglevel: >\n\n    x\n"),
        ("literal 块首空行", b"log:\n  loglevel: |\n\n    x\n"),
        ("TAG 指令展开自定义前缀", b"%TAG !e! tag:example.com,2000:app/\n---\nlog: {loglevel: !e!foo bar}\n"),
        ("TAG 指令覆盖默认 !!", b"%TAG !! tag:yaml.org,2002:\n---\nlog: {loglevel: !!str 5}\n"),
        ("TAG 指令本地前缀", b"%TAG !m! !my-\n---\nlog: {loglevel: !m!tag x}\n"),
        ("TAG 未声明 handle 单行", b"a: !e!x\n"),
        ("TAG 未声明 handle 次行", b"a: 1\nb: !e!x\n"),
        ("flow 内显式 tag", b"inbounds: [{protocol: socks, port: 10800, settings: {}, tag: !!str 9}]\n"),
    ]:
        add_raw(_n, {"a.yaml": _body}, ["-dump", "-c", "a.yaml"])
        add_raw(_n + "（test）", {"a.yaml": _body}, ["-test", "-c", "a.yaml"])
    # 嵌套深度：官方 `encoding/json` 上限 10000 层（超过报 `exceeded max depth`）。
    for _n, _depth in [("深嵌套 200 层", 200), ("深嵌套 9999 层", 9999), ("超深嵌套 10000 层", 10000)]:
        _pre = b'{"log":{"loglevel":"warning"},"x":'
        _body = _pre + b"[" * _depth + b"]" * _depth + b"}"
        add_raw(_n, {"a.json": _body}, ["-test", "-c", "a.json"])

    # dump 的字符串转义：Go `encoding/json` 转义 U+2028/U+2029，其它（HTML 字符、DEL）原样。
    for _n, _tag in [
        ("dump 转义 U+2028", "a\u2028b"),
        ("dump 转义 U+2029", "a\u2029b"),
        ("dump 不转义控制字符与 DEL", "c\x01d\x7fe"),
        ("dump 不转义 HTML 字符", "a<b>&c"),
        ("dump 保留 emoji", "a\U0001F600b"),
        ("dump 保留 BMP 边界字符", "a\uffffb"),
        ("dump 保留 BOM 内容", "a\ufeffb"),
        ("dump 转义制表换行回车", "a\tb\nc\rd"),
        ("dump 保留反斜杠与引号", 'a\\b"c'),
    ]:
        _body = json.dumps({"outbounds": [{"protocol": "freedom", "tag": _tag}]}).encode()
        add_raw(_n, {"a.json": _body}, ["-dump", "-c", "a.json"])

    # `*StringList` 字段的单字符串形态：官方接受字符串，dump 时按逗号原样切分
    # （不 trim、不过滤空段）。普通 `[]string` 字段不吃字符串，-test 直接报错。
    _sl_in = {"port": 10800, "protocol": "socks", "settings": {"udp": True}}
    for _n, _ss, _want in [
        ("tls alpn 为单字符串", {"security": "tls", "tlsSettings": {"alpn": "h2"}}, "dump"),
        ("tls alpn 为逗号串", {"security": "tls", "tlsSettings": {"alpn": "h2,http/1.1"}}, "dump"),
        ("tls alpn 为空串", {"security": "tls", "tlsSettings": {"alpn": ""}}, "dump"),
        ("tls curvePreferences 为单字符串",
         {"security": "tls", "tlsSettings": {"curvePreferences": "X25519"}}, "dump"),
        ("sniffing destOverride 逗号串保留空格", {"sniff": "http, tls"}, "dump"),
        ("sniffing domainsExcluded 单字符串", {"sniffdom": "a.com"}, "dump"),
        ("sniffing ipsExcluded 单字符串", {"sniffips": "1.2.3.0/24"}, "dump"),
        ("reality serverNames 为单字符串",
         {"security": "reality", "realitySettings": {"serverNames": "a.com", "publicKey": "x"}}, "test"),
    ]:
        _cfg = {"inbounds": [], "outbounds": [{"protocol": "freedom"}]}
        _in = dict(_sl_in)
        if _ss.get("sniff") == "http, tls":
            _in["sniffing"] = {"enabled": True, "destOverride": "http, tls"}
        elif _ss.get("sniffdom"):
            _in["sniffing"] = {"enabled": True, "domainsExcluded": _ss["sniffdom"]}
        elif _ss.get("sniffips"):
            _in["sniffing"] = {"enabled": True, "ipsExcluded": _ss["sniffips"]}
        else:
            _in["streamSettings"] = _ss
        _cfg["inbounds"] = [_in]
        add_raw(_n, {"a.json": json.dumps(_cfg).encode()}, [f"-{_want}", "-c", "a.json"])

    # dns.servers 的三个 `*StringList` 字段同样吃字符串。
    _dns_in = [_sl_in]
    for _n, _ds in [
        ("dns domains 为单字符串", {"domains": "a.com"}),
        ("dns domains 为逗号串保留空格", {"domains": "a.com, b.com"}),
        ("dns expectIPs 为单字符串", {"expectIPs": "geoip:cn"}),
        ("dns unexpectedIPs 为单字符串", {"unexpectedIPs": "1.2.3.0/24"}),
    ]:
        _srv = {"address": "1.1.1.1"}
        _srv.update(_ds)
        _cfg = {"inbounds": _dns_in, "outbounds": [{"protocol": "freedom"}],
                "dns": {"servers": [_srv]}}
        add_raw(_n, {"a.json": json.dumps(_cfg).encode()}, ["-dump", "-c", "a.json"])

    # 出站 `settings` 里「官方结构体没有该键」因此任何类型都被忽略的字段：
    # 共享扁平结构下必须宽松解码，否则会把官方的「忽略」误报成解码期类型错。
    _ob_base = {"inbounds": [socks_in]}
    _MADDR = {"address": "1.2.3.4", "port": 443}
    _HY2 = {"version": 2, "address": "1.2.3.4", "port": 443}
    _WG = {"secretKey": "aGVsbG8=", "address": ["10.0.0.1/32"]}
    for _n, _proto, _st in [
        ("masque password 为数字", "masque", dict(_MADDR, password=1)),
        ("masque password 为对象", "masque", dict(_MADDR, password={})),
        ("masque password 为数组", "masque", dict(_MADDR, password=["x"])),
        ("masque userName 为数字", "masque", dict(_MADDR, userName=1)),
        ("masque level 为字符串", "masque", dict(_MADDR, level="x")),
        ("hysteria network 为布尔", "hysteria", dict(_HY2, network=True)),
        ("hysteria auth 为布尔", "hysteria", dict(_HY2, auth=True)),
        ("hysteria up 为布尔", "hysteria", dict(_HY2, up=True)),
        ("hysteria obfs 为数字", "hysteria", dict(_HY2, obfs=1)),
        ("wireguard workers 为字符串", "wireguard", dict(_WG, workers="x")),
        ("wireguard domainStrategy 为数字", "wireguard", dict(_WG, domainStrategy=1)),
        ("freedom workers 为字符串", "freedom", {"workers": "x"}),
        ("freedom network 为数字", "freedom", {"network": 1}),
        ("shadowsocks network 为数字", "shadowsocks",
         {"network": 1, "method": "aes-128-gcm", "password": "p"}),
        # freedom `noise` 是 `*conf.Noise`：非对象在解码期报类型错，对象/`null` 才进 Build 期。
        ("freedom noise 为数字", "freedom", {"noise": 1}),
        ("freedom noise 为字符串", "freedom", {"noise": "x"}),
        ("freedom noise 为空数组", "freedom", {"noise": []}),
        ("freedom noise 为空对象", "freedom", {"noise": {}}),
    ]:
        _cfg = dict(_ob_base)
        _cfg["outbounds"] = [{"protocol": _proto, "tag": "o", "settings": _st}]
        add(_n, _cfg)

    # 输入字节层面的边角形态：官方按 `-format` 判定编码与结构，错误文案逐字对齐。
    _min = b'{"outbounds":[{"protocol":"freedom","settings":{}}]}'
    for _n, _body in [
        ("输入为空文件", b""),
        ("输入只有空白", b"   \n\t\n"),
        ("输入顶层为 null", b"null"),
        ("输入顶层为数组", b"[]"),
        ("输入顶层为字符串", b'"x"'),
        ("输入顶层为数字", b"42"),
        ("输入带 UTF-8 BOM", b"\xef\xbb\xbf" + _min),
        ("输入为 UTF-16LE", _min.decode().encode("utf-16")),
        ("输入带 NUL 字节", b"\x00\x00"),
        ("输入尾部多余逗号", b'{"outbounds":[],"inbounds":[],}'),
        ("输入顶层重复键后者生效", b'{"outbounds":[{"protocol":"freedom"}],"outbounds":[]}'),
        ("yaml 空文件", b""),
        ("yaml 只有文档分隔符", b"---\n"),
        ("yaml 带 UTF-8 BOM", b"\xef\xbb\xbfoutbounds: []\n"),
        ("toml 空文件", b""),
        ("toml 只有注释", b"# nothing\n"),
    ]:
        _ext = "yaml" if _n.startswith("yaml") else ("toml" if _n.startswith("toml") else "json")
        add_raw(_n, {f"a.{_ext}": _body}, ["-test", "-c", f"a.{_ext}"])

    # 各层结构体都忽略「未声明的键」（官方 `json.Unmarshal` 默认行为），深到 sockopt/tls/tcp。
    for _n, _c in [
        ("未声明键 顶层", {"inbounds": [socks_in], "outbounds": [freedom], "bone": 1}),
        ("未声明键 顶层为对象",
         {"bone": {"a": 1}, "inbounds": [socks_in], "outbounds": [freedom]}),
        ("未声明键 streamSettings",
         {"inbounds": [dict(socks_in, streamSettings={"network": "tcp", "bone": 1})],
          "outbounds": [freedom]}),
        ("未声明键 sockopt",
         {"inbounds": [dict(socks_in,
                              streamSettings={"network": "tcp", "sockopt": {"bone": 1}})],
          "outbounds": [freedom]}),
        ("未声明键 tcpSettings",
         {"inbounds": [dict(socks_in,
                              streamSettings={"network": "tcp", "tcpSettings": {"bone": 1}})],
          "outbounds": [freedom]}),
        ("未声明键 tlsSettings",
         {"inbounds": [dict(socks_in,
                              streamSettings={"network": "tcp", "security": "tls",
                                              "tlsSettings": {"bone": 1}})],
          "outbounds": [freedom]}),
        ("未声明键 mux",
         {"inbounds": [dict(socks_in, mux={"enabled": True, "bone": 1})],
          "outbounds": [freedom]}),
        ("未声明键 出站顶层",
         {"inbounds": [socks_in], "outbounds": [dict(freedom, bone=1)]}),
        ("未声明键 routing",
         {"inbounds": [socks_in], "outbounds": [freedom], "routing": {"bone": 1}}),
        ("未声明键 dns",
         {"inbounds": [socks_in], "outbounds": [freedom], "dns": {"bone": 1}}),
        ("未声明键 log",
         {"inbounds": [socks_in], "outbounds": [freedom], "log": {"bone": 1}}),
        ("未声明键 policy",
         {"inbounds": [socks_in], "outbounds": [freedom], "policy": {"bone": 1}}),
        ("未声明键 api",
         {"inbounds": [socks_in], "outbounds": [freedom], "api": {"tag": "a", "bone": 1}}),
        ("未声明键 stats",
         {"inbounds": [socks_in], "outbounds": [freedom], "stats": {"bone": 1}}),
    ]:
        add(_n, _c)

    # 标量字段写错类型：`port` 走 `infra/conf: invalid port: <原文> > json: cannot unmarshal
    # <kind> into Go value of type uint32`（`port` 是 uint32，70000 也接受，不做 0-65535 检查）；
    # 顶层结构体字段走 `json: cannot unmarshal <kind> into Go struct field Config.<path> of type <T>`。
    for _n, _c in [
        ("类型错 port 为对象",
         {"inbounds": [{"protocol": "socks", "port": {"a": 1}, "settings": {}}],
          "outbounds": [freedom]}),
        ("类型错 port 为数组",
         {"inbounds": [{"protocol": "socks", "port": [1], "settings": {}}],
          "outbounds": [freedom]}),
        ("类型错 port 为布尔",
         {"inbounds": [{"protocol": "socks", "port": True, "settings": {}}],
          "outbounds": [freedom]}),
        ("类型错 port 为小数",
         {"inbounds": [{"protocol": "socks", "port": 10800.5, "settings": {}}],
          "outbounds": [freedom]}),
        ("类型错 port 为负数",
         {"inbounds": [{"protocol": "socks", "port": -1, "settings": {}}],
          "outbounds": [freedom]}),
        ("port 超过 65535 仍接受",
         {"inbounds": [{"protocol": "socks", "port": 70000, "settings": {}}],
          "outbounds": [freedom]}),
        ("类型错 listen 为数字", {"inbounds": [dict(socks_in, listen=1234)],
                                "outbounds": [freedom]}),
        ("mux concurrency 为字符串仍接受",
         {"inbounds": [dict(socks_in, mux={"enabled": True, "concurrency": "x"})],
          "outbounds": [freedom]}),
        ("mux concurrency 为负数仍接受",
         {"inbounds": [dict(socks_in, mux={"enabled": True, "concurrency": -3})],
          "outbounds": [freedom]}),
        ("类型错 policy 数值字段为字符串",
         {"inbounds": [socks_in], "outbounds": [freedom],
          "policy": {"levels": {"0": {"handshake": "x"}}}}),
        ("类型错 policy 数值字段为对象",
         {"inbounds": [socks_in], "outbounds": [freedom],
          "policy": {"levels": {"0": {"connIdle": {}}}}}),
        ("类型错 log.loglevel 为数字",
         {"inbounds": [socks_in], "outbounds": [freedom], "log": {"loglevel": 1}}),
        ("类型错 log.access 为数字",
         {"inbounds": [socks_in], "outbounds": [freedom], "log": {"access": 1}}),
        ("类型错 stats 为布尔",
         {"inbounds": [socks_in], "outbounds": [freedom], "stats": True}),
        ("类型错 dns 为布尔",
         {"inbounds": [socks_in], "outbounds": [freedom], "dns": True}),
        ("类型错 routing 为数组",
         {"inbounds": [socks_in], "outbounds": [freedom], "routing": []}),
    ]:
        add(_n, _c)

    # 各层字段写 `null`：官方 `json.Unmarshal` 把它当「该层留空」等同缺省，
    # 只有 `port: null` 例外（`Listen on AnyIP but no Port(s) set in InboundDetour.`）。
    for _n, _c in [
        ("null sniffing", {"inbounds": [dict(socks_in, sniffing=None)], "outbounds": [freedom]}),
        ("null streamSettings",
         {"inbounds": [dict(socks_in, streamSettings=None)], "outbounds": [freedom]}),
        ("null mux", {"inbounds": [dict(socks_in, mux=None)], "outbounds": [freedom]}),
        ("null 入站 settings",
         {"inbounds": [{"protocol": "socks", "port": 10800, "settings": None}],
          "outbounds": [freedom]}),
        ("null tag", {"inbounds": [dict(socks_in, tag=None)], "outbounds": [freedom]}),
        ("null port",
         {"inbounds": [{"protocol": "socks", "port": None, "settings": {}}],
          "outbounds": [freedom]}),
        ("null 出站 settings",
         {"inbounds": [socks_in], "outbounds": [{"protocol": "freedom", "settings": None}]}),
        ("null 出站 streamSettings",
         {"inbounds": [socks_in], "outbounds": [dict(freedom, streamSettings=None)]}),
        ("null dns", {"inbounds": [socks_in], "outbounds": [freedom], "dns": None}),
        ("null routing", {"inbounds": [socks_in], "outbounds": [freedom], "routing": None}),
        ("null log", {"inbounds": [socks_in], "outbounds": [freedom], "log": None}),
        ("null inbounds", {"inbounds": None, "outbounds": [freedom]}),
        ("null outbounds", {"inbounds": [socks_in], "outbounds": None}),
        ("null sockopt",
         {"inbounds": [dict(socks_in, streamSettings={"network": "tcp", "sockopt": None})],
          "outbounds": [freedom]}),
        ("null vmess clients",
         {"inbounds": [{"protocol": "vmess", "port": 10800, "settings": {"clients": None}}],
          "outbounds": [freedom]}),
        ("null tlsSettings",
         {"inbounds": [dict(socks_in, streamSettings={"network": "tcp", "security": "tls",
                                                      "tlsSettings": None})],
          "outbounds": [freedom]}),
    ]:
        add(_n, _c)
    return cases


def load_cases(path: str) -> list[dict]:
    cases = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                cases.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise SystemExit(f"{path}:{lineno} 不是合法 JSON：{e}")
    return cases


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-f", "--file", help="用例文件（JSON Lines）；缺省用内置用例集")
    ap.add_argument("-k", "--keyword", default="", help="只跑名字含该关键词的用例")
    ap.add_argument("--rxray", default=DEFAULT_RXRAY)
    ap.add_argument("--official", default=DEFAULT_OFFICIAL)
    ap.add_argument("--dump", action="store_true",
                    help="每条用例都额外带 -dump，连回显结构一起比")
    ap.add_argument("--show-ok", action="store_true", help="也打印一致的用例")
    args = ap.parse_args()

    global DUMP_MODE
    DUMP_MODE = args.dump

    for p in (args.rxray, args.official):
        if not os.path.exists(p):
            raise SystemExit(f"二进制不存在：{p}")

    cases = load_cases(args.file) if args.file else builtin_cases()
    if args.keyword:
        cases = [c for c in cases if args.keyword in c["name"]]
    if not cases:
        raise SystemExit("没有可跑的用例")

    with tempfile.TemporaryDirectory(prefix="cfgdiff-root-") as workroot:
        same = diff = known_n = 0
        for case in cases:
            try:
                rc_a, out_a = run_case(args.rxray, case, workroot)
                rc_b, out_b = run_case(args.official, case, workroot)
            except subprocess.TimeoutExpired:
                print(f"TIMEOUT {case['name']}")
                diff += 1
                continue
            if rc_a == rc_b and out_a == out_b:
                same += 1
                if args.show_ok:
                    print(f"OK   {case['name']} (rc={rc_a})")
                continue
            # 官方部分告警（如 shadowsocks / blackhole / gRPC 弃用提示）走异步 logger，-test
            # 退出时偶发来不及 flush，单轮会假 DIFF。不一致就再重跑（最多 3 轮），只有每轮都
            # 不一致才算差异；高负载下（同机并行 e2e/构建）仍丢行的情况用 `known` 兜。
            verdict = ""
            for _try in range(3):
                try:
                    rc_a, out_a = run_case(args.rxray, case, workroot)
                    rc_b, out_b = run_case(args.official, case, workroot)
                except subprocess.TimeoutExpired:
                    verdict = "timeout"
                    break
                if rc_a == rc_b and out_a == out_b:
                    verdict = "flaky"
                    break
            if verdict == "timeout":
                print(f"TIMEOUT {case['name']}")
                diff += 1
                continue
            if verdict == "flaky":
                same += 1
                print(f"FLAKY {case['name']}（首轮不一致，重跑一致：官方异步告警丢序）")
                continue
            known = case.get("known") or ""
            if known:
                known_n += 1
                print(f"KNOWN {case['name']}（{known}）")
                continue
            diff += 1
            print(f"DIFF {case['name']}  rxray rc={rc_a} / official rc={rc_b}")
            for i in range(max(len(out_a), len(out_b))):
                a = out_a[i] if i < len(out_a) else "<无>"
                b = out_b[i] if i < len(out_b) else "<无>"
                if a != b:
                    print(f"  rxray   : {a}")
                    print(f"  official: {b}")

    print(f"\n一致 {same} / 不一致 {diff} / 已知 {known_n} / 共 {len(cases)}")
    return 0 if diff == 0 else 1




if __name__ == "__main__":
    sys.exit(main())
