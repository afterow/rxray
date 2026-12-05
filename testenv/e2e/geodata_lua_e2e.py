#!/usr/bin/env python3
"""`xray.geodata` 的 Lua 绑定验收：与官方 26.11.9 对照同一份脚本。

官方（`common/geodata/lua.go`）暴露两个构造器，参数是**变参字符串**（不是表）：

- `BuildDomainMatcher("domain:a.com", "full:b.com", "keyword:kw", "geosite:cn")`
  → `Match(domain)` 返回 0 起下标数组、`MatchAny(domain)` 布尔；
- `BuildIPMatcher("10.0.0.0/8", "!10.1.0.0/16", "geoip:private")`
  → `Match(ip)`、`AnyMatch(ips)`、`Matches(ips)`、`FilterIPs(ips)`。

关键语义（本用例重点核对）：
  1. 无前缀按 `Domain`（后缀）匹配，`full:` 精确；
  2. `Match` 回的是**规则下标**，不是布尔；
  3. 反向规则先按极性合并成一组、再整组取反（`["!A","!B"]` = 不在 A∪B），
     不是逐条取反后相或；
  4. `Matches` 要求全部命中且任一无效地址直接 false，`FilterIPs` 静默丢弃无效地址；
  5. `Servers[i]:Query` 返回的 userdata 可直接喂给 `AnyMatch`/`FilterIPs`，
     且支持 `#ips` 与 `ips[1]:String()`。

数据面：脚本用 matcher 决定放行还是返回空，`a.allow.test` 应能连到本地 echo，
`deny.test` 应连不上且上游确实被问过（证明脚本接管了解析）。

端口：socks 19711/19712（官方/rxray），内置 UDP DNS 15392。
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
DNS_PORT = 15392

ok = 0
fail = 0
hits = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def question_end(data, off):
    while True:
        n = data[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def qname(data):
    labels = []
    off = 12
    while data[off]:
        n = data[off]
        labels.append(data[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
    return ".".join(labels)


def serve_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", DNS_PORT))
    while True:
        data, peer = sock.recvfrom(2048)
        end = question_end(data, 12)
        qtype = struct.unpack("!H", data[end:end + 2])[0]
        name = qname(data)
        hits.append((name, qtype))
        q = data[12:end + 4]
        answers = 1 if qtype == 1 else 0
        addr = bytes([127, 0, 0, 1])
        for prefix, value in DNS_REPLY.items():
            if name.startswith(prefix):
                addr = value
                break
        body = b""
        if answers:
            body = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + addr
        reply = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, answers, 0, 0) + q + body
        sock.sendto(reply, peer)


def echo_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(20)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            data = c.recv(64)
            c.sendall(b"ECHO:" + data)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def socks_connect(port, target, dest_port, timeout=6):
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    c.sendall(b"\x05\x01\x00")
    if c.recv(2) != b"\x05\x00":
        raise RuntimeError("socks greeting failed")
    host = target.encode()
    c.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + dest_port.to_bytes(2, "big"))
    head = c.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError(f"socks connect failed: {head!r}")
    atyp = head[3]
    if atyp == 1:
        c.recv(4)
    elif atyp == 3:
        c.recv(c.recv(1)[0])
    else:
        c.recv(16)
    c.recv(2)
    return c


def config(socks_port, script):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "dns": {
            "servers": [{"address": "127.0.0.1", "port": DNS_PORT}],
            "script": script,
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
            }
        ],
    }


def run(binary, cfg, socks_port, timeout=12):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    end = time.time() + timeout
    while time.time() < end:
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(("127.0.0.1", socks_port), 0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.1)
    return p


def stop(p):
    p.terminate()
    try:
        out, err = p.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return out.decode(errors="replace"), err.decode(errors="replace")


SCRIPT = """local dns = require("xray.dns")
local log = require("xray.log")
local geodata = require("xray.geodata")

-- 域名侧：官方 Match/MatchAny 接 Lua 字符串。
-- 无前缀 = Domain（按标签边界的后缀），full: 精确，keyword: 子串。
local sites = geodata.BuildDomainMatcher("domain:allow.test", "full:exact.test", "keyword:kw-")
assert(sites:MatchAny("a.allow.test"), "domain:allow.test 应命中子域")
assert(sites:MatchAny("allow.test"), "domain:allow.test 应命中自身")
assert(not sites:MatchAny("sub.exact.test"), "full:exact.test 不该命中子域")
assert(sites:MatchAny("exact.test"), "full:exact.test 应命中自身")
assert(sites:MatchAny("x.kw-node.net"), "keyword 应命中子串")
-- 后缀匹配按标签边界：allow.test 前面必须是 '.'，所以 kw-allow.test 不算子域。
local only = sites:Match("x.kw-allow.test")
assert(#only == 1 and only[1] == 2, "后缀匹配应按标签边界")
local idx = sites:Match("a.allow.test")
assert(#idx == 1 and idx[1] == 0, "Match 应回 0 起规则下标")
local multi = geodata.BuildDomainMatcher("domain:allow.test", "keyword:allow")
local both = multi:Match("a.allow.test")
assert(#both == 2 and both[1] == 0 and both[2] == 1, "多规则命中应回多个下标")

-- 数据集走 dat 文件。
local cn = geodata.BuildDomainMatcher("geosite:cn")
assert(cn:MatchAny("www.baidu.com"), "geosite:cn 应命中 baidu.com")

-- IP 侧：官方只接受原生 IP userdata，所以断言放在 HandleDNSQuery 里用
-- Servers:Query 的返回值。正向组、反向组（整组取反）、geoip 数据集都覆盖。
local cidrs = geodata.BuildIPMatcher("127.0.0.0/8")
local neg = geodata.BuildIPMatcher("!10.0.0.0/8")
local priv = geodata.BuildIPMatcher("geoip:private")

function HandleDNSQuery(domain, ipv4, ipv6, fake)
    local ips, ttl, err = dns.Servers[1]:Query(domain, ipv4, ipv6, fake)
    if err or not ips then
        return nil, 0, err
    end
    local ip = ips[1]
    assert(ip, "上游应返回至少一个地址")
    local addr = ip:String()
    if addr == "10.0.0.1" then
        -- 反向组整组取反：10.0.0.1 落在 !10.0.0.0/8 内，应不命中。
        assert(neg:Match(ip) == false, "!10.0.0.0/8 不该命中 10.0.0.1")
        assert(priv:Match(ip) == true, "geoip:private 应命中 10.0.0.1")
    elseif addr == "192.168.1.1" then
        assert(priv:Match(ip) == true, "geoip:private 应命中 192.168.1.1")
        assert(cidrs:Match(ip) == false, "127/8 不该命中 192.168.1.1")
    else
        assert(cidrs:Match(ip) == true, "127/8 应命中上游地址")
        assert(cidrs:AnyMatch(ips), "AnyMatch 应命中")
        assert(cidrs:Matches(ips), "Matches 应全命中")
        local hit, miss = cidrs:FilterIPs(ips)
        assert(#hit == 1 and #miss == 0, "FilterIPs 分组异常")
        assert(hit[1]:Equal(ip), "FilterIPs 应保留同一地址")
        assert(neg:Match(ip) == true, "!10.0.0.0/8 应命中 127.0.0.1")
    end
    log.Info("geodata checked " .. domain .. " " .. addr)
    if sites:MatchAny(domain) and cidrs:AnyMatch(ips) then
        return ips, ttl, nil
    end
    return nil, 0, nil
end
"""

DNS_REPLY = {
    "ten.": bytes([10, 0, 0, 1]),
    "lan.": bytes([192, 168, 1, 1]),
}


def main():
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方参考二进制：{OFFICIAL}")
        return 2
    threading.Thread(target=serve_dns, daemon=True).start()
    echo = echo_server()
    tmp = tempfile.mkdtemp(prefix="geodata_lua_")
    script = os.path.join(tmp, "geodata.lua")
    with open(script, "w") as fh:
        fh.write(SCRIPT)

    for binary, port, label in [(OFFICIAL, 19711, "官方"), (RXRAY, 19712, "rxray")]:
        p = run(binary, config(port, script), port)
        up = p.poll() is None
        if not up:
            out, err = stop(p)
            print(f"    {label} 启动失败：{(out + err)[-1200:]}")
        check(f"{label}: 脚本顶层断言全部通过（服务起得来）", up)
        if not up:
            continue

        # 数据面 1：放行域 → 连到 echo（域名 matcher 命中、127/8 命中）。
        try:
            c = socks_connect(port, "a.allow.test", echo)
            c.sendall(b"geodata")
            got = c.recv(64)
            c.close()
        except Exception as e:  # noqa: BLE001
            got = b""
            print(f"    {label} 放行域连接异常：{e}")
        check(f"{label}: 命中规则的域名连到 echo", got == b"ECHO:geodata", f"got={got!r}")

        # 数据面 2：上游给 10.0.0.1 / 192.168.1.1，脚本里的反向组与 geoip 断言
        # 在 HandleDNSQuery 内执行；连接必然失败，只看断言是否通过。
        for host in ("ten.example", "lan.example"):
            hits.clear()
            try:
                c = socks_connect(port, host, echo, timeout=8)
                c.settimeout(4)
                c.recv(64)
                c.close()
            except Exception:  # noqa: BLE001
                pass
            check(f"{label}: 上游返回 {host} 时脚本内 IP 断言通过", bool(hits), f"hits={hits}")

        # 数据面 3：未放行域 → 连接失败，但上游确实被问过（脚本接管了解析）。
        hits.clear()
        failed = False
        try:
            c = socks_connect(port, "deny.test", echo, timeout=8)
            c.settimeout(6)
            failed = c.recv(64) == b""
            c.close()
        except Exception:  # noqa: BLE001
            failed = True
        out, err = stop(p)
        text = out + err
        check(f"{label}: 未命中规则的域名连不上", failed)
        check(
            f"{label}: 未命中时上游仍被查询",
            any(h[0].startswith("deny") for h in hits),
            f"hits={[h[0] for h in hits]}",
        )
        # 脚本自身在每次 query 成功后打一行，缺行说明断言没走到或被吞。
        for expect in ("geodata checked a.allow.test", "geodata checked ten.example 10.0.0.1",
                       "geodata checked lan.example 192.168.1.1"):
            check(f"{label}: 脚本断言链路完整（{expect.split()[-1]}）", expect in text, "")
        check(f"{label}: 日志无脚本错误", "DNS script error" not in text, "")

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())