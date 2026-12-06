#!/usr/bin/env python3
"""批次 470：`api router test`（`RoutingService/TestRoute`）与官方对拍。

官方 `app/router/command.(*routingServer).TestRoute` 拿请求里的 RoutingContext
走一遍真实的 `router.PickRoute`：

- 命中规则 → 回显上下文（inbound / network / 源目标 IP / 端口 / 域名 / 协议 / 用户 /
  attributes）并带上 `OutboundTag`；`Network`、端口、域名这些 proto3 默认值不写；
- 命中 `balancerTag` → `OutboundTag` 是**选出来的成员**（roundRobin 每次调用推进一位），
  `OutboundGroupTags` 保持空；
- 一条规则都没命中 → `PickRoute` 返回 `ErrNoClue`，gRPC 上是 status 2 +
  `common: not enough information for making a decision`，没有响应体；
- `FieldSelectors` 按**前缀**匹配字段名（`ip` 同时选中 ip_source/ip_target/ip_local，
  `outbound` 同时选中 outbound/outbound_group），空则返回全部。

rxray 之前这个 path 直接落到 unimpl，`xray api router test` 用不了；同时 `RouteMeta`
里的 `TargetIPs` 与 `TargetDomain` 是两份独立字段，`route_with_rule` 只有一个 host
字符串，无法表达「域名不命中但 IP 命中」。这里给 Router 补了 `route_with_rule_ip`，
api 侧按上下文分别填。

# E2E_PORTS: 24941-24949
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import time

import h2.config
import h2.connection
import h2.events

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

API_PATH = "/xray.app.router.command.RoutingService/TestRoute"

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


# ---------- protobuf 编解码 ----------

def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def tag(field, wt):
    return varint((field << 3) | wt)


def s_field(field, s):
    b = s.encode()
    return tag(field, 2) + varint(len(b)) + b


def b_field(field, b):
    return tag(field, 2) + varint(len(b)) + b


def v_field(field, n):
    return tag(field, 0) + varint(n)


def m_field(field, payload):
    return tag(field, 2) + varint(len(payload)) + payload


def read_varint(b, i):
    v = 0
    shift = 0
    while True:
        x = b[i]
        i += 1
        v |= (x & 0x7F) << shift
        shift += 7
        if not x & 0x80:
            return v, i


def parse_pb(b):
    """返回 [(field, wiretype, bytes|int)]，按出现顺序。"""
    out = []
    i = 0
    while i < len(b):
        key, i = read_varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = read_varint(b, i)
            out.append((f, wt, v))
        elif wt == 2:
            ln, i = read_varint(b, i)
            out.append((f, wt, b[i:i + ln]))
            i += ln
        elif wt == 1:
            i += 8
        elif wt == 5:
            i += 4
        else:
            raise ValueError(f"wiretype {wt}")
    return out


# ---------- gRPC ----------

def grpc_call(port, payload, timeout=6):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    body = b"\x00" + struct.pack(">I", len(payload)) + payload
    conn.send_headers(1, [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", API_PATH),
        (":authority", f"127.0.0.1:{port}"),
        ("content-type", "application/grpc"),
        ("te", "trailers"),
    ], end_stream=False)
    conn.send_data(1, body, end_stream=True)
    sock.sendall(conn.data_to_send())
    headers, data, trailers, ended = {}, b"", {}, False
    sock.settimeout(timeout)
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        for ev in conn.receive_data(chunk):
            if isinstance(ev, h2.events.ResponseReceived):
                headers = {k.decode(): v.decode() for k, v in ev.headers}
            elif isinstance(ev, h2.events.DataReceived):
                data += ev.data
                conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, h2.events.TrailersReceived):
                trailers = {k.decode(): v.decode() for k, v in ev.headers}
            elif isinstance(ev, h2.events.StreamEnded):
                ended = True
        sock.sendall(conn.data_to_send())
        if ended:
            break
    sock.close()
    status = headers.get("grpc-status") or trailers.get("grpc-status")
    message = headers.get("grpc-message") or trailers.get("grpc-message") or ""
    body_msg = data[5:] if len(data) >= 5 else b""
    return int(status or 0), message, body_msg


def ctx_fields(body):
    """把 RoutingContext 解成 {字段号: 值}；重复的 bytes 字段聚成 list。"""
    out = {}
    for f, wt, v in parse_pb(body):
        if f == 10:  # Attributes map entry
            entry = {}
            for ff, fwt, fv in parse_pb(v):
                entry[ff] = fv.decode() if fwt == 2 else fv
            out.setdefault("attrs", []).append(entry)
        elif wt == 2:
            out.setdefault(f, []).append(v)
        else:
            out[f] = v
    return out


def call_route(port, ctx, selectors=()):
    req = m_field(1, ctx)
    for s in selectors:
        req += s_field(2, s)
    status, message, body = grpc_call(port, req)
    fields = ctx_fields(body) if body else {}
    return status, message, fields


# ---------- 配置 ----------

def build_config(api_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["RoutingService"]},
        "inbounds": [
            {"tag": "api-in", "listen": "127.0.0.1", "port": api_port,
             "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
            {"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
             "protocol": "socks", "settings": {}},
        ],
        "outbounds": [
            {"tag": "p1", "protocol": "freedom"},
            {"tag": "p2", "protocol": "freedom"},
        ],
        "routing": {
            "balancers": [{"tag": "b1", "selector": ["p1", "p2"],
                           "strategy": {"type": "roundRobin"}}],
            "rules": [
                {"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"},
                {"type": "field", "ruleTag": "rblk", "domain": ["blocked.test"],
                 "outboundTag": "block"},
                {"type": "field", "ruleTag": "rip", "ip": ["10.0.0.0/8"],
                 "outboundTag": "p2"},
                {"type": "field", "ruleTag": "rsrc", "source": ["192.168.9.0/24"],
                 "outboundTag": "p2"},
                {"type": "field", "ruleTag": "rport", "port": "8080",
                 "outboundTag": "p1"},
                {"type": "field", "ruleTag": "rnet", "network": "udp",
                 "domain": ["udp.test"], "outboundTag": "p2"},
                {"type": "field", "ruleTag": "rb", "domain": ["bal.test"],
                 "balancerTag": "b1"},
                {"type": "field", "ruleTag": "rat", "domain": ["attr.test"],
                 "attributes": {"x-foo": "bar"}, "outboundTag": "p1"},
            ],
        },
    }


def start(binary, cfg, log_path):
    fd, path = tempfile.mkstemp(prefix="testroute-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([binary, "run", "-c", path], stdout=open(log_path, "wb"),
                         stderr=subprocess.STDOUT, env=env)
    return p, path


def wait_port(port, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


SCENARIOS = [
    # (名字, ctx bytes, selectors)
    ("block 规则", s_field(7, "blocked.test") + v_field(6, 80) + v_field(2, 2), ()),
    ("ip 规则", b_field(4, bytes([10, 1, 2, 3])) + v_field(6, 443) + v_field(2, 2), ()),
    ("域名不命中但 IP 命中",
     s_field(7, "example.com") + b_field(4, bytes([10, 9, 9, 9])) + v_field(6, 443) + v_field(2, 2), ()),
    ("仅端口规则", v_field(6, 8080) + v_field(2, 2), ()),
    ("源地址规则",
     b_field(3, bytes([192, 168, 9, 7])) + s_field(7, "src.test") + v_field(6, 80) + v_field(2, 2), ()),
    ("network 命中 udp", s_field(7, "udp.test") + v_field(6, 53) + v_field(2, 3), ()),
    ("network 不命中 tcp", s_field(7, "udp.test") + v_field(6, 53) + v_field(2, 2), ()),
    ("attributes 命中",
     s_field(7, "attr.test") + v_field(6, 80) + v_field(2, 2) + m_field(10, s_field(1, "x-foo") + s_field(2, "bar")), ()),
    ("attributes 缺失", s_field(7, "attr.test") + v_field(6, 80) + v_field(2, 2), ()),
    ("全字段回显",
     s_field(1, "socks-in") + v_field(5, 4321) + v_field(6, 8080) + v_field(2, 2)
     + s_field(8, "http/1.1") + s_field(9, "u@x") + b_field(13, bytes([127, 0, 0, 1])) + v_field(14, 1080), ()),
    ("selector outbound", s_field(7, "blocked.test") + v_field(6, 80) + v_field(2, 2), ("outbound",)),
    ("selector ip", b_field(4, bytes([10, 1, 2, 3])) + v_field(6, 443) + v_field(2, 2), ("ip",)),
    ("selector port", v_field(6, 8080) + v_field(2, 2), ("port",)),
    ("选错 selector", s_field(7, "blocked.test") + v_field(6, 80) + v_field(2, 2), ("domain",)),
]


def run_side(binary, api_port, socks_port, tag):
    cfg = build_config(api_port, socks_port)
    proc, path = start(binary, cfg, f"/tmp/{tag}-testroute.log")
    try:
        if not wait_port(api_port):
            check(f"{tag} api 端口就绪", False, f"port {api_port}")
            return None
        results = {}
        for name, ctx, selectors in SCENARIOS:
            results[name] = call_route(api_port, ctx, selectors)
        # balancer 连续两次：roundRobin 应依次给出 p1、p2
        bal_ctx = s_field(7, "bal.test") + v_field(6, 80) + v_field(2, 2)
        results["balancer#1"] = call_route(api_port, bal_ctx)
        results["balancer#2"] = call_route(api_port, bal_ctx)
        # 无规则命中
        results["无匹配"] = call_route(api_port, s_field(7, "nomatch.invalid") + v_field(6, 80) + v_field(2, 2))
        results["空上下文"] = call_route(api_port, b"")
        return results
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.unlink(path)


def main():
    free = {}
    base = 24941
    off_api, off_socks = base, base + 1
    rx_api, rx_socks = base + 2, base + 3

    off = run_side(OFFICIAL, off_api, off_socks, "official")
    rx = run_side(RXRAY, rx_api, rx_socks, "rxray")
    if off is None or rx is None:
        print(f"{ok} passed, {fail} failed")
        return 1

    for name, _ctx, _sel in SCENARIOS:
        o, r = off[name], rx[name]
        check(f"{name} status 一致", o[0] == r[0], f"off={o[0]} rx={r[0]}")
        check(f"{name} gRPC 文案一致", o[1] == r[1], f"off={o[1][:120]} rx={r[1][:120]}")
        check(f"{name} 字段一致", o[2] == r[2], f"\noff={o[2]}\nrx ={r[2]}")

    for name in ("balancer#1", "balancer#2", "无匹配", "空上下文"):
        o, r = off[name], rx[name]
        check(f"{name} status 一致", o[0] == r[0], f"off={o[0]} rx={r[0]}")
        check(f"{name} gRPC 文案一致", o[1] == r[1], f"off={o[1][:120]} rx={r[1][:120]}")
        check(f"{name} 字段一致", o[2] == r[2], f"\noff={o[2]}\nrx ={r[2]}")

    # 硬编码期望：防止两侧一起错
    check("block 规则出站 tag", off["block 规则"][2].get(12) == [b"block"],
          str(off["block 规则"][2]))
    check("ip 规则出站 tag", off["ip 规则"][2].get(12) == [b"p2"], str(off["ip 规则"][2]))
    check("域名不命中但 IP 命中出站 tag",
          off["域名不命中但 IP 命中"][2].get(12) == [b"p2"],
          str(off["域名不命中但 IP 命中"][2]))
    check("balancer 轮转两位都是成员",
          [off["balancer#1"][2].get(12), off["balancer#2"][2].get(12)] == [[b"p1"], [b"p2"]],
          str([off["balancer#1"][2], off["balancer#2"][2]]))
    check("无匹配是 status 2",
          off["无匹配"][0] == 2 and "not enough information" in off["无匹配"][1],
          str(off["无匹配"][:2]))
    check("selector outbound 只回出站",
          set(off["selector outbound"][2].keys()) == {12}, str(off["selector outbound"][2]))
    check("selector ip 只回 IP 字段",
          set(off["selector ip"][2].keys()) <= {3, 4, 13}, str(off["selector ip"][2]))
    check("全字段回显带 inbound 与端口",
          off["全字段回显"][2].get(1) == [b"socks-in"] and off["全字段回显"][2].get(5) == 4321,
          str(off["全字段回显"][2]))

    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())