#!/usr/bin/env python3
"""批次 465：socks/dokodemo UDP → balancer 成员名与「选路一次化」定点 e2e。

关闭 KNOWN-DIFF 批次 442/443 两条残留：
1. socks UDP→proxy 路径 balancer 命中时，官方 `taking detour [<tag>]` 与 access 出站名
   写的是该次 `PickOutbound()` 选出的成员（单成员 / 多成员 random / leastPing 由探针取证）。
2. UDP 侧 `route_summary` 与 `resolve_meta` 原先各自 `PickOutbound` 一次，`random` 下日志
   成员可能与实际拨号成员不一致；批次 465 起 UDP 路径复用同一次选择（`resolve_meta_summary`）。

断言策略（官方先自校验，再比对 rxray）：
- 确定性用例（单成员 balancer）：官方先断言期望文案，再把 rxray 的 detour/access 规范化后
  与官方**整行逐字一致**（时间戳、`[sid]`、端口用正则占位）。
- 随机用例（dokodemo UDP 双成员 random）：官方先自校验成员集合与「日志成员==实际收包服务端」，
  再对 rxray 做同样的聚合交叉校验（detour 计数 == access 计数 == 服务端 access 计数）。
- 负向检查：每个会话恰好一条 detour（无多余 detour 行）；access 出站名不得归一化成 `direct`。

端口隔离：仅使用 24100-24399（全量 e2e 独占 24444-25408）。

# E2E_PORTS: 24100-24399
"""
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
LOGDIR = os.path.join(ROOT, "..", "artifacts", "logs")
os.makedirs(LOGDIR, exist_ok=True)

PORT_LO, PORT_HI = 24100, 24399
_cursor = PORT_LO
UU = "11111111-1111-1111-1111-111111111111"
PW = "b465-e2e-pass"
N_RANDOM = 12

ok = 0
fail = 0
asserts = 0


def check(name, cond, detail=""):
    global ok, fail, asserts
    asserts += 1
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    global _cursor
    for _ in range(PORT_HI - PORT_LO + 1):
        p = _cursor
        _cursor += 1
        if _cursor > PORT_HI:
            _cursor = PORT_LO
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            s.close()
            return p
        except OSError:
            s.close()
            continue
    raise RuntimeError("24100-24399 无空闲端口")


def wait_tcp(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.5)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.settimeout(0.3)

    def loop():
        while not stop.is_set():
            try:
                d, a = s.recvfrom(4096)
                s.sendto(d, a)
            except socket.timeout:
                continue
            except OSError:
                return

    threading.Thread(target=loop, daemon=True).start()
    return s


def ss_server_cfg(tag, port, acc_name="srv-acc.log"):
    # 服务端 access 文件名必须与客户端 acc.log 区分（同 cwd 启动，避免互相覆盖）。
    return {
        "log": {"loglevel": "debug", "access": acc_name, "error": ""},
        "inbounds": [{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "shadowsocks",
                      "settings": {"method": "aes-128-gcm", "password": PW, "network": "tcp,udp"}}],
        "outbounds": [{"tag": "f", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}],
    }


def ss_out(tag, port):
    return {"tag": tag, "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port,
                                      "method": "aes-128-gcm", "password": PW}]}}


def start_proc(binpath, cfg, d, name):
    f = os.path.join(d, name)
    with open(f, "w") as fh:
        json.dump(cfg, fh)
    out = open(os.path.join(d, name + ".stdout.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", f], stdout=out, stderr=subprocess.STDOUT, cwd=d)
    return p, out


def teardown(procs, outs, echo, stop):
    for p in procs:
        try:
            p.send_signal(signal.SIGTERM)
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(5)
        except Exception:
            p.kill()
    for o in outs:
        o.close()
    echo.close()
    stop.set()


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s*")
SID = re.compile(r"\[\d+\]")
PORT = re.compile(r":\d+(?![.\d])")


def norm(line):
    line = TS.sub("", line)
    line = SID.sub("[ID]", line)
    line = PORT.sub(":P", line)
    return line.strip()


def is_detour(l):
    return "app/dispatcher: taking detour" in l or "app/dispatcher: Hit route rule" in l


def is_access(l):
    return "accepted udp:" in l


def parse_detour_tags(text):
    tags = []
    for l in text.splitlines():
        m = re.search(r"so taking detour \[([^\]]+)\]|taking detour \[([^\]]+)\]", l)
        if m:
            tags.append(m.group(1) or m.group(2))
    return tags


def parse_access_tags(text):
    tags = []
    for l in text.splitlines():
        m = re.search(r"accepted udp:[^\s]+ \[[^\s]+ -> ([^\]]+)\]", l)
        if m:
            tags.append(m.group(1))
    return tags


def parse_server_member_counts(acc_text):
    """官方 ss 服务端 access：`accepted udp:... [ss1 >> f]`。"""
    counts = {}
    for l in acc_text.splitlines():
        m = re.search(r"accepted udp:[^\s]+ \[(\w+) >> f\]", l)
        if m:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return counts


def read(d, name):
    p = os.path.join(d, name)
    return open(p).read() if os.path.exists(p) else ""


def dump_evidence(case, which, d, client_log, client_acc):
    path = os.path.join(LOGDIR, f"b465-e2e-{case}-{which}.log")
    with open(path, "w") as fh:
        fh.write(f"# case={case} which={which} dir={d}\n\n===== client debug =====\n")
        fh.write(client_log)
        fh.write("\n===== client access =====\n")
        fh.write(client_acc)


def socks_udp_associate(cport):
    s = socket.create_connection(("127.0.0.1", cport), 4)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = s.recv(10)
    assert rep[0] == 0x05 and rep[1] == 0x00, rep.hex()
    return s, int.from_bytes(rep[8:10], "big")


def socks_send_one(cport, dest_port, timeout=3.0):
    ctrl, relay = socks_udp_associate(cport)
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        hdr = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + dest_port.to_bytes(2, "big")
        u.sendto(hdr + b"hi", ("127.0.0.1", relay))
        try:
            u.recvfrom(2048)
            got = True
        except socket.timeout:
            got = False
        u.close()
        return got
    finally:
        ctrl.close()


def udp_send_one(doko_port, dest_port, timeout=3.0):
    """dokodemo UDP：向 dokodemo 监听端口发裸 UDP 包（固定目标在入站 settings 里；源端口即会话 key）。"""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    try:
        u.sendto(b"hi", ("127.0.0.1", doko_port))
        try:
            u.recvfrom(2048)
            return True
        except socket.timeout:
            return False
    finally:
        u.close()


def run_socks_single(which, client_bin, server_bin):
    d = tempfile.mkdtemp(prefix=f"b465-socks-{which}-")
    echo_p = free_port()
    ss_p = free_port()
    socks_p = free_port()
    stop = threading.Event()
    echo = udp_echo(echo_p, stop)
    procs, outs = [], []
    try:
        p, o = start_proc(server_bin, ss_server_cfg("ss1", ss_p, "srv-acc.log"), d, "s.json")
        procs.append(p); outs.append(o)
        assert wait_tcp(ss_p), "ss server not ready"
        cfg = {
            "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": socks_p,
                          "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [ss_out("ss1", ss_p)],
            "routing": {
                "domainStrategy": "AsIs",
                "balancers": [{"tag": "b", "selector": ["ss1"], "strategy": {"type": "random"}}],
                "rules": [{"type": "field", "inboundTag": ["socks-in"],
                           "balancerTag": "b", "ruleTag": "rb"}],
            },
        }
        pc, oc = start_proc(client_bin, cfg, d, "c.json")
        procs.append(pc); outs.append(oc)
        assert wait_tcp(socks_p), "socks client not ready"
        time.sleep(0.8)
        got = socks_send_one(socks_p, echo_p)
        time.sleep(1.4)
    finally:
        teardown(procs, outs, echo, stop)
    client_log = read(d, "c.json.stdout.log")
    client_acc = read(d, "acc.log")
    dump_evidence("socks-single", which, d, client_log, client_acc)
    return {
        "echo": got,
        "detour": [norm(l) for l in client_log.splitlines() if is_detour(l)],
        "access": [norm(l) for l in client_acc.splitlines() if is_access(l)],
        "detour_tags": parse_detour_tags(client_log),
        "access_tags": parse_access_tags(client_acc),
        "raw_log": client_log,
    }


def run_doko_single(which, client_bin, server_bin):
    d = tempfile.mkdtemp(prefix=f"b465-doko-{which}-")
    echo_p = free_port()
    ss_p = free_port()
    doko_p = free_port()
    stop = threading.Event()
    echo = udp_echo(echo_p, stop)
    procs, outs = [], []
    try:
        p, o = start_proc(server_bin, ss_server_cfg("ss1", ss_p, "srv-acc.log"), d, "s.json")
        procs.append(p); outs.append(o)
        assert wait_tcp(ss_p), "ss server not ready"
        cfg = {
            "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
            "inbounds": [{"tag": "doko-in", "listen": "127.0.0.1", "port": doko_p,
                          "protocol": "dokodemo-door",
                          "settings": {"address": "127.0.0.1", "port": echo_p, "network": "udp"}}],
            "outbounds": [ss_out("ss1", ss_p)],
            "routing": {
                "domainStrategy": "AsIs",
                "balancers": [{"tag": "b", "selector": ["ss1"], "strategy": {"type": "random"}}],
                "rules": [{"type": "field", "inboundTag": ["doko-in"],
                           "balancerTag": "b", "ruleTag": "rb"}],
            },
        }
        pc, oc = start_proc(client_bin, cfg, d, "c.json")
        procs.append(pc); outs.append(oc)
        time.sleep(1.6)
        got = udp_send_one(doko_p, echo_p)
        time.sleep(1.6)
    finally:
        teardown(procs, outs, echo, stop)
    client_log = read(d, "c.json.stdout.log")
    client_acc = read(d, "acc.log")
    dump_evidence("doko-single", which, d, client_log, client_acc)
    return {
        "echo": got,
        "detour": [norm(l) for l in client_log.splitlines() if is_detour(l)],
        "access": [norm(l) for l in client_acc.splitlines() if is_access(l)],
        "detour_tags": parse_detour_tags(client_log),
        "access_tags": parse_access_tags(client_acc),
        "raw_log": client_log,
    }


def run_doko_random(which, client_bin, server_bin, n=N_RANDOM):
    d = tempfile.mkdtemp(prefix=f"b465-doko-rand-{which}-")
    echo_p = free_port()
    ss1_p = free_port()
    ss2_p = free_port()
    doko_p = free_port()
    stop = threading.Event()
    echo = udp_echo(echo_p, stop)
    procs, outs = [], []
    try:
        p1, o1 = start_proc(server_bin, ss_server_cfg("ss1", ss1_p, "acc1.log"), d, "s1.json")
        procs.append(p1); outs.append(o1)
        p2, o2 = start_proc(server_bin, ss_server_cfg("ss2", ss2_p, "acc2.log"), d, "s2.json")
        procs.append(p2); outs.append(o2)
        assert wait_tcp(ss1_p) and wait_tcp(ss2_p), "ss servers not ready"
        cfg = {
            "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
            "inbounds": [{"tag": "doko-in", "listen": "127.0.0.1", "port": doko_p,
                          "protocol": "dokodemo-door",
                          "settings": {"address": "127.0.0.1", "port": echo_p, "network": "udp"}}],
            "outbounds": [ss_out("ss1", ss1_p), ss_out("ss2", ss2_p)],
            "routing": {
                "domainStrategy": "AsIs",
                "balancers": [{"tag": "b", "selector": ["ss1", "ss2"],
                               "strategy": {"type": "random"}}],
                "rules": [{"type": "field", "inboundTag": ["doko-in"],
                           "balancerTag": "b", "ruleTag": "rb"}],
            },
        }
        pc, oc = start_proc(client_bin, cfg, d, "c.json")
        procs.append(pc); outs.append(oc)
        time.sleep(1.8)
        got = 0
        for _ in range(n):
            if udp_send_one(doko_p, echo_p):
                got += 1
            time.sleep(0.18)
        time.sleep(1.8)
    finally:
        teardown(procs, outs, echo, stop)
    client_log = read(d, "c.json.stdout.log")
    client_acc = read(d, "acc.log")
    s1_acc = read(d, "acc1.log")
    s2_acc = read(d, "acc2.log")
    dump_evidence("doko-random", which, d, client_log, client_acc)
    return {
        "echo": got,
        "detour_tags": parse_detour_tags(client_log),
        "access_tags": parse_access_tags(client_acc),
        "server_counts": {**parse_server_member_counts(s1_acc), **parse_server_member_counts(s2_acc)},
        "detour_lines": [norm(l) for l in client_log.splitlines() if is_detour(l)],
        "access_lines": [norm(l) for l in client_acc.splitlines() if is_access(l)],
    }


def tcp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    s.settimeout(0.3)

    def handle(c):
        try:
            c.settimeout(2.0)
            d = c.recv(4096)
            if d:
                c.sendall(d)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def loop():
        while not stop.is_set():
            try:
                c, _ = s.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def socks_tcp_connect(cport, dest_port, timeout=3.0):
    """socks5 CONNECT 一次，回显一个字节比对，成功返回 True。"""
    s = socket.create_connection(("127.0.0.1", cport), timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return False
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + dest_port.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0x00:
            return False
        s.sendall(b"ping")
        return s.recv(4) == b"ping"
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def parse_access_tags_tcp(text):
    tags = []
    for l in text.splitlines():
        m = re.search(r"accepted tcp:[^\s]+ \[[^\s]+ -> ([^\]]+)\]", l)
        if m:
            tags.append(m.group(1))
    return tags


def parse_server_member_counts_tcp(acc_text):
    counts = {}
    for l in acc_text.splitlines():
        m = re.search(r"accepted tcp:[^\s]+ \[(\w+) >> f\]", l)
        if m:
            counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return counts


def run_socks_tcp_random(which, client_bin, server_bin, n=N_RANDOM):
    """批次 465 核心回归：socks TCP 入站 → 双成员 random balancer。

    `dispatch_stream` 原先先 `resolve_meta` 选一次成员，`dispatch_stream_resolved` 再
    `route_summary` 独立选一次算日志，random 下 `taking detour` 写的成员可能与实际拨号不同。
    这里断言「日志成员 == 实际收包服务端」。
    """
    d = tempfile.mkdtemp(prefix=f"b465-socks-tcp-{which}-")
    echo_p = free_port()
    ss1_p = free_port()
    ss2_p = free_port()
    socks_p = free_port()
    stop = threading.Event()
    echo = tcp_echo(echo_p, stop)
    procs, outs = [], []
    try:
        p1, o1 = start_proc(server_bin, ss_server_cfg("ss1", ss1_p, "acc1.log"), d, "s1.json")
        procs.append(p1); outs.append(o1)
        p2, o2 = start_proc(server_bin, ss_server_cfg("ss2", ss2_p, "acc2.log"), d, "s2.json")
        procs.append(p2); outs.append(o2)
        assert wait_tcp(ss1_p) and wait_tcp(ss2_p), "ss servers not ready"
        cfg = {
            "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": socks_p,
                          "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [ss_out("ss1", ss1_p), ss_out("ss2", ss2_p)],
            "routing": {
                "domainStrategy": "AsIs",
                "balancers": [{"tag": "b", "selector": ["ss1", "ss2"],
                               "strategy": {"type": "random"}}],
                "rules": [{"type": "field", "inboundTag": ["socks-in"],
                           "balancerTag": "b", "ruleTag": "rb"}],
            },
        }
        pc, oc = start_proc(client_bin, cfg, d, "c.json")
        procs.append(pc); outs.append(oc)
        assert wait_tcp(socks_p), "socks client not ready"
        time.sleep(0.8)
        got = 0
        for _ in range(n):
            if socks_tcp_connect(socks_p, echo_p):
                got += 1
            time.sleep(0.15)
        time.sleep(1.6)
    finally:
        teardown(procs, outs, echo, stop)
    client_log = read(d, "c.json.stdout.log")
    client_acc = read(d, "acc.log")
    s1_acc = read(d, "acc1.log")
    s2_acc = read(d, "acc2.log")
    dump_evidence("socks-tcp-random", which, d, client_log, client_acc)
    return {
        "echo": got,
        "detour_tags": parse_detour_tags(client_log),
        "access_tags": parse_access_tags_tcp(client_acc),
        "server_counts": {**parse_server_member_counts_tcp(s1_acc),
                          **parse_server_member_counts_tcp(s2_acc)},
        "detour_lines": [norm(l) for l in client_log.splitlines() if is_detour(l)],
    }


def main():
    # ---------- 官方先自校验 ----------
    print("== 官方 oracle 自校验 ==")
    off_socks = run_socks_single("official", OFFICIAL, OFFICIAL)
    check("official socks 单成员回包", off_socks["echo"], repr(off_socks["echo"]))
    check("official socks 恰好一条 detour", len(off_socks["detour"]) == 1, str(off_socks["detour"]))
    check("official socks detour 成员 ss1", off_socks["detour_tags"] == ["ss1"], str(off_socks["detour_tags"]))
    check("official socks access 成员 ss1", off_socks["access_tags"] == ["ss1"], str(off_socks["access_tags"]))
    check("official socks detour 文案",
          any("taking detour [ss1] for [udp:127.0.0.1:P]" in l for l in off_socks["detour"]),
          str(off_socks["detour"]))
    check("official socks access 非 direct",
          all("-> direct" not in l for l in off_socks["access"]), str(off_socks["access"]))

    off_doko = run_doko_single("official", OFFICIAL, OFFICIAL)
    check("official doko 单成员回包", off_doko["echo"], repr(off_doko["echo"]))
    check("official doko 恰好一条 detour", len(off_doko["detour"]) == 1, str(off_doko["detour"]))
    check("official doko detour 成员 ss1", off_doko["detour_tags"] == ["ss1"], str(off_doko["detour_tags"]))
    check("official doko access 成员 ss1", off_doko["access_tags"] == ["ss1"], str(off_doko["access_tags"]))
    check("official doko detour 文案",
          any("taking detour [ss1] for [udp:127.0.0.1:P]" in l for l in off_doko["detour"]),
          str(off_doko["detour"]))
    check("official doko access 非 direct",
          all("-> direct" not in l for l in off_doko["access"]), str(off_doko["access"]))

    off_rand = run_doko_random("official", OFFICIAL, OFFICIAL)
    check("official random 全部回包", off_rand["echo"] == N_RANDOM, f"{off_rand['echo']}/{N_RANDOM}")
    check("official random detour 数==会话数", len(off_rand["detour_tags"]) == N_RANDOM,
          str(len(off_rand["detour_tags"])))
    check("official random detour 成员合法",
          all(t in ("ss1", "ss2") for t in off_rand["detour_tags"]), str(off_rand["detour_tags"]))
    check("official random access==detour 计数",
          sorted(off_rand["access_tags"]) == sorted(off_rand["detour_tags"]),
          f"{off_rand['access_tags']} vs {off_rand['detour_tags']}")
    check("official random 日志成员==实际收包服务端",
          sorted(off_rand["detour_tags"]) == sorted(
              [t for t, c in off_rand["server_counts"].items() for _ in range(c)]),
          f"detour={off_rand['detour_tags']} server={off_rand['server_counts']}")
    check("official random 无 direct 归一化",
          all(t in ("ss1", "ss2") for t in off_rand["access_tags"]), str(off_rand["access_tags"]))

    # ---------- rxray 比对 ----------
    print("== rxray 比对 ==")
    rx_socks = run_socks_single("rxray", RXRAY, RXRAY)
    check("rxray socks 单成员回包", rx_socks["echo"], repr(rx_socks["echo"]))
    check("rxray socks detour 与官方整行一致",
          sorted(rx_socks["detour"]) == sorted(off_socks["detour"]),
          f"\n rx={sorted(rx_socks['detour'])}\n off={sorted(off_socks['detour'])}")
    check("rxray socks access 与官方整行一致",
          sorted(rx_socks["access"]) == sorted(off_socks["access"]),
          f"\n rx={sorted(rx_socks['access'])}\n off={sorted(off_socks['access'])}")
    check("rxray socks 恰好一条 detour（无多余行）", len(rx_socks["detour"]) == 1, str(rx_socks["detour"]))
    check("rxray socks access 未归一化成 direct",
          rx_socks["access_tags"] == ["ss1"], str(rx_socks["access_tags"]))

    rx_doko = run_doko_single("rxray", RXRAY, RXRAY)
    check("rxray doko 单成员回包", rx_doko["echo"], repr(rx_doko["echo"]))
    check("rxray doko detour 与官方整行一致",
          sorted(rx_doko["detour"]) == sorted(off_doko["detour"]),
          f"\n rx={sorted(rx_doko['detour'])}\n off={sorted(off_doko['detour'])}")
    check("rxray doko access 与官方整行一致",
          sorted(rx_doko["access"]) == sorted(off_doko["access"]),
          f"\n rx={sorted(rx_doko['access'])}\n off={sorted(off_doko['access'])}")
    check("rxray doko 恰好一条 detour（无多余行）", len(rx_doko["detour"]) == 1, str(rx_doko["detour"]))
    check("rxray doko access 未归一化成 direct",
          rx_doko["access_tags"] == ["ss1"], str(rx_doko["access_tags"]))

    rx_rand = run_doko_random("rxray", RXRAY, OFFICIAL)
    check("rxray random 全部回包", rx_rand["echo"] == N_RANDOM, f"{rx_rand['echo']}/{N_RANDOM}")
    check("rxray random detour 数==会话数（无多余 detour）",
          len(rx_rand["detour_tags"]) == N_RANDOM, str(len(rx_rand["detour_tags"])))
    check("rxray random detour 成员合法",
          all(t in ("ss1", "ss2") for t in rx_rand["detour_tags"]), str(rx_rand["detour_tags"]))
    check("rxray random access==detour 计数（同一次选择）",
          sorted(rx_rand["access_tags"]) == sorted(rx_rand["detour_tags"]),
          f"access={rx_rand['access_tags']} detour={rx_rand['detour_tags']}")
    check("rxray random 日志成员==实际收包服务端（选路一次化）",
          sorted(rx_rand["detour_tags"]) == sorted(
              [t for t, c in rx_rand["server_counts"].items() for _ in range(c)]),
          f"detour={rx_rand['detour_tags']} server={rx_rand['server_counts']}")
    check("rxray random 无 direct 归一化",
          all(t in ("ss1", "ss2") for t in rx_rand["access_tags"]), str(rx_rand["access_tags"]))

    # ---------- TCP 路径（批次 465 补覆盖）----------
    print("== TCP 路径：socks TCP → random balancer ==")
    off_tcp = run_socks_tcp_random("official", OFFICIAL, OFFICIAL)
    check("official tcp 全部回包", off_tcp["echo"] == N_RANDOM, f"{off_tcp['echo']}/{N_RANDOM}")
    check("official tcp detour 数==连接数", len(off_tcp["detour_tags"]) == N_RANDOM,
          str(len(off_tcp["detour_tags"])))
    check("official tcp detour 成员合法",
          all(t in ("ss1", "ss2") for t in off_tcp["detour_tags"]), str(off_tcp["detour_tags"]))
    check("official tcp access==detour 计数",
          sorted(off_tcp["access_tags"]) == sorted(off_tcp["detour_tags"]),
          f"{off_tcp['access_tags']} vs {off_tcp['detour_tags']}")
    check("official tcp 日志成员==实际收包服务端",
          sorted(off_tcp["detour_tags"]) == sorted(
              [t for t, c in off_tcp["server_counts"].items() for _ in range(c)]),
          f"detour={off_tcp['detour_tags']} server={off_tcp['server_counts']}")

    rx_tcp = run_socks_tcp_random("rxray", RXRAY, OFFICIAL)
    check("rxray tcp 全部回包", rx_tcp["echo"] == N_RANDOM, f"{rx_tcp['echo']}/{N_RANDOM}")
    check("rxray tcp detour 数==连接数（无多余 detour）",
          len(rx_tcp["detour_tags"]) == N_RANDOM, str(len(rx_tcp["detour_tags"])))
    check("rxray tcp detour 成员合法",
          all(t in ("ss1", "ss2") for t in rx_tcp["detour_tags"]), str(rx_tcp["detour_tags"]))
    check("rxray tcp access==detour 计数（同一次选择）",
          sorted(rx_tcp["access_tags"]) == sorted(rx_tcp["detour_tags"]),
          f"access={rx_tcp['access_tags']} detour={rx_tcp['detour_tags']}")
    check("rxray tcp 日志成员==实际收包服务端（选路一次化）",
          sorted(rx_tcp["detour_tags"]) == sorted(
              [t for t, c in rx_tcp["server_counts"].items() for _ in range(c)]),
          f"detour={rx_tcp['detour_tags']} server={rx_tcp['server_counts']}")

    print(f"RESULT ok={ok} fail={fail} asserts={asserts}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
