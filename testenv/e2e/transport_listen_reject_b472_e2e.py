#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""批次 b472：非 TCP 传输 listen/rejected 文案取证补齐（hysteria/masque）+ dokodemo UDP Debug 剩余行。

官方 oracle：testenv/bin/xray（Xray 26.11.9, 676eaf6）；rxray：target/debug/rxray（可用 RXRAY_BIN 覆盖）。
端口段固定 26200-26399（UDP/TCP 分开，官方与 rxray 各一端）。**不登记进 artifacts/e2e-all.sh 主表**。

取证结论（26.11.9 实测，原始日志 artifacts/logs/b472-official-*.log / b472-rxray-*.log）：
  1. hysteria 入站启动**只有** `app/proxyman/inbound: creating stream worker on <addr>`，
     **没有任何 listen 行**（官方 transport/internet/hysteria/hub.go 的 Listen 不打日志）；
     错误口令握手在**服务端不写 access rejected**（认证在 HTTP/3 POST /auth 层失败，仅客户端
     `auth failed code 404`）。故 hysteria 侧只断言「无 listen / 无 rejected」，不造行。
  2. masque 入站启动逐字文案（transport/internet/masque/hub.go:79,86）：
       h3  `[Info] transport/internet/masque: listening UDP for MASQUE over HTTP/3 on <addr>`
       h2  `[Info] transport/internet/masque: listening TCP for MASQUE over HTTP/2 on <addr>`
     双 alpn 时两行都在（官方先 h3 后 h2；rxray 启动任务顺序相反，故只断言存在与逐字，不判行序）。
  3. masque 错误认证服务端写：
       `from <peer> rejected  proxy/masque: invalid credentials`（To 为空→两空格、无 sid）
       `[<sid>] app/proxyman/inbound: connection ends > proxy/masque: MASQUE: authentication failed for <name>`
     地址池耗尽（/30 仅 1 个可分配地址，双客户端各建一隧道）**不写 access rejected**，只有
       `[<sid>] ... connection ends > proxy/masque: MASQUE: no address left to assign`。
  4. dokodemo-door UDP direct 的 Debug 分发行序列（processing/received/default route/dialing/
     freedom opened 同 sid）；UDP 包转发**没有** TCP 的 `dialing TCP to` / `CopyRawConn splice`。

动态字段（地址、端口、peer、sid、时间戳）一律正则归一化；官方 buffered logger 行序竞态，
本脚本对官方侧只做「存在性 + 归一化逐字 + sid 同源」断言，不跨异步行判先后。

用法：
    cd /home/user/rxray
    python3 testenv/transport_listen_reject_b472_e2e.py
"""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")
PIN = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"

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


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def wait_tcp(port, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def wait_udp(port, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b"", ("127.0.0.1", port))
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def udp_echo(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            d, a = s.recvfrom(4096)
            s.sendto(b"ECHO:" + d, a)
        except OSError:
            continue
    s.close()


def socks_connect(socks_port, target_port, hold=0.0):
    """发一次 socks5 CONNECT（无认证），返回 (reply, socket)；hold>0 时保持连接。"""
    s = socket.create_connection(("127.0.0.1", socks_port), 6)
    s.sendall(b"\x05\x01\x00")
    s.recv(2)
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if hold:
        time.sleep(hold)
    return rep, s


def start_proc(binpath, cfg_path, log_path, wait_kind, wait_port, ready_timeout=6.0):
    lf = open(log_path, "w")
    p = subprocess.Popen([binpath, "run", "-c", cfg_path], stdout=lf, stderr=subprocess.STDOUT,
                         start_new_session=True)
    ready = wait_udp(wait_port, ready_timeout) if wait_kind == "udp" else wait_tcp(wait_port, ready_timeout)
    if not ready:
        terminate(p, lf)
        raise RuntimeError(f"server not ready on {wait_port} ({wait_kind})")
    return p, lf


def terminate(p, lf=None):
    if p is not None and p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(3)
    if lf is not None:
        lf.close()


def read_log(path):
    try:
        return open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""


def sid_of(line):
    m = re.search(r"\[(\d+)\]", line)
    return m.group(1) if m else None


# ---------------------------------------------------------------------------
# 场景 1：hysteria 入站正常启动（无 listen 行）+ 错误口令（服务端无 rejected）
# ---------------------------------------------------------------------------
def hysteria_server_cfg(port, auth):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "hy-in", "protocol": "hysteria", "listen": "127.0.0.1", "port": port,
                      "settings": {"version": 2, "clients": [{"auth": auth, "email": "u1"}]},
                      "streamSettings": {"network": "hysteria", "security": "tls",
                          "tlsSettings": {"certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                          "hysteriaSettings": {"version": 2, "auth": auth}}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }


def hysteria_client_cfg(socks_port, hy_port, auth):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": socks_port, "settings": {"udp": True}}],
        "outbounds": [{"tag": "hy-out", "protocol": "hysteria",
                       "settings": {"version": 2, "address": "127.0.0.1", "port": hy_port},
                       "streamSettings": {"network": "hysteria", "security": "tls",
                           "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": PIN, "alpn": ["h3"]},
                           "hysteriaSettings": {"version": 2, "auth": auth}}}],
    }


def scenario_hysteria(label, binpath, hy_port, socks_port, logdir):
    srv_log = os.path.join(logdir, f"b472-{label}-hysteria-start.log")
    srv_cfg = write_cfg(hysteria_server_cfg(hy_port, "hysecret"))
    p, lf = start_proc(binpath, srv_cfg, srv_log, "udp", hy_port)
    time.sleep(2.2)
    terminate(p, lf)
    start_text = read_log(srv_log)

    # 错误口令握手：服务端 + 客户端
    wrong_srv_log = os.path.join(logdir, f"b472-{label}-hysteria-wrongauth-srv.log")
    wrong_cli_log = os.path.join(logdir, f"b472-{label}-hysteria-wrongauth-cli.log")
    sp = write_cfg(hysteria_server_cfg(hy_port, "hysecret"))
    cp = write_cfg(hysteria_client_cfg(socks_port, hy_port, "WRONGPASS"))
    sf = open(wrong_srv_log, "w"); cf = open(wrong_cli_log, "w")
    srv = subprocess.Popen([binpath, "run", "-c", sp], stdout=sf, stderr=subprocess.STDOUT, start_new_session=True)
    cli = None
    try:
        assert wait_udp(hy_port)
        cli = subprocess.Popen([binpath, "run", "-c", cp], stdout=cf, stderr=subprocess.STDOUT, start_new_session=True)
        assert wait_tcp(socks_port)
        time.sleep(1.0)
        rep, s = socks_connect(socks_port, 26299)
        s.close()
        time.sleep(1.5)
    finally:
        terminate(cli); terminate(srv, sf); cf.close()
    wrong_text = read_log(wrong_srv_log)

    # ---- 断言（每侧 5 项）----
    check(f"[{label}] hysteria 启动有 creating stream worker",
          f"app/proxyman/inbound: creating stream worker on 127.0.0.1:{hy_port}" in start_text,
          start_text[-400:])
    check(f"[{label}] hysteria 启动无 listening UDP 行",
          f"listening UDP on 127.0.0.1:{hy_port}" not in start_text)
    check(f"[{label}] hysteria 启动无 listening tcp 行",
          f"listening tcp on 127.0.0.1:{hy_port}" not in start_text)
    check(f"[{label}] hysteria 错误口令服务端无 rejected access 行",
          " rejected " not in wrong_text and "rejected  proxy/hysteria" not in wrong_text,
          wrong_text[-500:])
    check(f"[{label}] hysteria 错误口令服务端无 invalid credentials",
          "invalid credentials" not in wrong_text, wrong_text[-500:])


# ---------------------------------------------------------------------------
# 场景 2：masque 入站启动 listen 逐字（h2 / h3 / both）
# ---------------------------------------------------------------------------
def masque_server_cfg(port, alpn, pool="10.0.0.1/24", users=None):
    users = users or [{"email": "u1", "pass": "p1"}]
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "m-in", "protocol": "masque", "listen": "127.0.0.1", "port": port,
                      "settings": {"address": [pool], "users": users, "mtu": 1280},
                      "streamSettings": {"network": "masque", "security": "tls",
                          "tlsSettings": {"alpn": alpn, "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                          "masqueSettings": {}}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}],
    }


def scenario_masque_listen(label, binpath, ports, logdir):
    # ports = {"h2": p, "h3": p, "both": p}
    specs = [("h2", ["h2"], "tcp"), ("h3", [], "udp"), ("both", ["h2", "h3"], "tcp")]
    texts = {}
    for variant, alpn, kind in specs:
        port = ports[variant]
        log_path = os.path.join(logdir, f"b472-{label}-masque-start-{variant}.log")
        cfg = write_cfg(masque_server_cfg(port, alpn))
        p, lf = start_proc(binpath, cfg, log_path, kind, port)
        time.sleep(2.4)
        terminate(p, lf)
        texts[variant] = read_log(log_path)

    h2, h3, both = texts["h2"], texts["h3"], texts["both"]
    p2, p3, pb = ports["h2"], ports["h3"], ports["both"]
    check(f"[{label}] masque h2 逐字 listen TCP for HTTP/2",
          f"transport/internet/masque: listening TCP for MASQUE over HTTP/2 on 127.0.0.1:{p2}" in h2, h2[-400:])
    check(f"[{label}] masque h2 不再用泛化 tcp 行",
          f"transport/internet/tcp: listening tcp on 127.0.0.1:{p2}" not in h2)
    check(f"[{label}] masque h3 逐字 listen UDP for HTTP/3",
          f"transport/internet/masque: listening UDP for MASQUE over HTTP/3 on 127.0.0.1:{p3}" in h3, h3[-400:])
    check(f"[{label}] masque h3 不再用泛化 udp 行",
          f"transport/internet/udp: listening UDP on 127.0.0.1:{p3}" not in h3)
    check(f"[{label}] masque both 双行齐备（h2+h3）",
          f"listening TCP for MASQUE over HTTP/2 on 127.0.0.1:{pb}" in both
          and f"listening UDP for MASQUE over HTTP/3 on 127.0.0.1:{pb}" in both, both[-500:])
    check(f"[{label}] masque 启动有 creating stream worker",
          f"app/proxyman/inbound: creating stream worker on 127.0.0.1:{p2}" in h2
          and f"app/proxyman/inbound: creating stream worker on 127.0.0.1:{p3}" in h3)


# ---------------------------------------------------------------------------
# 场景 3：masque 错误认证 rejected + connection ends
# ---------------------------------------------------------------------------
def masque_client_cfg(socks_port, mq_port, passwd):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                      "port": socks_port, "settings": {"auth": "noauth", "udp": True}}],
        "outbounds": [{"tag": "m", "protocol": "masque",
                       "settings": {"address": "127.0.0.1", "port": mq_port, "host": "localhost",
                                    "path": "/.well-known/masque/ip/*/*/"},
                       "streamSettings": {"network": "masque", "security": "tls",
                           "tlsSettings": {"serverName": "localhost", "alpn": ["h2"],
                                           "pinnedPeerCertSha256": PIN},
                           "masqueSettings": {"allowSelfSigned": True, "user": "u1", "pass": passwd}}}],
    }


def scenario_masque_auth(label, binpath, mq_port, socks_port, logdir):
    srv_log = os.path.join(logdir, f"b472-{label}-masque-auth-srv.log")
    cli_log = os.path.join(logdir, f"b472-{label}-masque-auth-cli.log")
    sp = write_cfg(masque_server_cfg(mq_port, ["h2"]))
    cp = write_cfg(masque_client_cfg(socks_port, mq_port, "WRONGPASS"))
    sf = open(srv_log, "w"); cf = open(cli_log, "w")
    srv = subprocess.Popen([binpath, "run", "-c", sp], stdout=sf, stderr=subprocess.STDOUT, start_new_session=True)
    cli = None
    try:
        assert wait_tcp(mq_port)
        cli = subprocess.Popen([binpath, "run", "-c", cp], stdout=cf, stderr=subprocess.STDOUT, start_new_session=True)
        assert wait_tcp(socks_port)
        time.sleep(1.0)
        rep, s = socks_connect(socks_port, 26299)
        s.close()
        time.sleep(1.6)
    finally:
        terminate(cli); terminate(srv, sf); cf.close()
    text = read_log(srv_log)

    # access 行实际带 `YYYY/MM/DD HH:MM:SS.micro` 时间戳前缀（动态字段，脚本头已声明归一化），
    # 故行首锚点容忍可选时间戳；from 起的主体仍严格逐字：两空格、无 sid、Reason 前缀不变。
    rej = re.search(
        r"^(?:\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ )?"
        r"(from 127\.0\.0\.1:\d+ rejected  proxy/masque: invalid credentials)$",
        text, re.M)
    check(f"[{label}] masque 错误认证 rejected 行逐字（两空格/无 sid/Reason 前缀）",
          rej is not None, text[-600:])
    if rej:
        # 只对 from 主体（group(1)）做无方括号判定，时间戳前缀不参与 sid 检查。
        check(f"[{label}] masque rejected access 行不带 [sid]",
              "[" not in rej.group(1), rej.group(1))
    else:
        check(f"[{label}] masque rejected access 行不带 [sid]", False, "缺 rejected 行")
    ends = re.search(r"\[(\d+)\] app/proxyman/inbound: connection ends > proxy/masque: "
                     r"MASQUE: authentication failed for u1", text)
    check(f"[{label}] masque 认证失败 connection ends 行（带 sid + 用户名）",
          ends is not None, text[-600:])
    check(f"[{label}] masque connection ends sid 为数字",
          ends is not None and ends.group(1).isdigit(), str(ends.group(1) if ends else None))
    check(f"[{label}] masque rejected Reason 固定 invalid credentials",
          "rejected  proxy/masque: invalid credentials" in text, text[-400:])


# ---------------------------------------------------------------------------
# 场景 4：masque 地址池耗尽（/30 仅 1 地址，双客户端）——只有 connection ends，无 rejected
# ---------------------------------------------------------------------------
def scenario_masque_exhaust(label, binpath, mq_port, sp1, sp2, logdir):
    srv_log = os.path.join(logdir, f"b472-{label}-masque-exhaust-srv.log")
    cp1 = write_cfg(masque_client_cfg(sp1, mq_port, "p1"))
    cp2 = write_cfg(masque_client_cfg(sp2, mq_port, "p1"))
    sp = write_cfg(masque_server_cfg(mq_port, ["h2"], pool="10.0.0.1/30"))
    sf = open(srv_log, "w")
    srv = subprocess.Popen([binpath, "run", "-c", sp], stdout=sf, stderr=subprocess.STDOUT, start_new_session=True)
    c1 = c2 = None
    s1 = s2 = None
    try:
        assert wait_tcp(mq_port)
        l1 = open(os.path.join(logdir, f"b472-{label}-masque-exhaust-cli1.log"), "w")
        l2 = open(os.path.join(logdir, f"b472-{label}-masque-exhaust-cli2.log"), "w")
        c1 = subprocess.Popen([binpath, "run", "-c", cp1], stdout=l1, stderr=subprocess.STDOUT, start_new_session=True)
        c2 = subprocess.Popen([binpath, "run", "-c", cp2], stdout=l2, stderr=subprocess.STDOUT, start_new_session=True)
        assert wait_tcp(sp1) and wait_tcp(sp2)
        time.sleep(1.0)
        _, s1 = socks_connect(sp1, 26298, hold=0.0)  # 保持第一条隧道
        time.sleep(2.2)
        _, s2 = socks_connect(sp2, 26299, hold=0.0)
        # 轮询服务端耗尽 ends（官方/rxray 均可能有调度延迟）
        deadline = time.time() + 8.0
        while time.time() < deadline:
            if "no address left to assign" in read_log(srv_log):
                break
            time.sleep(0.3)
        time.sleep(0.6)
    finally:
        for s in (s1, s2):
            if s is not None:
                try: s.close()
                except OSError: pass
        terminate(c1); terminate(c2); terminate(srv, sf)
    text = read_log(srv_log)

    check(f"[{label}] masque 地址池耗尽 connection ends 行",
          "connection ends > proxy/masque: MASQUE: no address left to assign" in text, text[-600:])
    check(f"[{label}] masque 地址池耗尽不写 access rejected（官方源码无 log.Record）",
          " rejected " not in text, text[-600:])


# ---------------------------------------------------------------------------
# 场景 5：dokodemo-door UDP direct + UDP echo，Debug 分发行序列 + sid 同源
# ---------------------------------------------------------------------------
def dokodemo_udp_cfg(doko_port, echo_port):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{"tag": "doko", "listen": "127.0.0.1", "port": doko_port,
                      "protocol": "dokodemo-door",
                      "settings": {"address": "127.0.0.1", "port": echo_port, "network": "udp"}}],
        "outbounds": [{"tag": "f", "protocol": "freedom",
                       "settings": {"finalRules": [{"action": "allow", "network": "udp", "ip": ["127.0.0.0/8"]}]}}],
    }


def scenario_dokodemo_udp(label, binpath, doko_port, echo_port, logdir):
    srv_log = os.path.join(logdir, f"b472-{label}-dokodemo-udp-debug.log")
    stop = threading.Event()
    threading.Thread(target=udp_echo, args=(echo_port, stop), daemon=True).start()
    time.sleep(0.3)
    cfg = write_cfg(dokodemo_udp_cfg(doko_port, echo_port))
    p, lf = start_proc(binpath, cfg, srv_log, "udp", doko_port)
    peer_port = None
    reply = b""
    try:
        time.sleep(1.6)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(4)
        u.sendto(b"PING", ("127.0.0.1", doko_port))
        try:
            reply, _ = u.recvfrom(4096)
        except OSError:
            reply = b""
        peer_port = u.getsockname()[1]
        u.close()
        time.sleep(1.3)
    finally:
        terminate(p, lf)
        stop.set()
    text = read_log(srv_log)

    proc = re.search(r"\[Debug\] \[(\d+)\] proxy/dokodemo: processing connection from: 127\.0\.0\.1:(\d+)", text)
    recv = re.search(r"\[Info\] \[(\d+)\] proxy/dokodemo: received request for 127\.0\.0\.1:\d+", text)
    route = re.search(r"\[Info\] \[(\d+)\] app/dispatcher: default route for udp:127\.0\.0\.1:%d" % echo_port, text)
    dial = re.search(r"\[Debug\] \[(\d+)\] transport/internet: dialing to udp:127\.0\.0\.1:%d" % echo_port, text)
    opened = re.search(r"\[Info\] \[(\d+)\] proxy/freedom: connection opened to udp:127\.0\.0\.1:%d, "
                       r"local endpoint \[::\]:\d+, remote endpoint 127\.0\.0\.1:%d" % (echo_port, echo_port), text)
    # 同 masque rejected：容忍可选时间戳前缀，accepted 主体（peer/udp 目标/[doko >> f]）仍逐字锚定行尾。
    acc = re.search(
        r"^(?:\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ )?"
        r"from 127\.0\.0\.1:\d+ accepted udp:127\.0\.0\.1:%d \[doko >> f\]$" % echo_port,
        text, re.M)

    check(f"[{label}] dokodemo UDP processing Debug 行（含 peer）", proc is not None, text[-600:])
    check(f"[{label}] dokodemo UDP received Info 行", recv is not None, text[-600:])
    check(f"[{label}] dokodemo UDP default route 行", route is not None, text[-600:])
    check(f"[{label}] dokodemo UDP dialing to udp Debug 行", dial is not None, text[-600:])
    check(f"[{label}] dokodemo UDP freedom opened 行（local/remote endpoint）", opened is not None, text[-600:])
    sids = [m.group(1) for m in (proc, recv, route, dial, opened) if m]
    check(f"[{label}] dokodemo UDP 五行 sid 同源", len(sids) == 5 and len(set(sids)) == 1, str(sids))
    check(f"[{label}] dokodemo UDP access accepted 行（[doko >> f]）", acc is not None, text[-600:])
    check(f"[{label}] dokodemo UDP echo 数据面回包", reply == b"ECHO:PING", repr(reply))
    check(f"[{label}] dokodemo UDP 无 TCP 专属 splice/dialing TCP 行",
          "CopyRawConn splice" not in text and "dialing TCP to" not in text, text[-400:])


def main():
    logdir = os.path.join(ROOT, "..", "artifacts", "logs")
    os.makedirs(logdir, exist_ok=True)
    # 官方与 rxray 各一端，端口段 26200-26399，互不重叠。
    sides = [
        ("official", OFFICIAL, {
            "hy": (26200, 26210),
            "mq_listen": {"h2": 26220, "h3": 26221, "both": 26222},
            "mq_auth": (26223, 26213),
            "mq_exhaust": (26224, 26214, 26215),
            "doko": (26240, 26241),
        }),
        ("rxray", RXRAY, {
            "hy": (26201, 26211),
            "mq_listen": {"h2": 26230, "h3": 26231, "both": 26232},
            "mq_auth": (26233, 26216),
            "mq_exhaust": (26234, 26217, 26218),
            "doko": (26242, 26243),
        }),
    ]
    for label, binpath, ports in sides:
        print(f"== {label} ({binpath}) ==")
        scenario_hysteria(label, binpath, ports["hy"][0], ports["hy"][1], logdir)
        scenario_masque_listen(label, binpath, ports["mq_listen"], logdir)
        scenario_masque_auth(label, binpath, ports["mq_auth"][0], ports["mq_auth"][1], logdir)
        scenario_masque_exhaust(label, binpath, *ports["mq_exhaust"], logdir)
        scenario_dokodemo_udp(label, binpath, ports["doko"][0], ports["doko"][1], logdir)
    print(f"RESULT ok={ok} fail={fail}")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
