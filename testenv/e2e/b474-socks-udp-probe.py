#!/usr/bin/env python3
"""批次 b474：socks **出站**原生 UDP ASSOCIATE 双侧对照探针（官方 oracle vs rxray）。

本脚本是 b474 第二阶段（实现/放行后）的**可执行实测方案**，本批次（只读取证）
按约束**不执行**本脚本，仅编写。运行方式：

    python3 testenv/b474-socks-udp-probe.py
    RXRAY_BIN=/path/to/rxray python3 testenv/b474-socks-udp-probe.py

拓扑（每侧 official / rxray 各跑一遍，串行，端口按侧分开）：

    Python 裸 SOCKS5 UDP 客户端(Assoc)
      -> 被测进程 socks 入站(udp:true, 本地入口)
        -> 路由 network=udp -> socks 出站(tag=socks-out)
          -> 上游官方 socks5 服务端(udp:true/false) 或 Python 裸 socks5 上游
            -> Python UDP echo(26501)

覆盖四组场景（断言编号对应 artifacts/plans/b474-socks-udp-associate-plan.md
第六节断言 1-26 与第二节官方源码条目）：

- A 组：官方上游 udp:true 正常 ASSOCIATE + UDP echo（短包/1400B/保活/回收）。
- B 组：官方上游 udp:false 拒绝 ASSOCIATE（REP=0x07、错误链、不挂起、不直达 echo）。
- C 组：Python 裸 socks5 上游逐字节校验 ASSOCIATE 报文序列 + BND=0.0.0.0 兜底。
- D 组：RFC1929 账密（正确/错误）+ 域名目标 ATYP=0x03。

断言命名统一为 ``<which>-<组><编号> 中文描述(#对应计划条目)``，与
testenv/mux_client_log_b473_e2e.py 一致；末尾打印 ``RESULT ok=N fail=N``。

端口段 26500-26599（已避开 b472 的 26200-26399、b473 的 26400-26499；
265 段经 grep 确认无其它脚本占用）。

重要预期（实现前基线）：
- official 侧 A/B/C/D 必须全绿，用于验证探针自身与官方行为基线；
- rxray 侧在 b474 实现落地前，A/C/D 数据面与 B 错误链断言预期 FAIL
  （现状断裂臂 src/main.rs:12779-12785 直接 eprintln 丢弃且不回 BND），
  这是缺口固化而非脚本缺陷；实现后双侧应全绿。
- 日志级别/前缀/[sid] 渲染以第二阶段实测为准；本脚本对错误链采用
  「关键片段子串 + 允许集合」判定，不硬编码完整时间戳/前缀。

不登记进 artifacts/e2e-all.sh（与 b473 同策略，待实现后门禁阶段再决定）。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

# E2E_PORTS: 26501(UDP echo), 26511-26514(官方上游 ok/reject),
#             26521-26528(被测客户端 A/B/C/D), 26531-26532(Python 裸上游)
ECHO = 26501
UP = {
    "official": {"ok": 26511, "reject": 26513},
    "rxray": {"ok": 26512, "reject": 26514},
}
CLI = {
    "official": {"A": 26521, "B": 26523, "C": 26525, "D": 26527},
    "rxray": {"A": 26522, "B": 26524, "C": 26526, "D": 26528},
}
RAW_UP = {"official": 26531, "rxray": 26532}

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


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def recv_n(sock, n, timeout=6.0):
    """精确读 n 字节；对端关闭抛 EOFError，超时抛 socket.timeout。"""
    sock.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"want {n} got {len(buf)}")
        buf += chunk
    return buf


def wait_tcp(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def dump_log(name, text):
    """把被测子进程 stdout 落盘 artifacts/logs，便于 closeout 附证据（失败不影响主流程）。"""
    path = os.path.join(ROOT, "..", "artifacts", "logs", name)
    try:
        with open(path, "w") as f:
            f.write(text)
    except OSError:
        pass


def start_proc(binpath, cfg, tag, port):
    d = tempfile.mkdtemp(prefix=f"b474-{tag}-")
    cp = os.path.join(d, "c.json")
    with open(cp, "w") as f:
        json.dump(cfg, f)
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p = subprocess.Popen([binpath, "run", "-c", cp], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True, env=env)
    if not wait_tcp(port):
        # 不立即 kill，保留输出供断言；调用方 stop 时回收。
        print(f"  [warn] {tag} 端口 {port} 未在超时内就绪")
    time.sleep(0.4)
    return p


def stop_proc(p):
    if p is None:
        return "", False
    p.terminate()
    try:
        out = p.communicate(timeout=8)[0]
        return out, False
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
        return out, True


# ---------------------------------------------------------------------------
# Python UDP echo 目标（模拟 DNS 等 UDP 目标，原样回显并计数）
# ---------------------------------------------------------------------------

class EchoServer:
    def __init__(self, port):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", port))
        self.s.settimeout(0.2)
        self.stop = threading.Event()
        self.count = 0
        self.last = b""
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self):
        while not self.stop.is_set():
            try:
                d, a = self.s.recvfrom(65535)
            except OSError:
                continue
            self.count += 1
            self.last = d
            try:
                self.s.sendto(b"ECHO:" + d, a)
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            self.s.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 裸 SOCKS5 UDP 客户端（探针侧，连被测进程的 socks 入站）
# ---------------------------------------------------------------------------

class Assoc:
    """裸 SOCKS5 UDP ASSOCIATE 客户端；被测端不回 BND 时不抛异常，relay=None。"""

    def __init__(self, port, timeout=5.0):
        self.ctl_closed = False
        self.rep = b""
        self.relay = None
        self.ctl = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.ctl.settimeout(timeout)
        self.ctl.sendall(b"\x05\x01\x00")
        try:
            greet = recv_n(self.ctl, 2, timeout)
            if greet != b"\x05\x00":
                self.ctl_closed = True
        except (OSError, EOFError):
            self.ctl_closed = True
        if not self.ctl_closed:
            self.ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            try:
                self.rep = self.ctl.recv(64)
            except OSError:
                self.rep = b""
            if len(self.rep) >= 10 and self.rep[0] == 0x05 and self.rep[1] == 0x00:
                self.relay = (
                    socket.inet_ntoa(self.rep[4:8]),
                    int.from_bytes(self.rep[8:10], "big"),
                )
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.settimeout(timeout)
        self.u.bind(("127.0.0.1", 0))

    def send_udp(self, host, port, payload, atyp=None):
        if self.relay is None:
            raise OSError("no relay BND")
        if atyp is None:
            try:
                addr = socket.inet_aton(host)
                atyp = 0x01
            except OSError:
                addr = bytes([len(host)]) + host.encode()
                atyp = 0x03
        elif atyp == 0x01:
            addr = socket.inet_aton(host)
        elif atyp == 0x03:
            addr = bytes([len(host)]) + host.encode()
        elif atyp == 0x04:
            addr = socket.inet_pton(socket.AF_INET6, host)
        else:
            raise ValueError(atyp)
        pkt = b"\x00\x00\x00" + bytes([atyp]) + addr + port.to_bytes(2, "big") + payload
        self.u.sendto(pkt, self.relay)

    def recv_udp(self, timeout=3.0):
        # SOCKS5 UDP 数据报：RSV(2)+FRAG(1)+ATYP(1)+ADDR(变长)+PORT(2)+DATA。
        # 载荷起始偏移：IPv4=10、IPv6=22、域名=7+域名长度（首轮探针误在
        # IPv4/IPv6 分支又 +2，导致剥掉载荷前两字节，已按 RFC1928 修正）。
        self.u.settimeout(timeout)
        try:
            data, _ = self.u.recvfrom(65535)
        except OSError:
            return b""
        if len(data) < 4 or data[2] != 0:
            return b""
        atyp = data[3]
        if atyp == 0x01:
            off = 10
        elif atyp == 0x04:
            off = 22
        elif atyp == 0x03:
            off = 7 + data[4]
        else:
            return b""
        if len(data) < off:
            return b""
        return data[off:]

    def wait_ctl_close(self, timeout=6.0):
        """B 组用：观察 ASSOCIATE 控制连接是否被对端关闭/回非 0 REP。"""
        if self.ctl_closed:
            return True
        self.ctl.settimeout(timeout)
        try:
            chunk = self.ctl.recv(1)
            if chunk == b"":
                self.ctl_closed = True
                return True
            # 某些失败路径会先回 REP（非 0）再关；读到字节即视为有明确失败响应。
            if self.rep == b"":
                self.rep = chunk
            return True
        except OSError:
            return False

    def close(self):
        try:
            self.u.close()
        except OSError:
            pass
        try:
            self.ctl.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Python 裸 SOCKS5 上游（C/D 组）：逐字节记录握手，可回成功/拒绝/BND=0.0.0.0/账密
# ---------------------------------------------------------------------------

class RawSocksUpstream:
    def __init__(self, port, bnd_zero=False, require_auth=False, bad_auth=False):
        self.port = port
        self.bnd_zero = bnd_zero
        self.require_auth = require_auth
        self.bad_auth = bad_auth
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", port))
        self.srv.listen(4)
        self.srv.settimeout(0.2)
        self.stop = threading.Event()
        self.events = []          # ("methods"|"auth"|"request", bytes)
        self.udp_seen = []        # 收到的 SOCKS UDP 数据报原始字节
        self.udp_port = 0
        self.udp_sock = None
        self.conns = []           # 已接受的控制 TCP 连接，close 时统一关闭
        self.t = threading.Thread(target=self._accept_loop, daemon=True)
        self.t.start()

    def _accept_loop(self):
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except OSError:
                continue
            self.conns.append(c)
            try:
                self._handle(c)
            except (OSError, EOFError):
                pass
            finally:
                try:
                    self.conns.remove(c)
                except ValueError:
                    pass
                try:
                    c.close()
                except OSError:
                    pass

    def _handle(self, c):
        c.settimeout(6.0)
        # (a) 方法提议：[VER, NMETHODS, METHODS...]
        hdr = recv_n(c, 2)
        nmethods = hdr[1]
        methods = recv_n(c, nmethods)
        self.events.append(("methods", hdr + methods))
        if self.require_auth:
            c.sendall(b"\x05\x02")
            sub = recv_n(c, 2)
            ulen = sub[1]
            user = recv_n(c, ulen)
            plen = recv_n(c, 1)[0]
            passw = recv_n(c, plen)
            self.events.append(("auth", user + b":" + passw))
            c.sendall(b"\x01\x01" if self.bad_auth else b"\x01\x00")
            if self.bad_auth:
                return
        else:
            c.sendall(b"\x05\x00")
        # (d) 命令请求：[VER, CMD, RSV, ATYP, ADDR, PORT]
        head = recv_n(c, 3)
        cmd = head[1]
        atyp = recv_n(c, 1)[0]
        if atyp == 0x01:
            addr = recv_n(c, 4)
        elif atyp == 0x04:
            addr = recv_n(c, 16)
        elif atyp == 0x03:
            alen = recv_n(c, 1)[0]
            addr = recv_n(c, alen)
        else:
            return
        portb = recv_n(c, 2)
        self.events.append(("request", head + bytes([atyp]) + addr + portb))
        if cmd != 0x03:
            return
        # UDP 中继 socket（每连接一个）
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(("127.0.0.1", 0))
        self.udp_sock = u
        self.udp_port = u.getsockname()[1]
        ut = threading.Thread(target=self._udp_loop, args=(u,), daemon=True)
        ut.start()
        bnd_ip = b"\x00\x00\x00\x00" if self.bnd_zero else b"\x7f\x00\x00\x01"
        c.sendall(b"\x05\x00\x00\x01" + bnd_ip + self.udp_port.to_bytes(2, "big"))
        # 控制 TCP 保活：读到 EOF 即结束（官方 client.go:78-82 defer close）
        while not self.stop.is_set():
            try:
                if c.recv(1) == b"":
                    break
            except OSError:
                break

    def _udp_loop(self, u):
        u.settimeout(0.2)
        while not self.stop.is_set():
            try:
                d, a = u.recvfrom(65535)
            except OSError:
                continue
            self.udp_seen.append(d)
            if len(d) < 4 or d[2] != 0:
                continue
            atyp = d[3]
            off = 4
            if atyp == 0x01:
                off = 8
            elif atyp == 0x04:
                off = 20
            elif atyp == 0x03:
                off = 5 + d[4]
            else:
                continue
            if off + 2 > len(d):
                continue
            dst_port = int.from_bytes(d[off:off + 2], "big")
            payload = d[off + 2:]
            # 回一个封装好的 SOCKS5 UDP 数据报（ATYP=IPv4，目标端口沿用请求）
            resp = (b"\x00\x00\x00\x01\x7f\x00\x00\x01"
                    + dst_port.to_bytes(2, "big") + b"ECHO:" + payload)
            try:
                u.sendto(resp, a)
            except OSError:
                pass

    def close(self):
        # 先置停止位、关闭已接受控制连接，再关监听/UDP socket，最后 join accept
        # 线程；避免 C5 第二轮在同一端口 26531 立即重绑时，旧监听 socket 仍被
        # accept 线程持有而报 EADDRINUSE（首轮实测竞态）。
        self.stop.set()
        for c in list(self.conns):
            try:
                c.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass
        if self.udp_sock is not None:
            try:
                self.udp_sock.close()
            except OSError:
                pass
        self.t.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 配置生成
# ---------------------------------------------------------------------------

def upstream_cfg(port, udp_enabled, address=None):
    """官方 xray 上游 socks 服务端（udp:true 正常 / udp:false 拒绝）。"""
    inbound = {
        "tag": "up-in", "listen": "127.0.0.1", "port": port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": bool(udp_enabled)},
    }
    if address:
        inbound["settings"]["address"] = address  # 强制 BND 地址（protocol.go:199-201）
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [inbound],
        "outbounds": [{
            "tag": "f", "protocol": "freedom",
            "settings": {"finalRules": [
                {"action": "allow", "network": "udp", "ip": ["127.0.0.0/8"]},
                {"action": "allow", "network": "tcp", "ip": ["127.0.0.0/8"]},
            ]},
        }],
    }


def client_cfg(cli_port, up_port, user=None, password=None, up_host="127.0.0.1"):
    """被测进程：本地 socks 入站(udp:true) -> socks 出站 -> 上游。"""
    socks_out = {"address": up_host, "port": up_port}
    if user is not None:
        socks_out["user"] = user
        socks_out["pass"] = password or ""
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        "inbounds": [{
            "tag": "socks-in", "listen": "127.0.0.1", "port": cli_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [{"tag": "socks-out", "protocol": "socks", "settings": socks_out}],
        "routing": {
            "domainMatcher": "hybrid", "domainStrategy": "AsIs",
            "rules": [{"type": "field", "network": "udp", "outboundTag": "socks-out"}],
        },
    }


def bin_for(which):
    return OFFICIAL if which == "official" else RXRAY


def lines_of(text):
    return text.splitlines() if text else []


def has_any(text, needles):
    return any(n in text for n in needles)


# ---------------------------------------------------------------------------
# A 组：官方上游正常 ASSOCIATE + UDP echo
# ---------------------------------------------------------------------------

def run_a(which, echo):
    up_port = UP[which]["ok"]
    cli_port = CLI[which]["A"]
    up_p = start_proc(OFFICIAL, upstream_cfg(up_port, True), f"a-up-{which}", up_port)
    cli_p = start_proc(bin_for(which), client_cfg(cli_port, up_port), f"a-cli-{which}", cli_port)
    got_short = b""
    got_big = b""
    assoc = None
    try:
        assoc = Assoc(cli_port)
        if assoc.relay is not None:
            assoc.send_udp("127.0.0.1", ECHO, b"PING")
            got_short = assoc.recv_udp(3.0)
            time.sleep(0.8)  # 间隔发包，行为级验证控制 TCP 保活（client.go:127-132）
            big = bytes([0x41]) * 1400
            assoc.send_udp("127.0.0.1", ECHO, big)
            got_big = assoc.recv_udp(4.0)
    except OSError as e:
        print(f"  [{which}] A 组探针异常: {e}")
    finally:
        if assoc is not None:
            assoc.close()
    time.sleep(1.2)
    cli_out, cli_killed = stop_proc(cli_p)
    up_out, up_killed = stop_proc(up_p)
    dump_log(f"b474-{which}-A-client.log", cli_out)
    dump_log(f"b474-{which}-A-upstream.log", up_out)
    cl, ul = lines_of(cli_out), lines_of(up_out)

    check(f"{which}-A1 入站 ASSOCIATE 回包 REP=0 且 BND 端口非0(#6.1-断言1)",
          assoc is not None and len(assoc.rep) >= 10 and assoc.rep[1] == 0
          and assoc.relay is not None and assoc.relay[1] > 0,
          f"rep={assoc.rep.hex() if assoc else None}")
    check(f"{which}-A2 短包 UDP echo 往返载荷一致(#6.1-断言2)",
          got_short == b"ECHO:PING", f"got={got_short[:40]!r}")
    check(f"{which}-A3 1400B 边界包往返字节一致(#6.1-断言2)",
          got_big == b"ECHO:" + bytes([0x41]) * 1400, f"len={len(got_big)}")
    check(f"{which}-A4 上游 send packet 目标与字节数正确(#6.1-断言3/断言6,server.go:266)",
          any(f"proxy/socks: send packet to udp:127.0.0.1:{ECHO} with 4 bytes" in l for l in ul)
          and any(f"with 1400 bytes" in l and f"udp:127.0.0.1:{ECHO}" in l for l in ul),
          "缺 send packet 行")
    check(f"{which}-A5 上游首包 client UDP connection from 恰好1条 Info(#6.1-断言5,server.go:246)",
          sum("proxy/socks: client UDP connection from" in l for l in ul) == 1
          and any("[Info]" in l for l in ul if "client UDP connection from" in l),
          "缺首包 Info 行")
    check(f"{which}-A6 上游 access accepted udp 目标(#6.1-断言7,server.go:267-274)",
          any(f"accepted udp:127.0.0.1:{ECHO}" in l for l in ul), "缺 access 行")
    check(f"{which}-A7 成功路径无出站错误链(#6.1-断言8,client.go:108/149/171)",
          not has_any(cli_out, ["failed to establish connection to server",
                                 "failed to create UDP connection",
                                 "server rejects request",
                                 "failed to process outbound traffic"]),
          "成功路径出现错误链")
    check(f"{which}-A8 间隔0.8s后第二包仍往返(控制TCP保活,#6.1-断言4,client.go:78-82/127-132)",
          got_big == b"ECHO:" + bytes([0x41]) * 1400, "第二包未成功，控制连接可能已断")
    check(f"{which}-A9 关闭后被测进程无 panic 且正常退出(#6.1-断言9)",
          not cli_killed and "panic" not in cli_out.lower(),
          f"killed={cli_killed}")


# ---------------------------------------------------------------------------
# B 组：上游 udp:false 拒绝 ASSOCIATE（REP=0x07 + 错误链 + 不挂起 + 不直达）
# ---------------------------------------------------------------------------

def run_b(which, echo):
    up_port = UP[which]["reject"]
    cli_port = CLI[which]["B"]
    echo_before = echo.count
    up_p = start_proc(OFFICIAL, upstream_cfg(up_port, False), f"b-up-{which}", up_port)
    cli_p = start_proc(bin_for(which), client_cfg(cli_port, up_port), f"b-cli-{which}", cli_port)
    assoc = None
    closed = False
    rep_nonzero = False
    try:
        assoc = Assoc(cli_port)
        # xray 入站 UDP ASSOCIATE 为懒触发：探针必须先发一个 UDP 包，入站才会
        # 经 dispatcher 发起出站 socks UDP ASSOCIATE；上游 udp:false 回 REP=0x07。
        # 官方入站控制 TCP 是保活主连接（proxy/socks/server.go:185-190：io.Copy
        # 阻塞读控制 TCP，直到客户端关闭），出站 UDP 被拒后并不主动关闭它
        # （2026-12-05 11:59:20 实测：错误链约 1ms 内落日志、UDP 数据面 closed
        # pipe，但控制 TCP 一直存活到探针超时关闭）。故 B5 以「窗口内出现明确失败
        # 信号（控制关闭 / 非 0 REP / 出站错误链）」为准，不强制控制 TCP 关闭；
        # 触发包在 ASSOCIATE 握手阶段即被上游拒绝，不会进入 UDP 数据面（B6）。
        if assoc.relay is not None:
            try:
                assoc.send_udp("127.0.0.1", ECHO, b"BTRIG")
            except OSError:
                pass
        closed = assoc.wait_ctl_close(3.0)
        rep_nonzero = bool(assoc.rep and len(assoc.rep) >= 2 and assoc.rep[1] != 0)
    except OSError as e:
        print(f"  [{which}] B 组探针异常: {e}")
    finally:
        if assoc is not None:
            assoc.close()
    time.sleep(1.2)
    cli_out, cli_killed = stop_proc(cli_p)
    up_out, _ = stop_proc(up_p)
    dump_log(f"b474-{which}-B-client.log", cli_out)
    dump_log(f"b474-{which}-B-upstream.log", up_out)
    cl, ul = lines_of(cli_out), lines_of(up_out)

    check(f"{which}-B1 上游 udp:false 服务端记 UDP is not enabled(#6.3-断言12,protocol.go:171-175)",
          any("UDP is not enabled." in l for l in ul), "上游缺 UDP is not enabled")
    check(f"{which}-B2 被测客户端日志含 server rejects request: 7(#6.3-断言12,protocol.go:514)",
          any("server rejects request: 7" in l for l in cl), "缺 REP=7 错误")
    check(f"{which}-B3 错误链含 failed to establish connection to server(#6.3-断言13,client.go:108)",
          any("failed to establish connection to server" in l for l in cl), "缺握手包装")
    check(f"{which}-B4 错误链外层 failed to process outbound traffic(#6.3-断言13,handler.go:249-251)",
          any("failed to process outbound traffic" in l for l in cl), "缺出站错误外层")
    b5_chain = has_any(cli_out, ["server rejects request: 7",
                                  "failed to establish connection to server",
                                  "failed to process outbound traffic"])
    check(f"{which}-B5 失败不挂起：窗口内有明确失败信号(控制关闭/非0REP/出站错误链),不静默挂起(#6.3-断言14)",
          closed or rep_nonzero or b5_chain,
          "触发后控制连接未关闭、无错误 REP、日志无出站错误链")
    check(f"{which}-B6 拒绝时 UDP 包不直达 echo（负向,#6.3-断言15）",
          echo.count == echo_before, f"echo 收包 {echo.count - echo_before} 个")
    check(f"{which}-B7 被测进程无 panic(#6.3-断言14)",
          not cli_killed and "panic" not in cli_out.lower(), f"killed={cli_killed}")


# ---------------------------------------------------------------------------
# C 组：裸上游逐字节报文序列 + BND=0.0.0.0 兜底
# ---------------------------------------------------------------------------

def run_c(which):
    cli_port = CLI[which]["C"]
    # C1-C4：BND=127.0.0.1:<udp_port> 正常
    raw = RawSocksUpstream(RAW_UP[which], bnd_zero=False)
    cli_p = start_proc(bin_for(which), client_cfg(cli_port, RAW_UP[which]),
                       f"c-cli-{which}", cli_port)
    assoc = None
    got = b""
    try:
        assoc = Assoc(cli_port)
        if assoc.relay is not None:
            assoc.send_udp("127.0.0.1", ECHO, b"RAW")
            got = assoc.recv_udp(3.0)
    except OSError as e:
        print(f"  [{which}] C 组探针异常: {e}")
    finally:
        if assoc is not None:
            assoc.close()
    time.sleep(0.8)
    cli_out, _ = stop_proc(cli_p)
    raw.close()
    dump_log(f"b474-{which}-C-client.log", cli_out)

    req_bytes = b""
    methods_bytes = b""
    for kind, payload in raw.events:
        if kind == "request":
            req_bytes = payload
        elif kind == "methods":
            methods_bytes = payload
    check(f"{which}-C1 出站 ASSOCIATE 请求逐字节为 05 03 00 01 00000000 0000(#2.2-d,protocol.go:494-496)",
          req_bytes == b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00",
          f"req={req_bytes.hex()}")
    check(f"{which}-C2 方法提议为无认证 05 01 00(#2.2-a,protocol.go:450)",
          methods_bytes == b"\x05\x01\x00", f"methods={methods_bytes.hex()}")
    udp_head_ok = False
    if raw.udp_seen:
        d = raw.udp_seen[0]
        udp_head_ok = (len(d) >= 10 and d[0:3] == b"\x00\x00\x00" and d[3] == 0x01
                       and d[4:8] == b"\x7f\x00\x00\x01"
                       and int.from_bytes(d[8:10], "big") == ECHO)
    check(f"{which}-C3 客户端 UDP 数据报头 ATYP=01 且目标为 echo(#2.3,protocol.go:369-383)",
          udp_head_ok, f"seen={[x.hex()[:40] for x in raw.udp_seen]}")
    check(f"{which}-C4 裸上游 UDP 回包被客户端正确剥头并收到载荷(#2.3,protocol.go:385-404)",
          got == b"ECHO:RAW", f"got={got[:40]!r}")

    # C5：BND=0.0.0.0:<udp_port>，客户端应兜底为控制 TCP peer（client.go:110-114）
    raw0 = RawSocksUpstream(RAW_UP[which], bnd_zero=True)
    cli_p0 = start_proc(bin_for(which), client_cfg(cli_port, RAW_UP[which]),
                         f"c0-cli-{which}", cli_port)
    assoc0 = None
    got0 = b""
    try:
        assoc0 = Assoc(cli_port)
        if assoc0.relay is not None:
            assoc0.send_udp("127.0.0.1", ECHO, b"ZERO")
            got0 = assoc0.recv_udp(3.0)
    except OSError as e:
        print(f"  [{which}] C5 探针异常: {e}")
    finally:
        if assoc0 is not None:
            assoc0.close()
    time.sleep(0.8)
    stop_proc(cli_p0)
    raw0.close()
    check(f"{which}-C5 BND=0.0.0.0 时客户端兜底连控制TCP peer并往返成功(#6.5-断言18,client.go:110-114)",
          got0 == b"ECHO:ZERO", f"got={got0[:40]!r}")


# ---------------------------------------------------------------------------
# D 组：账密认证 + 域名目标 ATYP=0x03
# ---------------------------------------------------------------------------

def run_d(which):
    cli_port = CLI[which]["D"]

    # D1/D2：正确账密
    raw = RawSocksUpstream(RAW_UP[which], require_auth=True)
    cli_p = start_proc(bin_for(which),
                       client_cfg(cli_port, RAW_UP[which], user="u1", password="p1"),
                       f"d-cli-{which}", cli_port)
    assoc = None
    got = b""
    auth_seen = b""
    methods_seen = b""
    try:
        assoc = Assoc(cli_port)
        if assoc.relay is not None:
            assoc.send_udp("127.0.0.1", ECHO, b"AUTH")
            got = assoc.recv_udp(3.0)
    except OSError as e:
        print(f"  [{which}] D1/D2 探针异常: {e}")
    finally:
        if assoc is not None:
            assoc.close()
    time.sleep(0.8)
    stop_proc(cli_p)
    for kind, payload in raw.events:
        if kind == "auth":
            auth_seen = payload
        elif kind == "methods":
            methods_seen = payload
    raw.close()
    check(f"{which}-D1 账密方法提议含0x02且子协商携带u1/p1(#6.5-断言20,protocol.go:442-445/470-474)",
          methods_seen == b"\x05\x01\x02" and auth_seen == b"u1:p1",
          f"methods={methods_seen.hex()} auth={auth_seen!r}")
    check(f"{which}-D2 正确账密 ASSOCIATE 往返成功(#6.5-断言20,protocol.go:483-485)",
          got == b"ECHO:AUTH", f"got={got[:40]!r}")

    # D3：错误账密 -> server rejects account
    raw_bad = RawSocksUpstream(RAW_UP[which], require_auth=True, bad_auth=True)
    cli_p_bad = start_proc(bin_for(which),
                           client_cfg(cli_port, RAW_UP[which], user="u1", password="wrong"),
                           f"d-bad-cli-{which}", cli_port)
    assoc_bad = None
    try:
        assoc_bad = Assoc(cli_port)
        # 与 B 组同款懒触发：必须先发一个 UDP 包，入站才会发起出站 ASSOCIATE
        # 握手；错误账密在 RFC1929 子协商阶段被上游回 0x01 0x01 拒绝
        # （protocol.go:483-485），客户端落 server rejects account。
        if assoc_bad.relay is not None:
            try:
                assoc_bad.send_udp("127.0.0.1", ECHO, b"BADAUTH")
            except OSError:
                pass
        time.sleep(1.5)
    except OSError:
        pass
    finally:
        if assoc_bad is not None:
            assoc_bad.close()
    time.sleep(0.8)
    cli_bad_out, _ = stop_proc(cli_p_bad)
    raw_bad.close()
    dump_log(f"b474-{which}-D-badauth-client.log", cli_bad_out)
    check(f"{which}-D3 错误账密上抛 server rejects account(#6.5-断言20,protocol.go:483-485,client.go:108)",
          any("server rejects account" in l for l in lines_of(cli_bad_out)),
          "缺账密拒绝错误链")

    # D4/D5：域名目标 ATYP=0x03（裸上游不做 DNS，直接回显，证明客户端未本地解析）
    raw_dom = RawSocksUpstream(RAW_UP[which])
    cli_p_dom = start_proc(bin_for(which), client_cfg(cli_port, RAW_UP[which]),
                           f"d-dom-cli-{which}", cli_port)
    assoc_dom = None
    got_dom = b""
    try:
        assoc_dom = Assoc(cli_port)
        if assoc_dom.relay is not None:
            assoc_dom.send_udp("echo.local", ECHO, b"DOM", atyp=0x03)
            got_dom = assoc_dom.recv_udp(3.0)
    except OSError as e:
        print(f"  [{which}] D4/D5 探针异常: {e}")
    finally:
        if assoc_dom is not None:
            assoc_dom.close()
    time.sleep(0.8)
    stop_proc(cli_p_dom)
    dom_head_ok = False
    if raw_dom.udp_seen:
        d = raw_dom.udp_seen[0]
        # RSV(2)+FRAG(1)+ATYP(1)+LEN(1)+domain+PORT(2)
        dom_head_ok = (len(d) >= 6 and d[3] == 0x03 and d[4] == len("echo.local")
                       and d[5:5 + len("echo.local")] == b"echo.local")
    raw_dom.close()
    check(f"{which}-D4 域名目标 UDP 头 ATYP=0x03+长度前缀+域名字节(#6.2-断言10,protocol.go:372)",
          dom_head_ok, f"seen={[x.hex()[:60] for x in raw_dom.udp_seen]}")
    check(f"{which}-D5 域名目标往返成功且客户端未本地解析(#6.2-断言11,protocol.go:418-424)",
          got_dom == b"ECHO:DOM", f"got={got_dom[:40]!r}")


def main():
    echo = EchoServer(ECHO)
    time.sleep(0.2)
    try:
        for which in ("official", "rxray"):
            print(f"== {which} ==")
            run_a(which, echo)
            run_b(which, echo)
            run_c(which)
            run_d(which)
    finally:
        echo.close()
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
