#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""批次 b469b：在 b469a（D6/D1/D5/D4/D9）基础上升级 D2/D3 为逐字严格断言。

D2：mixed socks 分支 accepted 行对齐官方 `from tcp:ip:port accepted tcp:host:port`
（A1/A4/A7 逐字，含 [mixed-in-min] 段）；mixed HTTP 分支必须保留 `//host:port` /
`http://url`（A2/A3 严格，B5 official 严格、rxray 缺行属 D7 仅做格式守卫）。
D3：A5 malformed 按原始字节 Go %q 转义逐字断言
`malformed HTTP request "\\xff\\xfe\\xfd\\xfc\\x00\\x01\\x02\\x03\\x04\\x05"`；A8 不受影响。
归一化全局比对修完 D2/D3 后只允许残留 D7（B5 full dispatcher/accepted 缺失）、
D8（B6 域名/dns/replace/NXDOMAIN）；任何 D2/D3 计数或范围外行均判失败。

覆盖场景（官方 oracle 与 rxray 跑同一套）：
  A1 socks5 隧道成功；A2 HTTP CONNECT；A3 HTTP 绝对 URI GET；
  A4 并发 3×socks5 + 3×HTTP（sid 不串，D2 两类 accepted 各 3 条）；
  A5 随机字节（D3 字节转义逐字）；
  A6 裸 0x04 半包（ends+rejected 各一条、ends 在前，D4/D5）；A7 socks4 应答 005a...；
  A8 畸形 HTTP 立即 EOF；B1 05 ff + ends→rejected；B2 01 ff + ends→rejected（D6/D5）；
  B4 407 + Proxy-Authenticate；B5/B6 只做功能存在性 + D1 同源对（D7/D8 仍未修）。

用法：
    cd /home/user/rxray && python3 testenv/mixed_firstbyte_b469_e2e.py
    RXRAY_BIN=/path/to/rxray python3 ...   # 负向对照时指向回退后重编译的二进制
端口：仅 24100-24399；只 terminate 本脚本 Popen 启动的进程。
产物：
    artifacts/logs/b469b-e2e-{official,rxray}-{min,full}.log  两侧实例原始日志
    artifacts/logs/b469b-normalized-diff.log                  官方 vs rxray 归一化逐行比对
"""
import base64
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
OFFICIAL = os.path.join(ROOT, "testenv", "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "testenv", "bin")
LOGDIR = os.path.join(ROOT, "artifacts", "logs")
PORT_LO, PORT_HI = 24100, 24399
TARGET_BODY = b"b469a-target-ok\n"
AUTH_USER, AUTH_PASS = "b469user", "b469pass"

ok = 0
fail = 0
SOFT = 0  # 只记录、不计入 ok/fail 的现状项（D2/D3 已转严格；仅剩 B6 功能等 D8 未修项）


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def record(name, detail=""):
    global SOFT
    SOFT += 1
    print(f"  INFO {name} {detail}")


# ---------------------------------------------------------------------------
# 端口 / 就绪 / 目标 HTTP 服务
# ---------------------------------------------------------------------------

def pick_port(used):
    for p in range(PORT_LO, PORT_HI):
        if p in used:
            continue
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", p))
        except OSError:
            continue
        finally:
            s.close()
        used.add(p)
        return p
    raise RuntimeError(f"端口段 {PORT_LO}-{PORT_HI} 不足")


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def target_server(port, stop):
    sk = socket.socket()
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("127.0.0.1", port))
    sk.listen(32)
    sk.settimeout(0.2)

    def handle(c):
        c.settimeout(3)
        try:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 8192:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
            body = TARGET_BODY
            resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body)
            c.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    while not stop.is_set():
        try:
            c, _ = sk.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle, args=(c,), daemon=True).start()
    sk.close()


# ---------------------------------------------------------------------------
# 实例管理（官方 / rxray 同一套配置）
# ---------------------------------------------------------------------------

class Inst:
    def __init__(self, which, tag, port, cfg, raw_path):
        self.which, self.tag, self.port, self.cfg = which, tag, port, cfg
        self.raw_path = raw_path
        self.proc = None
        self.lines = []
        self._f = None

    def start(self):
        cfgp = os.path.join(tempfile.mkdtemp(prefix=f"b469a-{self.which}-{self.tag}-"), "c.json")
        with open(cfgp, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f, indent=2, ensure_ascii=False)
        self._f = open(self.raw_path, "w", encoding="utf-8", buffering=1)
        env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
        self.proc = subprocess.Popen(
            [RXRAY if self.which == "rxray" else OFFICIAL, "run", "-c", cfgp],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, bufsize=1)

        def pump():
            for ln in self.proc.stdout:
                ln = ln.rstrip("\n")
                self.lines.append(ln)
                self._f.write(ln + "\n")
                self._f.flush()

        threading.Thread(target=pump, daemon=True).start()
        if not wait_port(self.port):
            self.stop()
            raise RuntimeError(f"{self.which}/{self.tag} 端口 {self.port} 未就绪")
        time.sleep(0.3)

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self._f:
            self._f.close()
        self.proc = None

    def slice_from(self, start):
        return list(self.lines[start:])


def make_cfg(tag, port, target_port, full):
    if not full:
        return {
            "log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "mixed",
                         "settings": {"auth": "noauth", "accounts": [], "udp": True, "ip": "127.0.0.1"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "AsIs"},
        }
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{
            "tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "mixed",
            "settings": {"auth": "password",
                         "accounts": [{"user": AUTH_USER, "pass": AUTH_PASS}],
                         "udp": True, "ip": "127.0.0.1"},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            "fallbacks": [{"name": "fb-to-target", "dest": f"127.0.0.1:{target_port}"}],
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"domainStrategy": "UseIP"}}],
        "dns": {"hosts": {"sniff-example.test": "127.0.0.1"}},
        "routing": {"domainStrategy": "AsIs"},
    }


# ---------------------------------------------------------------------------
# 客户端原语
# ---------------------------------------------------------------------------

def recv_exact(s, n, timeout=5.0):
    s.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            break
        buf += d
    return buf


def recv_until(s, marker, timeout=5.0, max_bytes=16384):
    s.settimeout(timeout)
    buf = b""
    while marker not in buf and len(buf) < max_bytes:
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
    return buf


def recv_all(s, timeout=3.0, max_bytes=16384):
    s.settimeout(timeout)
    buf = b""
    while len(buf) < max_bytes:
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
    return buf


def socks5_connect(port, target_port, user=None, pwd=None, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    if user is None:
        s.sendall(b"\x05\x01\x00")
        g = recv_exact(s, 2)
        if g != b"\x05\x00":
            raise RuntimeError(f"noauth 协商异常 {g.hex()}")
    else:
        s.sendall(b"\x05\x01\x02")
        g = recv_exact(s, 2)
        if g != b"\x05\x02":
            raise RuntimeError(f"password 协商异常 {g.hex()}")
        auth = b"\x01" + bytes([len(user)]) + user.encode() + bytes([len(pwd)]) + pwd.encode()
        s.sendall(auth)
        ar = recv_exact(s, 2)
        if ar != b"\x01\x00":
            raise RuntimeError(f"认证失败 {ar.hex()}")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big"))
    rep = recv_exact(s, 10)
    if rep[:4] != b"\x05\x00\x00\x01":
        raise RuntimeError(f"CONNECT 失败 {rep.hex()}")
    s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode())
    body = recv_all(s, 3.0)
    s.close()
    return body


def socks5_noauth_greeting(port, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    g = recv_exact(s, 2)
    s.close()
    return g


def socks5_bad_password(port, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x02")
    g = recv_exact(s, 2)
    bad = b"\x01" + bytes([len(AUTH_USER)]) + AUTH_USER.encode() + bytes([len("wrong")]) + b"wrong"
    s.sendall(bad)
    ar = recv_exact(s, 2)
    s.close()
    return g, ar


def http_connect(port, target_port, auth=None, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    req = (f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
           f"Host: 127.0.0.1:{target_port}\r\n").encode()
    if auth:
        req += b"Proxy-Authorization: Basic " + base64.b64encode(auth.encode()) + b"\r\n"
    req += b"\r\n"
    s.sendall(req)
    head = recv_until(s, b"\r\n\r\n", timeout=timeout)
    s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode())
    rest = recv_all(s, 3.0)
    s.close()
    return head, head + rest


def http_abs_get(port, host, target_port, auth=None, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    req = (f"GET http://{host}:{target_port}/ HTTP/1.1\r\n"
           f"Host: {host}:{target_port}\r\nConnection: close\r\n").encode()
    if auth:
        req += b"Proxy-Authorization: Basic " + base64.b64encode(auth.encode()) + b"\r\n"
    req += b"\r\n"
    s.sendall(req)
    resp = recv_all(s, 4.0)
    s.close()
    return resp


def raw_observe(port, payload, wait=3.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    s.settimeout(wait)
    s.sendall(payload)
    data = b""
    try:
        data = s.recv(256)
    except socket.timeout:
        data = b"<TIMEOUT>"
    except OSError:
        data = b"<ERROR>"
    s.close()
    return data


def socks4_handshake(port, target_port, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x04\x01" + target_port.to_bytes(2, "big") + socket.inet_aton("127.0.0.1") + b"b469a\x00")
    rep = recv_exact(s, 8)
    s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode())
    body = recv_all(s, 3.0)
    s.close()
    return rep, body


# ---------------------------------------------------------------------------
# 日志辅助
# ---------------------------------------------------------------------------

TS_RE = re.compile(r"^(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d+)")
SID_RE = re.compile(r"\[(\d+)\]")


def ts_us(line):
    """行首时间戳转整数微秒（避免 float 在 1e11 量级丢掉微秒精度）。"""
    m = TS_RE.match(line)
    if not m:
        return None
    y, mo, d, h, mi, se, us = map(int, m.groups())
    return (((y * 31 + mo) * 31 + d) * 86400 + h * 3600 + mi * 60 + se) * 1_000_000 + us


# 官方 oracle 行序严格集（依据 b469 取证 + b469a 连跑实测，详见 check_order 注释）。
# 实测结论：官方 mixed socks Err 臂的 access rejected 与 inbound ends 由不同路径/时刻写出，
# 顺序不确定，故官方侧所有场景（A6/B1/B2）行序一律只做 INFO 记录、不参与 pass/fail：
#   - A6（insufficient header）：b469 取证 O-min:78(ends)→O-min:83(rejected)，但 b469a
#     首跑实测反序（ends@1 rej@0）；
#   - B2（invalid username or password）：b469 取证 O-full:13→14 为 ends 先，但 b469a
#     最终代码 run1 原始日志实测 rejected(行13 .408798)→ends(行14 .408933) 反序；
#   - B1（no matching auth method）同臂，run1 为 ends(行11)→rejected(行12)，但与 B2 同源，
#     不保证每次稳定，故一并软记录。
# 两行存在性（各恰好一条、文案/tcp: 前缀/rejected 后两个空格逐字）仍在调用点严格断言。
# rxray 是 D5 修复对象，其行序/时间戳在 check_order 中始终严格（负向回退后必须失败）。
# 与 b468 处理 `failed to handle UDP input` 同一原则：官方自己会抖的东西不进严格序列，避免自埋 flaky。
OFFICIAL_ORDER_STRICT_SCENARIOS = set()


def check_order(which, scn, ends, rej, sl):
    """D5 行序断言。

    rxray 是本批修复对象：stdout 到达行序与行首时间戳都严格要求 ends 先于 rejected
    （负向回退后该断言必须失败，构成 D5 负向证据）。
    官方 oracle：mixed socks Err 臂的 access rejected 与 inbound ends 由不同路径写出，
    A6/B1/B2 均实测到反序（见 OFFICIAL_ORDER_STRICT_SCENARIOS 注释），故官方行序与时间戳
    一律只记录、不参与判定；是否对个别场景严格由 OFFICIAL_ORDER_STRICT_SCENARIOS 控制（当前为空）。
    """
    ei, ri = sl.index(ends[0]), sl.index(rej[0])
    if which == "rxray":
        check(f"{which} {scn} ends 行先于 rejected 行（行序，D5）", ei < ri,
              f"ends@{ei} rej@{ri}")
        check(f"{which} {scn} ends 时间戳早于 rejected（D5）",
              ts_us(ends[0]) < ts_us(rej[0]),
              f"{ends[0][:26]} vs {rej[0][:26]}")
        return
    if scn in OFFICIAL_ORDER_STRICT_SCENARIOS:
        check(f"{which} {scn} 官方 ends 行先于 rejected（oracle 稳定，严格）", ei < ri,
              f"ends@{ei} rej@{ri}")
    else:
        record(f"{which} {scn} 官方行序仅记录（oracle 竞态，不判失败）",
               f"line ends@{ei} rej@{ri}")
    record(f"{which} {scn} 官方时间戳关系（oracle 参考，不判失败）",
           f"ends={ts_us(ends[0])} rej={ts_us(rej[0])}")


def wait_for(lines, pred, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred(lines):
            return True
        time.sleep(0.05)
    return pred(lines)


def wait_accepted(inst, st, n=1, timeout=3.0):
    """等待切片内 accepted access 行达到 n 条（access 由独立路径写出，可能晚于 method/ends）。"""
    return wait_for(inst.lines,
                    lambda ls: sum(" accepted " in x for x in ls[st:]) >= n, timeout)


def find_all(lines, needle):
    return [l for l in lines if needle in l]


def sid_of(line):
    m = SID_RE.search(line)
    return m.group(1) if m else None


def norm(line):
    s = TS_RE.sub("", line.strip())
    s = SID_RE.sub("[SID]", s)
    s = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", s)
    s = re.sub(r"\[::\]:\d+", "[::]:PORT", s)
    return s


# D2 修复后 mixed 两类 accepted 的官方逐字形态（端口统一归一化为 PORT）。
# socks 分支：from/to 都带 tcp: 前缀；HTTP 分支：from 裸地址、to 为 // 或 http:// URL。
ACCEPTED_SOCKS_MIN = "from tcp:127.0.0.1:PORT accepted tcp:127.0.0.1:PORT [mixed-in-min >> direct]"
ACCEPTED_HTTP_CONNECT_MIN = "from 127.0.0.1:PORT accepted //127.0.0.1:PORT [mixed-in-min >> direct]"
ACCEPTED_HTTP_ABS_MIN = "from 127.0.0.1:PORT accepted http://127.0.0.1:PORT/ [mixed-in-min >> direct]"
# full 实例带 accounts（账密认证），26.12.22 起官方 accepted 行尾追加 `email: <user>`。
ACCEPTED_HTTP_CONNECT_FULL = ("from 127.0.0.1:PORT accepted //127.0.0.1:PORT "
                              "[mixed-in-full >> direct] email: " + AUTH_USER)


def accepted_norm(sl):
    """切片内所有 accepted access 行，归一化并去首尾空白。"""
    return [norm(l).strip() for l in sl if " accepted " in l]


def check_accepted_exact(which, scn, sl, expected, count=1):
    """D2：accepted 行必须与官方形态逐字一致（端口已归一化），数量默认恰好 1。"""
    acc = accepted_norm(sl)
    hits = [a for a in acc if a == expected]
    check(f"{which} {scn} accepted 逐字对齐官方（D2）", len(hits) == count,
          f"期望 {count} 条 {expected!r}；实际 {acc}")


# 只比对本批缺陷相关的行，剔除启动/监听/关闭以及 splice/freedom 等实现噪声
# （后者计数随隧道成功与否变化，且不属于 D2/D3/D7/D8 四项缺陷的判定行）。
COMPARE_KEYS = (
    "proxy/socks: Not Socks request",   # D1
    "proxy/http: request to Method",     # D1 同源对
    "connection ends > proxy/socks",     # D4/D5
    "rejected  proxy/socks",             # D5
    " accepted ",                        # D2/D7/D8 access 形态
    "malformed HTTP request",            # D3
    "app/dispatcher:",                   # D7
    "sniffed domain",                    # D7
    "default route for",                 # D7
    "dialing TCP to",                    # D7
    "transport/internet: dialing to",    # D7
    "app/dns: returning",                # D8
    "replace destination with",         # D8
    "failed to process outbound traffic",  # D8
    "failed to open connection to tcp:sniff-example",  # D8
    "Connection closed immediately, likely health check connection",  # D9
)

def classify_global(line):
    """全局把归一化差异行归类到本批未修缺陷 D2/D3/D7/D8；无法归类返回 None（范围外，硬失败）。

    映射严格限定在本批未修的四项（不依赖场景切片，避免异步尾行跨场景漂移）：
      D3：A5 malformed 高字节转义差异；
      D8：B6 域名 Host 改写/dns/replace/出站失败整条链（含 sniff-example 域名 accepted）；
      D7：full 实例 B5 分发日志（dispatcher/sniffed/default route/dialing/accepted）缺失；
      D2：min 实例 socks5 accepted 行 from/to 形态（[mixed-in-min] 的 accepted）。
    其余行（含本批已修的 D1/D4/D5/D6 相关文本）必须两侧一致，否则返回 None 触发硬失败。
    """
    if "malformed HTTP request" in line:
        return "D3"
    if any(k in line for k in ("sniff-example", "app/dns: returning", "replace destination with",
                               "failed to process outbound traffic",
                               "failed to open connection to tcp:sniff-example")):
        return "D8"
    if any(k in line for k in ("app/dispatcher:", "sniffed domain", "default route for",
                               "dialing TCP to", "transport/internet: dialing to")):
        return "D7"
    if " accepted " in line:
        # 注意 access 行标签形态为 `[mixed-in-min >> direct]`，不能用带右括号的
        # `"[mixed-in-min]"` 匹配（`]` 前还有 ` >> direct`），故用无括号子串。
        if "mixed-in-min" in line:
            return "D2"
        if "sniff-example" in line or "http://" in line:
            return "D8"
        if "mixed-in-full" in line:
            return "D7"
        return "D2"
    return None


# ---------------------------------------------------------------------------
# 单侧全套场景
# ---------------------------------------------------------------------------

def run_side(which, bp, target_port, used, scenario_lines):
    print(f"\n########## {which} ##########")
    min_port = pick_port(used)
    full_port = pick_port(used)
    min_inst = Inst(which, "min", min_port, make_cfg("mixed-in-min", min_port, target_port, False),
                    os.path.join(LOGDIR, f"b469a-e2e-{which}-min.log"))
    full_inst = Inst(which, "full", full_port, make_cfg("mixed-in-full", full_port, target_port, True),
                     os.path.join(LOGDIR, f"b469a-e2e-{which}-full.log"))
    min_inst.start()
    full_inst.start()
    try:
        # ---- D9 零字节探活：官方 health-check Info 后直接返回，不进 HTTP 解析 ----
        # wait_port 就绪探测本身也是零字节建连即关，但它发生在 start() 内、早于本快照；
        # 这里在场景开始前再显式发一次零字节关闭，断言新落的恰好一条 health-check 行。
        st = len(min_inst.lines)
        try:
            probe = socket.create_connection(("127.0.0.1", min_port), timeout=3.0)
            probe.close()
        except OSError:
            pass
        wait_for(min_inst.lines,
                 lambda ls: any("Connection closed immediately, likely health check connection" in x
                                for x in ls[st:]), 3.0)
        d9 = [l for l in min_inst.lines[st:]
              if "Connection closed immediately, likely health check connection" in l]
        check(f"{which} D9 零字节探活落 health-check Info 恰好一条", len(d9) == 1, str(d9))
        if d9:
            check(f"{which} D9 文案逐字（proxy/socks 前缀）",
                  "proxy/socks: Connection closed immediately, likely health check connection" in d9[0],
                  d9[0])
            check(f"{which} D9 为 Info 级别", "[Info]" in d9[0], d9[0])
        d9_slice = min_inst.lines[st:]
        check(f"{which} D9 探活不进 HTTP 回退（无 Not Socks / 空 malformed）",
              not any(("Not Socks request" in x) or ('malformed HTTP request ""' in x) for x in d9_slice),
              str([x for x in d9_slice if "Not Socks" in x or "malformed" in x]))

        # ---- A1 socks5 隧道成功 ----
        st = len(min_inst.lines)
        body = socks5_connect(min_port, target_port)
        check(f"{which} A1 socks5 隧道取回 body", TARGET_BODY in body, body[:120])
        wait_for(min_inst.lines, lambda ls: any("proxy/socks: TCP Connect request" in x for x in ls[st:]), 2.0)
        wait_accepted(min_inst, st, 1)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A1")] = sl
        check_accepted_exact(which, "A1", sl, ACCEPTED_SOCKS_MIN)

        # ---- A2 HTTP CONNECT：D1 同源对 ----
        st = len(min_inst.lines)
        head, full = http_connect(min_port, target_port)
        check(f"{which} A2 CONNECT 200", head.startswith(b"HTTP/1.1 200 Connection established"), head[:120])
        check(f"{which} A2 CONNECT 隧道 body", TARGET_BODY in full, full[:120])
        wait_for(min_inst.lines, lambda ls: any("proxy/http: request to Method [CONNECT]" in x for x in ls[st:]), 2.0)
        wait_accepted(min_inst, st, 1)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A2")] = sl
        dbg = [l for l in sl if "Not Socks request" in l]
        mth = [l for l in sl if "proxy/http: request to Method [CONNECT]" in l]
        check(f"{which} A2 Not Socks Debug 恰好一条", len(dbg) == 1, str(dbg))
        check(f"{which} A2 method 行存在", len(mth) == 1, str(mth))
        if dbg and mth:
            check(f"{which} A2 Debug 与 method 同 sid", sid_of(dbg[0]) == sid_of(mth[0]),
                  f"{sid_of(dbg[0])} vs {sid_of(mth[0])}")
            check(f"{which} A2 Debug 先于 method", sl.index(dbg[0]) < sl.index(mth[0]))
        check_accepted_exact(which, "A2", sl, ACCEPTED_HTTP_CONNECT_MIN)

        # ---- A3 HTTP 绝对 URI GET：D1 同源对 ----
        st = len(min_inst.lines)
        resp = http_abs_get(min_port, "127.0.0.1", target_port)
        check(f"{which} A3 绝对 URI GET 200+body", resp.startswith(b"HTTP/1.1 200") and TARGET_BODY in resp, resp[:120])
        wait_for(min_inst.lines, lambda ls: any("proxy/http: request to Method [GET]" in x for x in ls[st:]), 2.0)
        wait_accepted(min_inst, st, 1)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A3")] = sl
        dbg = [l for l in sl if "Not Socks request" in l]
        mth = [l for l in sl if "proxy/http: request to Method [GET]" in l]
        check(f"{which} A3 Not Socks Debug 恰好一条", len(dbg) == 1, str(dbg))
        check(f"{which} A3 method GET 行存在", len(mth) == 1, str(mth))
        if dbg and mth:
            check(f"{which} A3 Debug 与 method 同 sid", sid_of(dbg[0]) == sid_of(mth[0]),
                  f"{sid_of(dbg[0])} vs {sid_of(mth[0])}")
            check(f"{which} A3 Debug 先于 method", sl.index(dbg[0]) < sl.index(mth[0]))
        check_accepted_exact(which, "A3", sl, ACCEPTED_HTTP_ABS_MIN)

        # ---- A4 并发 3×socks5 + 3×HTTP：全通 + sid 不串 ----
        st = len(min_inst.lines)
        barrier = threading.Barrier(6)
        results = []
        rlock = threading.Lock()

        def worker(i, kind):
            barrier.wait()
            try:
                if kind == "s5":
                    b = socks5_connect(min_port, target_port)
                    ok = TARGET_BODY in b
                else:
                    _, f = http_connect(min_port, target_port)
                    ok = TARGET_BODY in f
                with rlock:
                    results.append((i, kind, ok))
            except Exception as e:
                with rlock:
                    results.append((i, kind, False, repr(e)))

        threads = []
        for i in range(6):
            kind = "s5" if i % 2 == 0 else "hc"
            t = threading.Thread(target=worker, args=(i, kind), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout=20)
        check(f"{which} A4 6 并发全成功", len(results) == 6 and all(r[2] for r in results), str(results))
        wait_for(min_inst.lines,
                 lambda ls: sum("Not Socks request" in x for x in ls[st:]) >= 3, 3.0)
        wait_accepted(min_inst, st, 6)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A4")] = sl
        dbg = [l for l in sl if "Not Socks request" in l]
        mth = [l for l in sl if "proxy/http: request to Method [CONNECT]" in l]
        check(f"{which} A4 3 条 HTTP Debug", len(dbg) == 3, f"got {len(dbg)}")
        check(f"{which} A4 3 条 HTTP method", len(mth) == 3, f"got {len(mth)}")
        d_sids = [sid_of(l) for l in dbg]
        m_sids = [sid_of(l) for l in mth]
        check(f"{which} A4 Debug sid 互不相同", len(set(d_sids)) == 3, str(d_sids))
        check(f"{which} A4 Debug/method sid 集合一致（不串）", set(d_sids) == set(m_sids),
              f"{d_sids} vs {m_sids}")
        for d in dbg:
            same = [m for m in mth if sid_of(m) == sid_of(d)]
            check(f"{which} A4 每条 Debug 都有同 sid method", len(same) == 1, sid_of(d))
        # D2：3 条 socks5 并发 accepted 必须是 tcp: 双端形态；3 条 HTTP CONNECT 仍为 //。
        check_accepted_exact(which, "A4-socks", sl, ACCEPTED_SOCKS_MIN, count=3)
        check_accepted_exact(which, "A4-http", sl, ACCEPTED_HTTP_CONNECT_MIN, count=3)

        # ---- A5 随机字节：D3 字节转义逐字严格断言 ----
        st = len(min_inst.lines)
        data = raw_observe(min_port, bytes([0xFF, 0xFE, 0xFD, 0xFC, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05]), wait=3.0)
        check(f"{which} A5 客户端挂起无应答", data in (b"<TIMEOUT>", b""), repr(data))
        landed = wait_for(min_inst.lines,
                          lambda ls: any("malformed HTTP request" in x for x in ls[st:]), 3.0)
        check(f"{which} A5 断开后落 malformed 行", landed)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A5")] = sl
        # D3：非法字节必须按字节 Go %q 输出 \xNN（两位小写），不能变成 U+FFFD。
        a5_mal = [norm(l).strip() for l in sl if "malformed HTTP request" in l]
        a5_expect = r'malformed HTTP request "\xff\xfe\xfd\xfc\x00\x01\x02\x03\x04\x05"'
        check(f"{which} A5 malformed 字节转义逐字对齐官方（D3）",
              len(a5_mal) == 1 and any(a5_expect in m for m in a5_mal),
              str(a5_mal))

        # ---- A6 裸 0x04 半包：D4 ends + D5 行序，各一条 ----
        st = len(min_inst.lines)
        data = raw_observe(min_port, b"\x04", wait=2.0)
        check(f"{which} A6 客户端挂起/无应答", data in (b"<TIMEOUT>", b""), repr(data))
        # ends（inbound Info）与 rejected（access）由不同路径写出，必须两条都到齐再切片，
        # 否则跨路径滞后会让其中一条落在切片外（b469a run 实测 flaky）。
        wait_for(min_inst.lines, lambda ls: (
            any("connection ends > proxy/socks" in x and "insufficient header" in x for x in ls[st:])
            and any("rejected  proxy/socks" in x and "insufficient header" in x for x in ls[st:])
        ), 3.0)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A6")] = sl
        ends = [l for l in sl if "connection ends > proxy/socks" in l and "insufficient header" in l]
        rej = [l for l in sl if "rejected  proxy/socks" in l and "insufficient header" in l]
        check(f"{which} A6 ends 恰好一条（D4）", len(ends) == 1, str(ends))
        check(f"{which} A6 rejected 恰好一条（不重复打）", len(rej) == 1, str(rej))
        if ends and rej:
            check(f"{which} A6 ends 文本逐字",
                  "failed to read request > proxy/socks: insufficient header > unexpected EOF" in ends[0], ends[0])
            check(f"{which} A6 rejected 文本逐字",
                  "rejected  proxy/socks: insufficient header > unexpected EOF" in rej[0], rej[0])
            check_order(which, "A6", ends, rej, sl)

        # ---- A7 合法 SOCKS4：应答字节 ----
        st = len(min_inst.lines)
        rep, body = socks4_handshake(min_port, target_port)
        check(f"{which} A7 SOCKS4 应答 005a000000000000", rep == b"\x00\x5a\x00\x00\x00\x00\x00\x00", rep.hex())
        check(f"{which} A7 SOCKS4 隧道 body", TARGET_BODY in body, body[:120])
        wait_accepted(min_inst, st, 1)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A7")] = sl
        check_accepted_exact(which, "A7", sl, ACCEPTED_SOCKS_MIN)

        # ---- A8 畸形 HTTP 立即 EOF ----
        st = len(min_inst.lines)
        t0 = time.time()
        data = raw_observe(min_port, b"GARBAGE\r\n\r\n", wait=3.0)
        dt = time.time() - t0
        check(f"{which} A8 立即 EOF/无应答", data == b"", repr(data))
        check(f"{which} A8 快速关闭(<1.5s)", dt < 1.5, f"{dt:.2f}s")
        wait_for(min_inst.lines, lambda ls: any('malformed HTTP request "GARBAGE"' in x for x in ls[st:]), 2.0)
        sl = min_inst.slice_from(st)
        scenario_lines[(which, "A8")] = sl
        check(f"{which} A8 malformed GARBAGE 行", any('malformed HTTP request "GARBAGE"' in l for l in sl), str(sl))

        # ---- B1 无 auth 方法：05 ff + ends→rejected ----
        st = len(full_inst.lines)
        g = socks5_noauth_greeting(full_port)
        check(f"{which} B1 应答 05 ff", g == b"\x05\xff", g.hex())
        # ends 与 rejected 两条都到齐再切片（跨路径异步，避免漏条 flaky）。
        wait_for(full_inst.lines, lambda ls: (
            any("connection ends > proxy/socks" in x and "no matching auth method" in x for x in ls[st:])
            and any("rejected  proxy/socks" in x and "no matching auth method" in x for x in ls[st:])
        ), 3.0)
        sl = full_inst.slice_from(st)
        scenario_lines[(which, "B1")] = sl
        ends = [l for l in sl if "connection ends > proxy/socks" in l and "no matching auth method" in l]
        rej = [l for l in sl if "rejected  proxy/socks" in l and "no matching auth method" in l]
        check(f"{which} B1 ends 一条", len(ends) == 1, str(ends))
        check(f"{which} B1 rejected 一条", len(rej) == 1, str(rej))
        if ends and rej:
            check(f"{which} B1 ends 文本", "failed to read request > proxy/socks: no matching auth method" in ends[0], ends[0])
            check(f"{which} B1 rejected 文本", "rejected  proxy/socks: no matching auth method" in rej[0], rej[0])
            check_order(which, "B1", ends, rej, sl)

        # ---- B2 错误口令：01 ff（D6）+ ends→rejected ----
        st = len(full_inst.lines)
        g2, ar = socks5_bad_password(full_port)
        check(f"{which} B2 协商 05 02", g2 == b"\x05\x02", g2.hex())
        check(f"{which} B2 认证应答 01 ff（D6）", ar == b"\x01\xff", ar.hex())
        # ends 与 rejected 两条都到齐再切片（跨路径异步，避免漏条 flaky）。
        wait_for(full_inst.lines, lambda ls: (
            any("connection ends > proxy/socks" in x and "invalid username or password" in x for x in ls[st:])
            and any("rejected  proxy/socks" in x and "invalid username or password" in x for x in ls[st:])
        ), 3.0)
        sl = full_inst.slice_from(st)
        scenario_lines[(which, "B2")] = sl
        ends = [l for l in sl if "connection ends > proxy/socks" in l and "invalid username or password" in l]
        rej = [l for l in sl if "rejected  proxy/socks" in l and "invalid username or password" in l]
        check(f"{which} B2 ends 一条", len(ends) == 1, str(ends))
        check(f"{which} B2 rejected 一条", len(rej) == 1, str(rej))
        if ends and rej:
            check(f"{which} B2 ends 文本", "failed to read request > proxy/socks: invalid username or password" in ends[0], ends[0])
            check(f"{which} B2 rejected 文本", "rejected  proxy/socks: invalid username or password" in rej[0], rej[0])
            check_order(which, "B2", ends, rej, sl)

        # ---- B4 HTTP CONNECT 无认证：407 + realm；D1 Debug（官方 B4 无 method 行）----
        st = len(full_inst.lines)
        s = socket.create_connection(("127.0.0.1", full_port), timeout=5)
        s.settimeout(5)
        s.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode())
        h4 = recv_until(s, b"\r\n\r\n", timeout=5)
        s.close()
        check(f"{which} B4 407 状态行", h4.startswith(b"HTTP/1.1 407"), h4[:120])
        check(f"{which} B4 Proxy-Authenticate realm", b'Proxy-Authenticate: Basic realm="proxy"' in h4, h4[:200])
        wait_for(full_inst.lines, lambda ls: any("Not Socks request" in x for x in ls[st:]), 2.0)
        sl = full_inst.slice_from(st)
        scenario_lines[(which, "B4")] = sl
        dbg = [l for l in sl if "Not Socks request" in l]
        mth = [l for l in sl if "proxy/http: request to Method" in l]
        check(f"{which} B4 Not Socks Debug 存在（D1）", len(dbg) == 1, str(dbg))
        check(f"{which} B4 407 早于 method 日志，故无 method 行（对齐官方 O-full:23）", len(mth) == 0, str(mth))

        # ---- B5 HTTP CONNECT 带 Basic：功能成功 + D1 同源对（不断言 D7 accepted/dispatcher）----
        st = len(full_inst.lines)
        head, full = http_connect(full_port, target_port, auth=f"{AUTH_USER}:{AUTH_PASS}")
        check(f"{which} B5 Basic 认证后 CONNECT 200", head.startswith(b"HTTP/1.1 200 Connection established"), head[:120])
        check(f"{which} B5 隧道 body（功能存在性）", TARGET_BODY in full, full[:120])
        wait_for(full_inst.lines, lambda ls: any("proxy/http: request to Method [CONNECT]" in x for x in ls[st:]), 2.0)
        wait_accepted(full_inst, st, 1)
        sl = full_inst.slice_from(st)
        scenario_lines[(which, "B5")] = sl
        dbg = [l for l in sl if "Not Socks request" in l]
        mth = [l for l in sl if "proxy/http: request to Method [CONNECT]" in l]
        check(f"{which} B5 Not Socks Debug 一条", len(dbg) == 1, str(dbg))
        check(f"{which} B5 method 行一条", len(mth) == 1, str(mth))
        if dbg and mth:
            check(f"{which} B5 Debug 与 method 同 sid（D1）", sid_of(dbg[0]) == sid_of(mth[0]),
                  f"{sid_of(dbg[0])} vs {sid_of(mth[0])}")
            check(f"{which} B5 Debug 先于 method", sl.index(dbg[0]) < sl.index(mth[0]))
        # B5 是 full 实例 HTTP CONNECT：official 必有 // accepted，严格逐字；
        # rxray 侧 accepted 整段缺失属未修 D7（不在本批），故仅在“若有 accepted”时校验必须为 //，
        # 防止 D2 改动误伤 HTTP 分支格式（HTTP 分支与 A2/A3 同路径，已在 min 实例严格覆盖）。
        if which == "official":
            check_accepted_exact(which, "B5", sl, ACCEPTED_HTTP_CONNECT_FULL)
        else:
            b5_acc = accepted_norm(sl)
            check(f"{which} B5 若有 accepted 则必须为 // 形态（D2 不破坏 HTTP；缺行属 D7）",
                  all(a == ACCEPTED_HTTP_CONNECT_FULL for a in b5_acc), f"acc={b5_acc}")

        # ---- B6 域名绝对 URI：只做功能存在性 + D1 同源对；D8 未修不判成功 ----
        st = len(full_inst.lines)
        resp = http_abs_get(full_port, "sniff-example.test", target_port, auth=f"{AUTH_USER}:{AUTH_PASS}")
        record(f"{which} B6 功能现状（D8 未修，不判成功）", f"resp_len={len(resp)} head={resp[:60]!r}")
        wait_for(full_inst.lines, lambda ls: any("proxy/http: request to Method [GET]" in x for x in ls[st:]), 3.0)
        sl = full_inst.slice_from(st)
        scenario_lines[(which, "B6")] = sl
        dbg = [l for l in sl if "Not Socks request" in l]
        mth = [l for l in sl if "proxy/http: request to Method [GET]" in l]
        check(f"{which} B6 Not Socks Debug 一条（D1）", len(dbg) == 1, str(dbg))
        check(f"{which} B6 method GET 行一条（D1）", len(mth) == 1, str(mth))
        if dbg and mth:
            check(f"{which} B6 Debug 与 method 同 sid（D1）", sid_of(dbg[0]) == sid_of(mth[0]),
                  f"{sid_of(dbg[0])} vs {sid_of(mth[0])}")
            check(f"{which} B6 Debug 先于 method", sl.index(dbg[0]) < sl.index(mth[0]))
    finally:
        min_inst.stop()
        full_inst.stop()
    return list(min_inst.lines) + list(full_inst.lines)


# ---------------------------------------------------------------------------
# 官方 vs rxray 归一化逐行比对
# ---------------------------------------------------------------------------

def normalized_compare(pooled):
    """按侧（min+full 全量行池）做归一化多重集（Counter）逐行比对。

    并发场景（A4）与跨连接异步收尾会让行在场景切片间漂移，故不按场景切片、
    也不用有序序列 diff，而把每侧 min+full 原始日志合并成 Counter 后按计数差列出；
    D5 行序由专门的时间戳/行序断言覆盖。任何无法归类到 D2/D3/D7/D8 的计数差
    都进 out_of_scope 并硬失败。
    """
    report = []
    residual = []
    out_of_scope = []
    o = Counter(norm(l) for l in pooled.get("official", [])
                if any(k in l for k in COMPARE_KEYS))
    r = Counter(norm(l) for l in pooled.get("rxray", [])
                if any(k in l for k in COMPARE_KEYS))
    report.append(f"\n===== 全局归一化比对（official={sum(o.values())} 行 / rxray={sum(r.values())} 行）=====")
    for line in sorted(set(o) | set(r)):
        oc, rc = o.get(line, 0), r.get(line, 0)
        if oc == rc:
            continue
        if oc > rc:
            for _ in range(oc - rc):
                cls = classify_global(line)
                kind = "official-only"
                if cls is None:
                    out_of_scope.append(("global", kind, line))
                else:
                    residual.append(("global", cls, kind, line))
                report.append(f"  [OFF-ONLY/{cls or 'OUT-OF-SCOPE'}] {line}")
        else:
            for _ in range(rc - oc):
                cls = classify_global(line)
                kind = "rxray-only"
                if cls is None:
                    out_of_scope.append(("global", kind, line))
                else:
                    residual.append(("global", cls, kind, line))
                report.append(f"  [RXR-ONLY/{cls or 'OUT-OF-SCOPE'}] {line}")
    return report, residual, out_of_scope


def main():
    os.makedirs(LOGDIR, exist_ok=True)
    print(f"== b469a mixed 首字节四项修复 e2e；OFFICIAL={OFFICIAL}")
    print(f"== RXRAY={RXRAY}")
    used = set()
    target_port = pick_port(used)
    stop = threading.Event()
    threading.Thread(target=target_server, args=(target_port, stop), daemon=True).start()
    time.sleep(0.3)
    scenario_lines = {}
    pooled = {}
    try:
        pooled["official"] = run_side("official", OFFICIAL, target_port, used, scenario_lines)
        pooled["rxray"] = run_side("rxray", RXRAY, target_port, used, scenario_lines)
    finally:
        stop.set()

    report, residual, out_of_scope = normalized_compare(pooled)
    print("\n" + "=" * 78)
    print("官方 vs rxray 归一化逐行比对（去时间戳与 sid 数值、端口归一化）")
    print("=" * 78)
    for line in report:
        print(line)
    by_tag = {}
    for scn, tag, kind, line in residual:
        by_tag.setdefault(tag, []).append((scn, kind, line))
    print("\n--- 允许的残留差异（D2/D3 本批已修，仅剩 D7/D8）逐条 ---")
    for tag in ("D2", "D3", "D7", "D8"):
        items = by_tag.get(tag, [])
        print(f"[{tag}] {len(items)} 条")
        for scn, kind, line in items:
            print(f"  {scn} {kind}: {line}")
    # D2/D3 本批已修：归一化残留只允许 D7/D8；任何 D2/D3 计数或范围外行都算失败。
    bad_tags = {t: len(v) for t, v in by_tag.items() if t not in ("D7", "D8")}
    if out_of_scope or bad_tags:
        print("\n!!! 出现范围外/未修残留差异（D2/D3 修完后应只剩 D7/D8）!!!")
        for scn, kind, line in out_of_scope:
            print(f"  {scn} {kind}: {line}")
        for t, n in bad_tags.items():
            print(f"  [{t}] {n} 条（本批应已修，不应残留）")
        check("归一化残留仅 D7/D8 且无范围外差异", False,
              f"bad_tags={bad_tags} out_of_scope={len(out_of_scope)}")
    else:
        check("归一化残留仅 D7/D8（D2/D3 已修、范围外为 0）", True,
              f"residual={ {k: len(v) for k, v in by_tag.items()} }")

    with open(os.path.join(LOGDIR, "b469b-normalized-diff.log"), "w", encoding="utf-8") as f:
        f.write(f"# RXRAY={RXRAY}\n")
        f.write("\n".join(report) + "\n")
        f.write("\n--- 残留差异分组 ---\n")
        for tag in ("D2", "D3", "D7", "D8"):
            for scn, kind, line in by_tag.get(tag, []):
                f.write(f"[{tag}] {scn} {kind}: {line}\n")
        if out_of_scope:
            f.write("\n--- 范围外差异 ---\n")
            for scn, kind, line in out_of_scope:
                f.write(f"{scn} {kind}: {line}\n")

    print(f"\nRESULT ok={ok} fail={fail} soft={SOFT}")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
