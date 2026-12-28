#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""批次 b469c：mixed 入站 sniffing 实例「分发日志链 + 域名改写」可复跑断言脚本。

本脚本是 D7/D8 修复线（另一条线正在改 D7/D8）的**官方侧基线验收依据**：
  - 同一套断言可分别跑官方 Xray 26.11.9（testenv/bin/xray）与已被测 rxray
    （target/debug/rxray），两侧输出可直接 diff 的归一化日志（时间戳去除、
    随机 sid 与端口归一化）。
  - 本阶段只取证：不运行 cargo、不构建、不修改 src/ 与任何已有脚本/文档。

覆盖场景（均在同一个 sniffing 完整 mixed 实例上顺序执行，端口段固定 25600-25899）：
  B3：sniffing 实例下 SOCKS5 正确账密 + CONNECT + 隧道内 GET。
      断言 D7 五连日志（socks TCP Connect / sniffed domain / default route /
      dialing TCP / transport dialing / accepted）逐条存在、行序正确、sid 与
      inbound 侧一致、文案逐字。
  B5：sniffing 实例下 HTTP CONNECT + Basic 认证 + 隧道内 GET。
      断言 Not Socks / method / sniffed domain / default route / dialing TCP /
      transport dialing / accepted 链，sid 一致、行序正确、文案逐字。
  B6：sniffing 实例下 `GET http://sniff-example.test:<port>/`（明文绝对 URI）。
      断言 dns.hosts 解析行、`replace destination with tcp:`、改写后拨号、
      accepted 行 URL 保留域名，以及客户端拿到 200 + 完整响应 158B（含 15B body）。

断言失败分四类打印：[缺行] / [行序错] / [sid不一致] / [文案不符]；
结尾打印 `RESULT ok=N fail=M soft=K`，有 FAIL 时退出码 1。

用法（官方侧基线，本轮只跑这个）：
    cd /home/user/rxray
    python3 testenv/mixed_sniff_dispatch_b469c_e2e.py \
        --bin /home/user/rxray/testenv/bin/xray

rxray 侧（D7/D8 修复后回归，默认二进制即 target/debug/rxray）：
    python3 testenv/mixed_sniff_dispatch_b469c_e2e.py

产物（artifacts/logs/，均以 b469c- 开头，不触碰既有文件）：
    b469c-<side>-B3.log / -B5.log / -B6.log   各场景切片原始日志（带行首时间戳原文）
    b469c-<side>-normalized.log               三场景合并归一化日志（可直接 diff）
    b469c-<side>-instance.log                 实例全量原始 stdout
    b469c-<side>-stdout.txt                   本轮 stdout 结论（由 shell 重定向归档）

幂等：配置与实例原始日志写自建临时目录，退出前只 terminate/kill 本脚本 Popen
启动的进程（pgrep 用 `xra[y]`/`rxra[y]` 字符类写法核对，**禁止 pkill -f 裸匹配**）；
启动时仅清理 cmdline 含本脚本临时配置前缀 `b469c-` 的历史孤儿，绝不触碰并行线进程。
"""
import os, argparse

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import base64
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# 默认跟随 e2e 统一的 `RXRAY_BIN`（run_e2e.py 会注入 devthin 产物），
# 否则本脚本会一直拿陈旧的 target/debug/rxray 去测。
DEFAULT_BIN = os.environ.get("RXRAY_BIN") or str(ROOT / "target" / "debug" / "rxray")
OFFICIAL_BIN = str(ROOT / "testenv" / "bin" / "xray")
ASSET_DIR = str(ROOT / "testenv" / "bin")
DEFAULT_OUTDIR = str(ROOT / "artifacts" / "logs")

# 端口段固定 25600-25899；严禁 12xxx/15xxx/18xxx/24xxx/38xxx/39xxx/40xxx（全量 e2e 与本批 mixed 占用）。
PORT_LO, PORT_HI = 25600, 25899

AUTH_USER, AUTH_PASS = "b469user", "b469pass"
# 与 b469 取证一致的 15B 目标 body（b469-target-ok\n）；B6 经 HTTP 代理层重写响应头后整包 158B。
TARGET_BODY = b"b469-target-ok\n"
TARGET_BODY_LEN = len(TARGET_BODY)  # 15
B6_EXPECTED_TOTAL_LEN = 158          # 官方 B6 客户端实收完整响应（143B 头含空行 + 15B body）
B3_TUNNEL_EXPECTED_LEN = 99          # 官方 B3 SOCKS5 隧道内直收目标原始响应（99B）
B5_TUNNEL_EXPECTED_LEN = 99          # 官方 B5 CONNECT 隧道内 body 部分（99B；另加 39B CONNECT 头=138B）

ok_n = 0
fail_n = 0
soft_n = 0


# ---------------------------------------------------------------------------
# 通用断言（四类失败标签由 check_cat 打印）
# ---------------------------------------------------------------------------

def check(name, cond, detail=""):
    global ok_n, fail_n
    if cond:
        ok_n += 1
        print(f"  PASS {name}")
    else:
        fail_n += 1
        print(f"  FAIL {name} {detail}")


def check_cat(category, name, cond, detail=""):
    """category ∈ 缺行 / 行序错 / sid不一致 / 文案不符。"""
    global ok_n, fail_n
    if cond:
        ok_n += 1
        print(f"  PASS [{category}] {name}")
    else:
        fail_n += 1
        print(f"  FAIL [{category}] {name} {detail}")


def record(name, detail=""):
    global soft_n
    soft_n += 1
    print(f"  INFO {name} {detail}")


# ---------------------------------------------------------------------------
# 日志归一化 / sid / 时间戳
# ---------------------------------------------------------------------------

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+")
SID_RE = re.compile(r"\[(\d+)\]")
IPPORT_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}:\d+")
DOMAINPORT_RE = re.compile(r"sniff-example\.test:\d+")


def sid_of(line):
    m = SID_RE.search(line)
    return m.group(1) if m else None


def norm(line):
    """去行首时间戳、随机 sid 与端口，得到可跨侧 diff 的归一化行。"""
    s = TS_RE.sub("", line.strip())
    s = SID_RE.sub("[SID]", s)
    s = IPPORT_RE.sub("IP:PORT", s)
    s = DOMAINPORT_RE.sub("sniff-example.test:PORT", s)
    return s.strip()  # 去时间戳后会残留一个前导空格，必须 strip，否则 ^ 锚点失配


# ---------------------------------------------------------------------------
# 端口 / 就绪 / 目标 HTTP 服务
# ---------------------------------------------------------------------------

def pick_ports(n):
    used = set()
    out = []
    for p in range(PORT_LO, PORT_HI + 1):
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
        out.append(p)
        if len(out) >= n:
            break
    if len(out) < n:
        raise RuntimeError(f"端口段 {PORT_LO}-{PORT_HI} 空闲不足 {n} 个")
    if not all(PORT_LO <= p <= PORT_HI for p in out):
        raise RuntimeError(f"选出端口越界: {out}")
    return out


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
    """固定 99B 原始响应（与 b469 取证探针一致）：Content-Length:15 + 15B body。"""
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
# 实例管理（官方 / rxray 同一套配置；只清理本脚本 Popen 的 PID）
# ---------------------------------------------------------------------------

def make_cfg(mixed_port, target_port):
    """sniffing 完整 mixed 实例：password auth + http/tls/quic 嗅探 + dns.hosts + freedom UseIP。"""
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{
            "tag": "mixed-in-full",
            "listen": "127.0.0.1",
            "port": mixed_port,
            "protocol": "mixed",
            "settings": {
                "auth": "password",
                "accounts": [{"user": AUTH_USER, "pass": AUTH_PASS}],
                "udp": True,
                "ip": "127.0.0.1",
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            "fallbacks": [{"name": "fb-to-target", "dest": f"127.0.0.1:{target_port}"}],
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
                       "settings": {"domainStrategy": "UseIP"}}],
        "dns": {"hosts": {"sniff-example.test": "127.0.0.1"}},
        "routing": {"domainStrategy": "AsIs"},
    }


def char_class_pattern(binpath):
    """把二进制路径末字符改成字符类，如 xray -> xra[y]、rxray -> rxra[y]，避免 pgrep 自匹配。"""
    d = os.path.dirname(binpath)
    b = os.path.basename(binpath)
    if not b:
        return None
    pat = b[:-1] + "[" + b[-1] + "]"
    return os.path.join(d, pat) if d else pat


def pgrep_pids(pattern):
    r = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True)
    return [int(x) for x in r.stdout.split() if x.strip().isdigit()]


def sweep_stale_own(binpath):
    """启动时清理上一轮本脚本遗留实例：仅杀 argv[0] 为目标二进制本体、且配置含 b469c- 的进程。

    必须校验 argv[0] basename：pgrep -f 会匹配到承载本命令的 bash/python 包装进程
    （其命令行里同时出现 --bin 路径与 tee 文件名 b469c-），不校验会误杀自身。
    并行修复线（b469a/b469b 等）的配置前缀不是 b469c-，绝不会被误杀；不使用 pkill。
    """
    pat = char_class_pattern(binpath)
    if not pat:
        return
    base = os.path.basename(binpath)
    self_pid = os.getpid()
    for pid in pgrep_pids(pat):
        if pid == self_pid or pid == os.getppid():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read()
        except OSError:
            continue
        argv = [a.decode(errors="replace") for a in raw.split(b"\x00") if a]
        if not argv or os.path.basename(argv[0]) != base:
            continue  # 排除 bash/python 等包装进程，只认真正的 xray/rxray 二进制
        cmd = " ".join(argv)
        if "b469c-" in cmd:
            try:
                os.kill(pid, signal.SIGTERM)
                print(f"  [清理] 发现上一轮本脚本遗留 {base} pid={pid}，已 SIGTERM（配置含 b469c-）")
            except ProcessLookupError:
                pass


class Inst:
    def __init__(self, which, binpath, tag, port, cfg, raw_path, tmpdir):
        self.which = which
        self.binpath = binpath
        self.tag = tag
        self.port = port
        self.cfg = cfg
        self.raw_path = raw_path
        self.tmpdir = tmpdir
        self.proc = None
        self.pid = None
        self.lines = []
        self._f = None

    def start(self):
        cfgp = os.path.join(self.tmpdir, "config.json")
        with open(cfgp, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f, indent=2, ensure_ascii=False)
        self._f = open(self.raw_path, "w", encoding="utf-8", buffering=1)
        env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET_DIR}
        self.proc = subprocess.Popen(
            [self.binpath, "run", "-c", cfgp],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=env, bufsize=1,
        )
        self.pid = self.proc.pid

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
        pid = self.pid
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        if self._f:
            self._f.close()
        self.proc = None
        # 字符类写法核对；只杀本脚本记录的 PID，绝不裸 pkill。
        pat = char_class_pattern(self.binpath)
        if pat and pid is not None:
            for p in pgrep_pids(pat):
                if p == pid:
                    try:
                        os.kill(p, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        self.pid = None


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


def recv_until_eof(s, timeout=3.0, max_bytes=16384):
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


def socks5_connect(port, target_port, user, pwd, timeout=5.0):
    """SOCKS5 账密 + CONNECT + 隧道内 GET；返回 (steps, tunnel_body)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    steps = []
    s.sendall(b"\x05\x01\x02")
    g = recv_exact(s, 2)
    steps.append(("method-negotiation", g))
    if g != b"\x05\x02":
        raise RuntimeError(f"password 方法协商异常: {g.hex()}")
    auth = b"\x01" + bytes([len(user)]) + user.encode() + bytes([len(pwd)]) + pwd.encode()
    s.sendall(auth)
    ar = recv_exact(s, 2)
    steps.append(("user-pass-auth", ar))
    if ar != b"\x01\x00":
        raise RuntimeError(f"账号密码认证失败: {ar.hex()}")
    req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big")
    s.sendall(req)
    rep = recv_exact(s, 10)
    steps.append(("connect-reply", rep))
    if rep[:4] != b"\x05\x00\x00\x01":
        raise RuntimeError(f"SOCKS5 CONNECT 失败: {rep.hex()}")
    s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode())
    body = recv_until_eof(s, 3.0)
    s.close()
    return steps, body


def http_connect(port, target_port, auth, timeout=5.0):
    """HTTP CONNECT + Basic + 隧道内 GET；返回 (connect_head, tunnel_body)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    req = (f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
           f"Host: 127.0.0.1:{target_port}\r\n").encode()
    req += b"Proxy-Authorization: Basic " + base64.b64encode(auth.encode()) + b"\r\n"
    req += b"\r\n"
    s.sendall(req)
    head = recv_until(s, b"\r\n\r\n", timeout=timeout)
    s.sendall(f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode())
    body = recv_until_eof(s, 3.0)
    s.close()
    return head, body


def http_abs_get_exact(port, host, target_port, auth, timeout=6.0):
    """明文绝对 URI 代理 GET；按 Content-Length 精确读 body，返回完整响应字节（失败为 b""）。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    req = (f"GET http://{host}:{target_port}/ HTTP/1.1\r\n"
           f"Host: {host}:{target_port}\r\nConnection: close\r\n").encode()
    req += b"Proxy-Authorization: Basic " + base64.b64encode(auth.encode()) + b"\r\n"
    req += b"\r\n"
    s.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
    if b"\r\n\r\n" not in buf:
        s.close()
        return buf  # 通常为 b""（rxray D8 NXDOMAIN 失败即关闭）
    head, _, rest = buf.partition(b"\r\n\r\n")
    m = re.search(rb"(?i)content-length:\s*(\d+)", head)
    if m:
        n = int(m.group(1))
        body = rest
        while len(body) < n:
            try:
                d = s.recv(4096)
            except socket.timeout:
                break
            if not d:
                break
            body += d
        resp = head + b"\r\n\r\n" + body[:n]
    else:
        body = rest + recv_until_eof(s, 3.0)
        resp = head + b"\r\n\r\n" + body
    s.close()
    return resp


# ---------------------------------------------------------------------------
# 日志等待 / 事件断言引擎（缺行 / 行序错 / sid不一致 / 文案不符）
# ---------------------------------------------------------------------------

def wait_needles(lines, start, needles, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        seg = lines[start:]
        if all(any(n in ln for ln in seg) for n in needles):
            return True
        time.sleep(0.05)
    return all(any(n in ln for ln in lines[start:]) for n in needles)


class EventChain:
    """按官方行序声明的事件链；逐事件做存在性 / 文案 / sid / 行序四类判定。"""

    def __init__(self, which, scn, sl, ref_sid):
        self.which = which
        self.scn = scn
        self.sl = sl
        self.ref = ref_sid
        self.prev_idx = None

    def event(self, name, needle, *, expect=None, sid="must", order=True):
        """sid: must=必须等于参考 sid；if_present=有括号才比；no=不校验（access/dns 行官方无 sid）。

        每个事件产出一条 PASS/FAIL 明细；失败时按 缺行/文案不符/sid不一致/行序错 四类分别打印。
        """
        label = f"{self.scn} {name}"
        hits = [(i, ln) for i, ln in enumerate(self.sl) if needle in ln]
        if not hits:
            check_cat("缺行", f"{label} 存在", False,
                      f"未找到含 {needle!r} 的行；切片共 {len(self.sl)} 行")
            return None
        idx, line = hits[0]
        failed = False
        if len(hits) > 1:
            failed = True
            check_cat("缺行", f"{label} 恰好一条", False,
                      f"命中 {len(hits)} 条: {[h[1][:120] for h in hits]}")
        # 文案逐字（归一化后正则）
        if expect is not None:
            n = norm(line)
            if not re.search(expect, n):
                failed = True
                check_cat("文案不符", f"{label} 文案逐字", False,
                          f"归一化行={n!r} 期望匹配={expect!r}")
        # sid 一致性
        if sid == "must":
            s = sid_of(line)
            if s is None:
                failed = True
                check_cat("sid不一致", f"{label} 带 sid", False, f"行={line[:160]}")
            elif self.ref is not None and s != self.ref:
                failed = True
                check_cat("sid不一致", f"{label} sid 与 inbound 一致", False,
                          f"行 sid={s} != 参考 sid={self.ref}；行={line[:160]}")
        elif sid == "if_present":
            s = sid_of(line)
            if s is not None and self.ref is not None and s != self.ref:
                failed = True
                check_cat("sid不一致", f"{label} sid 与 inbound 一致（若有）", False,
                          f"行 sid={s} != 参考 sid={self.ref}")
        # 行序（仅对同步有序链事件生效；order=False 的跨路径 access 行不推进游标）
        if order:
            if self.prev_idx is not None and idx < self.prev_idx:
                failed = True
                check_cat("行序错", f"{label} 行序在前置事件之后", False,
                          f"当前位置 {idx} 早于上一事件位置 {self.prev_idx}；行={line[:160]}")
            self.prev_idx = idx
        if not failed:
            check(label, True)
        return line


def extract_ref_sid(sl, needle):
    for ln in sl:
        if needle in ln:
            return sid_of(ln)
    return None


# ---------------------------------------------------------------------------
# 各场景断言
# ---------------------------------------------------------------------------

def assert_b3(which, sl, mixed_port, target_port, steps, body):
    print(f"\n----- B3 断言（SOCKS5 账密 + CONNECT + 隧道 GET，mixed-in-full）-----")
    # 客户端功能
    check(f"{which} B3 SOCKS5 协商 05 02", steps[0][1] == b"\x05\x02", steps[0][1].hex())
    check(f"{which} B3 账密认证通过 01 00", steps[1][1] == b"\x01\x00", steps[1][1].hex())
    check(f"{which} B3 CONNECT 成功 05 00 00 01", steps[2][1][:4] == b"\x05\x00\x00\x01", steps[2][1].hex())
    check(f"{which} B3 隧道内取回目标 body", TARGET_BODY in body, body[:120])
    check(f"{which} B3 隧道响应长度 99B（官方原始响应）", len(body) == B3_TUNNEL_EXPECTED_LEN,
          f"实际 {len(body)}B")

    ref = extract_ref_sid(sl, "proxy/socks: TCP Connect request")
    check(f"{which} B3 inbound socks TCP Connect 行存在并作为 sid 参考", ref is not None, str(ref))
    chain = EventChain(which, "B3", sl, ref)
    # 官方行序（O-full:15-20）：socks TCP Connect → sniffed domain → default route
    # → dialing TCP → transport dialing → accepted
    chain.event("socks TCP Connect",
                f"proxy/socks: TCP Connect request to tcp:127.0.0.1:{target_port}",
                expect=r"proxy/socks: TCP Connect request to tcp:IP:PORT$")
    chain.event("sniffed domain（隧道内 HTTP 嗅探命中 127.0.0.1）",
                "app/dispatcher: sniffed domain: 127.0.0.1",
                expect=r"app/dispatcher: sniffed domain: 127\.0\.0\.1$")
    chain.event("default route",
                f"app/dispatcher: default route for tcp:127.0.0.1:{target_port}",
                expect=r"app/dispatcher: default route for tcp:IP:PORT$")
    chain.event("dialing TCP",
                f"transport/internet/raw: dialing TCP to tcp:127.0.0.1:{target_port}",
                expect=r"transport/internet/raw: dialing TCP to tcp:IP:PORT$")
    chain.event("transport/internet dialing",
                f"transport/internet: dialing to tcp:127.0.0.1:{target_port}",
                expect=r"transport/internet: dialing to tcp:IP:PORT$")
    # accepted 由独立 access 日志路径异步写出，stdout 到达位置在官方自身也漂移
    # （实测 B3 在 splice 之后、B5 在 dialing 之后、B6 早于 default route），故不做跨路径行序断言；
    # 同步 dispatcher/dialing 链的行序由上面的事件严格保证。
    chain.event("accepted access（socks 分支 tcp: 双端形态）",
                f"accepted tcp:127.0.0.1:{target_port} [mixed-in-full >> direct]",
                # 26.12.22 起 mixed 带 accounts 时 accepted 行尾带 `email: <user>`。
                expect=r"^from tcp:IP:PORT accepted tcp:IP:PORT \[mixed-in-full >> direct\] email: b469user$",
                sid="if_present", order=False)


def assert_b5(which, sl, mixed_port, target_port, head, tunnel_body):
    print(f"\n----- B5 断言（HTTP CONNECT + Basic + 隧道 GET，mixed-in-full）-----")
    check(f"{which} B5 CONNECT 返回 200 Connection established",
          head.startswith(b"HTTP/1.1 200 Connection established"), head[:120])
    check(f"{which} B5 隧道内取回目标 body", TARGET_BODY in tunnel_body, tunnel_body[:120])
    check(f"{which} B5 隧道 body 长度 99B", len(tunnel_body) == B5_TUNNEL_EXPECTED_LEN,
          f"实际 {len(tunnel_body)}B")

    ref = extract_ref_sid(sl, "proxy/http: request to Method [CONNECT]")
    check(f"{which} B5 inbound method 行存在并作为 sid 参考", ref is not None, str(ref))
    chain = EventChain(which, "B5", sl, ref)
    # 官方行序（O-full:24-30）：Not Socks → method CONNECT → sniffed → default route
    # → dialing TCP → transport dialing → accepted(// 形态)
    chain.event("Not Socks request（HTTP 回退 Debug）",
                "proxy/socks: Not Socks request, try to parse as HTTP request",
                expect=r"proxy/socks: Not Socks request, try to parse as HTTP request$")
    chain.event("method CONNECT",
                f"proxy/http: request to Method [CONNECT] Host [127.0.0.1:{target_port}] "
                f"with URL [//127.0.0.1:{target_port}]",
                expect=r"proxy/http: request to Method \[CONNECT\] Host \[IP:PORT\] with URL \[//IP:PORT\]$")
    chain.event("sniffed domain（隧道内 HTTP 嗅探命中 127.0.0.1）",
                "app/dispatcher: sniffed domain: 127.0.0.1",
                expect=r"app/dispatcher: sniffed domain: 127\.0\.0\.1$")
    chain.event("default route",
                f"app/dispatcher: default route for tcp:127.0.0.1:{target_port}",
                expect=r"app/dispatcher: default route for tcp:IP:PORT$")
    chain.event("dialing TCP",
                f"transport/internet/raw: dialing TCP to tcp:127.0.0.1:{target_port}",
                expect=r"transport/internet/raw: dialing TCP to tcp:IP:PORT$")
    chain.event("transport/internet dialing",
                f"transport/internet: dialing to tcp:127.0.0.1:{target_port}",
                expect=r"transport/internet: dialing to tcp:IP:PORT$")
    # accepted 跨路径异步，不做行序断言（同 B3 说明）；只校验存在、逐字文案与 sid（若有）。
    chain.event("accepted access（HTTP CONNECT 分支 // 形态）",
                f"accepted //127.0.0.1:{target_port} [mixed-in-full >> direct]",
                expect=r"^from IP:PORT accepted //IP:PORT \[mixed-in-full >> direct\] email: b469user$",
                sid="if_present", order=False)


def assert_b6(which, sl, mixed_port, target_port, resp):
    print(f"\n----- B6 断言（明文绝对 URI GET 域名 + dns.hosts 改写，mixed-in-full）-----")
    # 客户端功能
    check(f"{which} B6 客户端收到 HTTP/1.1 200", resp.startswith(b"HTTP/1.1 200"), resp[:80])
    check(f"{which} B6 完整响应长度 158B（官方代理重写响应头后）",
          len(resp) == B6_EXPECTED_TOTAL_LEN, f"实际 {len(resp)}B")
    if resp:
        _, _, body = resp.partition(b"\r\n\r\n")
        check(f"{which} B6 响应体含 15B 目标 body", TARGET_BODY in body, body[:80])
    else:
        check(f"{which} B6 响应体含 15B 目标 body", False, "响应为空（D8 未修复时 NXDOMAIN 0B）")

    ref = extract_ref_sid(sl, "proxy/http: request to Method [GET]")
    check(f"{which} B6 inbound method GET 行存在并作为 sid 参考", ref is not None, str(ref))
    chain = EventChain(which, "B6", sl, ref)
    # 官方行序（O-full:33-40）：Not Socks → method GET(域名) → default route(域名)
    # → dialing TCP(域名) → app/dns returning → replace destination → dialing to(IP)
    # → accepted(URL 保留域名)
    chain.event("Not Socks request（HTTP 回退 Debug）",
                "proxy/socks: Not Socks request, try to parse as HTTP request",
                expect=r"proxy/socks: Not Socks request, try to parse as HTTP request$")
    chain.event("method GET（Host/URL 保留域名）",
                f"proxy/http: request to Method [GET] Host [sniff-example.test:{target_port}] "
                f"with URL [http://sniff-example.test:{target_port}/]",
                expect=r"proxy/http: request to Method \[GET\] Host \[sniff-example\.test:PORT\] "
                       r"with URL \[http://sniff-example\.test:PORT/\]$")
    chain.event("default route（改写前域名目标）",
                f"app/dispatcher: default route for tcp:sniff-example.test:{target_port}",
                expect=r"app/dispatcher: default route for tcp:sniff-example\.test:PORT$")
    chain.event("dialing TCP（改写前域名拨号）",
                f"transport/internet/raw: dialing TCP to tcp:sniff-example.test:{target_port}",
                expect=r"transport/internet/raw: dialing TCP to tcp:sniff-example\.test:PORT$")
    # dns 行官方无 [sid] 括号（O-full:37），sid 不校验
    chain.event("app/dns hosts 解析返回 1 个 IP",
                "app/dns: returning 1 IP(s) for domain sniff-example.test -> [127.0.0.1]",
                expect=r"app/dns: returning 1 IP\(s\) for domain sniff-example\.test -> \[127\.0\.0\.1\]$",
                sid="no")
    chain.event("replace destination 改写为 tcp:127.0.0.1",
                f"transport/internet: replace destination with tcp:127.0.0.1:{target_port}",
                expect=r"transport/internet: replace destination with tcp:IP:PORT$")
    chain.event("改写后 transport dialing 到 127.0.0.1",
                f"transport/internet: dialing to tcp:127.0.0.1:{target_port}",
                expect=r"transport/internet: dialing to tcp:IP:PORT$")
    # accepted 跨路径异步（B6 实测甚至早于 default route），不做行序断言；只校验存在、逐字文案与 sid。
    chain.event("accepted access（URL 保留域名，非 IP）",
                f"accepted http://sniff-example.test:{target_port}/ [mixed-in-full >> direct]",
                expect=r"^from IP:PORT accepted http://sniff-example\.test:PORT/ "
                       r"\[mixed-in-full >> direct\] email: b469user$",
                sid="if_present", order=False)
    # 反向守卫：B6 官方路径不产生 sniffed domain（域名改写走 dns.hosts + replace，见 b469 取证文档第 53 行）
    sniffed = [ln for ln in sl if "app/dispatcher: sniffed domain" in ln]
    check(f"{which} B6 不产生 sniffed domain 行（官方由 dns+replace 改写）",
          len(sniffed) == 0, f"实际 {len(sniffed)} 条: {sniffed[:2]}")


# ---------------------------------------------------------------------------
# 单侧主流程
# ---------------------------------------------------------------------------

def run_side(which, binpath, outdir, mixed_port, target_port):
    print(f"\n########## 侧={which}  bin={binpath}  mixed_port={mixed_port} target_port={target_port} ##########")
    tmpdir = tempfile.mkdtemp(prefix=f"b469c-{which}-")
    instance_raw = os.path.join(outdir, f"b469c-{which}-instance.log")
    norm_path = os.path.join(outdir, f"b469c-{which}-normalized.log")
    inst = Inst(which, binpath, "mixed-in-full", mixed_port,
                make_cfg(mixed_port, target_port), instance_raw, tmpdir)
    inst.start()
    norm_f = open(norm_path, "w", encoding="utf-8", buffering=1)
    try:
        # ---------------- B3 ----------------
        st = len(inst.lines)
        b3_err = None
        steps, body = [], b""
        try:
            steps, body = socks5_connect(mixed_port, target_port, AUTH_USER, AUTH_PASS)
        except Exception as e:  # 客户端异常不中断，仍切片取证
            b3_err = repr(e)
            print(f"  [B3 客户端异常] {b3_err}")
        wait_needles(inst.lines, st, [
            "proxy/socks: TCP Connect request", "app/dispatcher: sniffed domain",
            "app/dispatcher: default route", "dialing TCP to", "transport/internet: dialing to",
            "accepted ",
        ], timeout=4.0)
        time.sleep(0.35)
        sl = inst.lines[st:]
        write_scenario_log(outdir, which, "B3", sl, mixed_port, target_port)
        write_norm(norm_f, "B3", sl, mixed_port, target_port)
        assert_b3(which, sl, mixed_port, target_port, steps, body)
        if b3_err:
            check(f"{which} B3 客户端无异常", False, b3_err)

        # ---------------- B5 ----------------
        st = len(inst.lines)
        b5_err = None
        head, tunnel_body = b"", b""
        try:
            head, tunnel_body = http_connect(mixed_port, target_port, f"{AUTH_USER}:{AUTH_PASS}")
        except Exception as e:
            b5_err = repr(e)
            print(f"  [B5 客户端异常] {b5_err}")
        wait_needles(inst.lines, st, [
            "Not Socks request", "proxy/http: request to Method [CONNECT]",
            "app/dispatcher: sniffed domain", "app/dispatcher: default route",
            "dialing TCP to", "transport/internet: dialing to", "accepted ",
        ], timeout=4.0)
        time.sleep(0.35)
        sl = inst.lines[st:]
        write_scenario_log(outdir, which, "B5", sl, mixed_port, target_port)
        write_norm(norm_f, "B5", sl, mixed_port, target_port)
        assert_b5(which, sl, mixed_port, target_port, head, tunnel_body)
        if b5_err:
            check(f"{which} B5 客户端无异常", False, b5_err)

        # ---------------- B6 ----------------
        st = len(inst.lines)
        b6_err = None
        resp = b""
        try:
            resp = http_abs_get_exact(mixed_port, "sniff-example.test", target_port,
                                      f"{AUTH_USER}:{AUTH_PASS}")
        except Exception as e:
            b6_err = repr(e)
            print(f"  [B6 客户端异常] {b6_err}")
        wait_needles(inst.lines, st, [
            "proxy/http: request to Method [GET]", "app/dispatcher: default route",
            "app/dns: returning", "replace destination with", "accepted ",
        ], timeout=5.0)
        time.sleep(0.35)
        sl = inst.lines[st:]
        write_scenario_log(outdir, which, "B6", sl, mixed_port, target_port)
        write_norm(norm_f, "B6", sl, mixed_port, target_port)
        assert_b6(which, sl, mixed_port, target_port, resp)
        if b6_err:
            check(f"{which} B6 客户端无异常", False, b6_err)
    finally:
        inst.stop()
        norm_f.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


def write_scenario_log(outdir, which, scn, sl, mixed_port, target_port):
    path = os.path.join(outdir, f"b469c-{which}-{scn}.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# b469c {which} {scn} 场景切片原始日志（行首时间戳原文；mixed={mixed_port} target={target_port}）\n")
        for ln in sl:
            f.write(ln + "\n")
    print(f"  [日志] {path}（{len(sl)} 行）")


def write_norm(norm_f, scn, sl, mixed_port, target_port):
    norm_f.write(f"\n===== {scn} (mixed={mixed_port} target={target_port}, 已去时间戳/sid/端口归一化) =====\n")
    for ln in sl:
        norm_f.write(norm(ln) + "\n")


def detect_side(binpath, side_arg):
    if side_arg:
        return side_arg
    b = os.path.basename(binpath).lower()
    if b == "xray" or "testenv/bin" in binpath.replace("\\", "/"):
        return "official"
    if "rxray" in b:
        return "rxray"
    return re.sub(r"[^a-z0-9]+", "-", b).strip("-") or "bin"


def main():
    global ok_n, fail_n, soft_n
    ap = argparse.ArgumentParser(description="b469c mixed sniffing 分发链 + 域名改写可复跑断言")
    ap.add_argument("--bin", default=DEFAULT_BIN, help="被测二进制（默认 target/debug/rxray；官方侧传 testenv/bin/xray）")
    ap.add_argument("--side", default=None, choices=["official", "rxray"], help="日志侧标签（默认按 --bin 路径自动识别）")
    ap.add_argument("--outdir", default=DEFAULT_OUTDIR, help="日志输出目录（默认 artifacts/logs）")
    args = ap.parse_args()

    outdir = args.outdir
    os.makedirs(outdir, exist_ok=True)
    which = detect_side(args.bin, args.side)

    print("=" * 78)
    print("b469c mixed sniffing 分发链（D7）+ dns.hosts 改写（D8）可复跑断言")
    print(f"运行时间: {time.strftime('%Y-%m-%d %H:%M:%S %z')}")
    print(f"仓库: {ROOT}")
    print(f"--bin={args.bin}  side={which}  outdir={outdir}")
    print(f"端口段: {PORT_LO}-{PORT_HI}（严禁 12xxx/15xxx/18xxx/24xxx/38xxx/39xxx/40xxx）")
    print("=" * 78)

    if not os.path.exists(args.bin):
        print(f"[致命] 二进制不存在: {args.bin}")
        sys.exit(2)

    sweep_stale_own(args.bin)
    mixed_port, target_port = pick_ports(2)
    print(f"选定端口: mixed-in-full={mixed_port}  target-http={target_port}（均在 {PORT_LO}-{PORT_HI}）")

    stop_target = threading.Event()
    threading.Thread(target=target_server, args=(target_port, stop_target), daemon=True).start()
    time.sleep(0.3)
    try:
        run_side(which, args.bin, outdir, mixed_port, target_port)
    finally:
        stop_target.set()
        time.sleep(0.2)

    print("\n" + "=" * 78)
    print(f"RESULT ok={ok_n} fail={fail_n} soft={soft_n}")
    print("=" * 78)
    sys.exit(1 if fail_n else 0)


if __name__ == "__main__":
    main()
