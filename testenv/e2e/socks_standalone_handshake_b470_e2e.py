#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""批次 b470：独立 standalone `socks` 入站握手失败「行序 + 文案族 + 格式 + sid」定点断言。

背景：b469a 只把 **mixed** 臂的 socks 握手失败改成 ends→rejected（src/main.rs mixed Err 臂），
独立 socks 入站臂（src/main.rs  standalone `"socks"` 分支）当时保持 rejected→ends。
b470 先对官方 Xray 26.11.9 独立 socks 入站取证（artifacts/logs/b470-official-standalone-fore-run1.log、
b470-order-repeat 多轮记录），结论：

  1. 官方 standalone 与 mixed 同走 `proxy/socks.Server`（infra/conf/xray.go 中 `"mixed"`
     也映射 `SocksServerConfig`），握手失败都写 `connection ends > proxy/socks: failed to read
     request > …`（worker.go:124，Process 返回 err 后同步 LogInfoInner）与
     `from tcp:<peer> rejected  proxy/socks: <err>`（server.go processTCP 内 log.Record）。
  2. 官方 access rejected 与 inbound ends 由**两个独立异步 buffered logger** 写出
     （common/log/logger.go generalLogger.buffer chan + worker），多轮实测行序竞态：
     standalone 8 轮 × 6 场景、mixed 8 轮 × 6 场景，ends-first / rejected-first 均出现
     （仅 bad-password 多数轮次 ends 先）。因此**官方侧行序只做 INFO 软记录、不参与 pass/fail**，
     与 testenv/mixed_firstbyte_b469_e2e.py 的 check_order 惯例一致，避免自埋 flaky。
  3. rxray 是本批修复对象：standalone 臂确定性地先写 ends 再写 rejected（对齐 b469a mixed 臂），
     行序与行首时间戳在 rxray 侧严格断言；负向对照（把顺序改回 rejected→ends）必须 FAIL。
  4. 文案族：src/socks.rs::handshake_writes_ends 由精确白名单扩为「精确文案 + 错误族前缀」，
     覆盖 unknown command / failed to read auth methods / failed to read username and password /
     failed to read request / failed to read address / socks4a domain / unsupported command 等。

覆盖场景（同一 standalone socks 实例，端口段固定 26000-26199，避开 12xxx/15xxx/18xxx/24xxx/
38xxx/39xxx/40xxx 与 25600-25899）：
  F1 错误口令        05 01 02 → 05 02；01 02 u1 02 xx → 01 ff
  F2 方法不匹配      只声明 0x00（服务端要 0x02）→ 05 ff
  F3 半包 0x04       只发 0x04 后半关闭 → insufficient header > unexpected EOF
  F4 未知命令 0x09   正确账密后发 cmd=9 → 05 07（门控表 unknown command 回归）
  F5 UDP 未启用      正确账密后发 cmd=3 → 05 07（UDP is not enabled.）
  F6 BIND 不支持     正确账密后发 cmd=2 → 05 07（TCP bind is not supported.）
  T7 未知版本 0x09   首字节非 5/4 → 官方/rxray 均走 HTTP 回退，**不得**写 socks rejected/ends
  T8 合法 CONNECT    正确账密 + CONNECT 到本地 echo → 05 00 + 隧道 echo，成功链 sid 同源

断言失败分四类打印：[缺行] / [行序错] / [sid不一致] / [文案不符]；
结尾打印 `RESULT ok=N fail=M soft=K`，有 FAIL 时退出码 1。

用法（官方侧基线）：
    cd /home/user/rxray
    python3 testenv/socks_standalone_handshake_b470_e2e.py \
        --bin /home/user/rxray/testenv/bin/xray --side official
rxray 侧（默认二进制 target/debug/rxray）：
    python3 testenv/socks_standalone_handshake_b470_e2e.py

产物（artifacts/logs/，均以 b470- 开头，不触碰既有文件）：
    b470-<side>-instance.log        实例全量原始 stdout
    b470-<side>-<F1..T8>.log         各场景切片原始日志（带行首时间戳原文）
    b470-<side>-normalized.log       合并归一化日志（去时间戳/sid/端口）

幂等：配置与实例原始日志写自建临时目录，退出前只 terminate/kill 本脚本 Popen 启动的进程
（pgrep 用 `xra[y]`/`rxra[y]` 字符类写法核对，**禁止 pkill -f 裸匹配**）；启动时仅清理
cmdline 含本脚本临时配置前缀 `b470-` 的历史孤儿，绝不触碰并行线进程。
"""
import os, argparse

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
DEFAULT_BIN = str(ROOT / "target" / "debug" / "rxray")
OFFICIAL_BIN = str(ROOT / "testenv" / "bin" / "xray")
ASSET_DIR = str(ROOT / "testenv" / "bin")
DEFAULT_OUTDIR = str(ROOT / "artifacts" / "logs")

# 端口段固定 26000-26199；严禁 12xxx/15xxx/18xxx/24xxx/38xxx/39xxx/40xxx 与 25600-25899。
PORT_LO, PORT_HI = 26000, 26199

AUTH_USER, AUTH_PASS = "b470user", "b470pass"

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


def sid_of(line):
    m = SID_RE.search(line)
    return m.group(1) if m else None


def ts_us(line):
    m = TS_RE.match(line.strip())
    if not m:
        return None
    # 2026/12/05 07:43:24.626717 -> 可比较的微秒整数（仅同进程内相对比较）
    digits = re.sub(r"\D", "", m.group(0))
    return int(digits)


def norm(line):
    s = TS_RE.sub("", line.strip())
    s = SID_RE.sub("[SID]", s)
    s = IPPORT_RE.sub("IP:PORT", s)
    return s.strip()


# ---------------------------------------------------------------------------
# 端口 / 就绪 / echo 目标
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


def echo_server(port, stop):
    sk = socket.socket()
    sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sk.bind(("127.0.0.1", port))
    sk.listen(16)
    sk.settimeout(0.2)

    def handle(c):
        c.settimeout(3)
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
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

def make_cfg(socks_port):
    return {
        "log": {"loglevel": "debug", "access": "", "error": ""},
        "inbounds": [{
            "tag": "socks-standalone-b470",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [{"user": AUTH_USER, "pass": AUTH_PASS}],
                "udp": False,
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
    }


def char_class_pattern(binpath):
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
    """启动时清理上一轮本脚本遗留实例：仅杀 argv[0] 为目标二进制本体、且配置含 b470- 的进程。"""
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
            continue
        cmd = " ".join(argv)
        if "b470-" in cmd:
            try:
                os.kill(pid, signal.SIGTERM)
                print(f"  [清理] 发现上一轮本脚本遗留 {base} pid={pid}，已 SIGTERM（配置含 b470-）")
            except ProcessLookupError:
                pass


class Inst:
    def __init__(self, which, binpath, port, cfg, raw_path, tmpdir):
        self.which = which
        self.binpath = binpath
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
            raise RuntimeError(f"{self.which} 端口 {self.port} 未就绪")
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

def recv_exact(s, n, timeout=4.0):
    s.settimeout(timeout)
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            break
        buf += d
    return buf


def socks5_greet_auth(port, user, pwd, timeout=4.0):
    """完整 SOCKS5 账密协商，返回 (method_reply, auth_reply)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x02")
    mr = recv_exact(s, 2)
    auth = b"\x01" + bytes([len(user)]) + user.encode() + bytes([len(pwd)]) + pwd.encode()
    s.sendall(auth)
    ar = recv_exact(s, 2)
    s.close()
    return mr, ar


def socks5_greet_noauth(port, timeout=4.0):
    """只声明 noauth(0x00)，服务端 password 模式应回 05 ff。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    mr = recv_exact(s, 2)
    s.close()
    return mr


def socks5_cmd_after_auth(port, cmd, dest_port, timeout=4.0):
    """正确账密协商后发指定 CMD（1 CONNECT / 2 BIND / 3 UDP），返回应答字节。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x02")
    assert recv_exact(s, 2) == b"\x05\x02"
    auth = b"\x01" + bytes([len(AUTH_USER)]) + AUTH_USER.encode() + bytes([len(AUTH_PASS)]) + AUTH_PASS.encode()
    s.sendall(auth)
    assert recv_exact(s, 2) == b"\x01\x00"
    req = b"\x05" + bytes([cmd]) + b"\x00\x01\x7f\x00\x00\x01" + dest_port.to_bytes(2, "big")
    s.sendall(req)
    rep = recv_exact(s, 10)
    s.close()
    return rep


def half_close_send(port, payload, wait=0.35, timeout=4.0):
    """发 payload 后写半关闭（FIN），模拟半包/立即 EOF。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(payload)
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    time.sleep(wait)
    s.close()


def unknown_version(port, timeout=4.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x09\x01\x00")
    time.sleep(0.35)
    s.close()


def legal_connect_echo(port, echo_port, timeout=5.0):
    """正确账密 + CONNECT 到 echo，返回 (connect_reply, echo_bytes)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x02")
    assert recv_exact(s, 2) == b"\x05\x02"
    auth = b"\x01" + bytes([len(AUTH_USER)]) + AUTH_USER.encode() + bytes([len(AUTH_PASS)]) + AUTH_PASS.encode()
    s.sendall(auth)
    assert recv_exact(s, 2) == b"\x01\x00"
    req = b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big")
    s.sendall(req)
    rep = recv_exact(s, 10)
    s.sendall(b"ping")
    echo = recv_exact(s, 4, timeout=3.0)
    s.close()
    return rep, echo


# ---------------------------------------------------------------------------
# 日志等待 / 切片
# ---------------------------------------------------------------------------

def wait_for(lines, pred, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred(lines):
            return True
        time.sleep(0.05)
    return pred(lines)


def slice_from(inst, st):
    time.sleep(0.25)  # 等异步 access logger 落盘（官方 rejected 走独立 buffered writer）
    return inst.lines[st:]


def find_all(sl, needle):
    return [l for l in sl if needle in l]


# ---------------------------------------------------------------------------
# 失败场景统一断言（4 条/场景：存在 / 文案格式 / 行序 / sid）
# ---------------------------------------------------------------------------

def assert_failure(which, scn, sl, msg):
    """msg 为 socks 握手错误原文（如 invalid username or password）。"""
    ends = [l for l in sl if "connection ends > proxy/socks" in l and msg in l]
    rej = [l for l in sl if "rejected  proxy/socks" in l and msg in l]

    # 1) [缺行] 两端各恰好一条
    check_cat("缺行", f"{which} {scn} ends 行恰好一条", len(ends) == 1,
              f"命中 {len(ends)} 条: {[e[:140] for e in ends]}")
    check_cat("缺行", f"{which} {scn} rejected 行恰好一条", len(rej) == 1,
              f"命中 {len(rej)} 条: {[r[:140] for r in rej]}")

    # 2) [文案不符] ends 逐字 + rejected 逐字（tcp: 前缀、rejected 后两个空格、无 sid 括号）
    if ends:
        en = norm(ends[0])
        expect_ends = (r"^\[\w+\] \[SID\] app/proxyman/inbound: connection ends > proxy/socks: "
                       r"failed to read request > proxy/socks: " + re.escape(msg) + r"$")
        check_cat("文案不符", f"{which} {scn} ends 文案逐字", re.search(expect_ends, en) is not None,
                  f"归一化={en!r}")
    if rej:
        rn = norm(rej[0])
        expect_rej = (r"^from tcp:IP:PORT rejected  proxy/socks: " + re.escape(msg) + r"$")
        check_cat("文案不符", f"{which} {scn} rejected 文案/双空格/tcp 前缀逐字",
                  re.search(expect_rej, rn) is not None, f"归一化={rn!r}")

    # 3) [行序错] rxray 严格 ends 先于 rejected（行号 + 时间戳）；官方异步竞态仅软记录
    if ends and rej:
        ei, ri = sl.index(ends[0]), sl.index(rej[0])
        if which == "rxray":
            check_cat("行序错", f"{which} {scn} ends 行先于 rejected 行", ei < ri,
                      f"ends@{ei} rej@{ri}")
            te, tr = ts_us(ends[0]), ts_us(rej[0])
            check_cat("行序错", f"{which} {scn} ends 时间戳早于 rejected",
                      te is not None and tr is not None and te < tr,
                      f"ends={te} rej={tr}")
        else:
            record(f"{which} {scn} 官方行序仅记录（access/error 双异步 logger 竞态，不判失败）",
                   f"ends@{ei} rej@{ri}")

    # 4) [sid不一致] ends 行带连接 sid；rejected access 行按官方形态不带 [sid] 括号
    if ends:
        check_cat("sid不一致", f"{which} {scn} ends 行带 [sid]", sid_of(ends[0]) is not None,
                  ends[0][:160])
    if rej:
        check_cat("sid不一致", f"{which} {scn} rejected access 行不带 [sid] 括号（官方形态）",
                  sid_of(rej[0]) is None, rej[0][:160])


# ---------------------------------------------------------------------------
# 单侧主流程
# ---------------------------------------------------------------------------

def run_side(which, binpath, outdir, socks_port, echo_port):
    print(f"\n########## 侧={which}  bin={binpath}  socks_port={socks_port} echo_port={echo_port} ##########")
    tmpdir = tempfile.mkdtemp(prefix=f"b470-{which}-")
    instance_raw = os.path.join(outdir, f"b470-{which}-instance.log")
    norm_path = os.path.join(outdir, f"b470-{which}-normalized.log")
    inst = Inst(which, binpath, socks_port, make_cfg(socks_port), instance_raw, tmpdir)
    inst.start()
    norm_f = open(norm_path, "w", encoding="utf-8", buffering=1)

    def run_scenario(scn, action, wait_pred, msg, expect_client=None):
        st = len(inst.lines)
        client_detail = ""
        try:
            client_detail = action() or ""
        except Exception as e:  # 客户端异常不中断，仍切片取证
            client_detail = f"客户端异常: {e!r}"
            print(f"  [{scn} 客户端异常] {e!r}")
        wait_for(inst.lines, wait_pred, timeout=4.0)
        sl = slice_from(inst, st)
        write_scenario_log(outdir, which, scn, sl, socks_port)
        write_norm(norm_f, scn, sl, socks_port)
        if expect_client is not None:
            check(f"{which} {scn} 客户端应答 {expect_client}", client_detail == expect_client,
                  f"实际={client_detail!r}")
        if msg is not None:
            assert_failure(which, scn, sl, msg)
        return sl

    try:
        # 启动监听行（两侧都应有）
        check(f"{which} 启动监听行存在",
              any("listening tcp on" in l and f":{socks_port}" in l for l in inst.lines),
              f"port={socks_port}")

        # F1 错误口令
        run_scenario(
            "F1-badpass",
            lambda: (lambda mr, ar: f"neg={mr.hex()} auth={ar.hex()}")(*socks5_greet_auth(socks_port, AUTH_USER, "wrong")),
            lambda ls: any("connection ends > proxy/socks" in x and "invalid username or password" in x for x in ls)
                      and any("rejected  proxy/socks" in x and "invalid username or password" in x for x in ls),
            "invalid username or password",
            expect_client="neg=0502 auth=01ff",
        )

        # F2 方法不匹配（只给 0x00）
        run_scenario(
            "F2-nomethod",
            lambda: f"neg={socks5_greet_noauth(socks_port).hex()}",
            lambda ls: any("connection ends > proxy/socks" in x and "no matching auth method" in x for x in ls)
                      and any("rejected  proxy/socks" in x and "no matching auth method" in x for x in ls),
            "no matching auth method",
            expect_client="neg=05ff",
        )

        # F3 半包 0x04
        run_scenario(
            "F3-half04",
            lambda: (half_close_send(socks_port, b"\x04"), "half-closed")[1],
            lambda ls: any("connection ends > proxy/socks" in x and "insufficient header" in x for x in ls)
                      and any("rejected  proxy/socks" in x and "insufficient header" in x for x in ls),
            "insufficient header > unexpected EOF",
        )

        # F4 未知命令 0x09（门控表 unknown command 回归）
        run_scenario(
            "F4-badcmd",
            lambda: f"reply={socks5_cmd_after_auth(socks_port, 9, echo_port).hex()}",
            lambda ls: any("connection ends > proxy/socks" in x and "unknown command 9" in x for x in ls)
                      and any("rejected  proxy/socks" in x and "unknown command 9" in x for x in ls),
            "unknown command 9",
            expect_client="reply=05070001000000000000",
        )

        # F5 UDP 未启用
        run_scenario(
            "F5-udpdisabled",
            lambda: f"reply={socks5_cmd_after_auth(socks_port, 3, echo_port).hex()}",
            lambda ls: any("connection ends > proxy/socks" in x and "UDP is not enabled." in x for x in ls)
                      and any("rejected  proxy/socks" in x and "UDP is not enabled." in x for x in ls),
            "UDP is not enabled.",
            expect_client="reply=05070001000000000000",
        )

        # F6 BIND 不支持
        run_scenario(
            "F6-bind",
            lambda: f"reply={socks5_cmd_after_auth(socks_port, 2, echo_port).hex()}",
            lambda ls: any("connection ends > proxy/socks" in x and "TCP bind is not supported." in x for x in ls)
                      and any("rejected  proxy/socks" in x and "TCP bind is not supported." in x for x in ls),
            "TCP bind is not supported.",
            expect_client="reply=05070001000000000000",
        )

        # T7 未知版本 0x09：走 HTTP 回退，不得写 socks rejected/ends（静默策略）
        st = len(inst.lines)
        try:
            unknown_version(socks_port)
        except Exception as e:
            print(f"  [T7 客户端异常] {e!r}")
        wait_for(inst.lines, lambda ls: any("malformed HTTP request" in x for x in ls[st:]), timeout=4.0)
        sl = slice_from(inst, st)
        write_scenario_log(outdir, which, "T7-badver", sl, socks_port)
        write_norm(norm_f, "T7-badver", sl, socks_port)
        socks_rej = [l for l in sl if "rejected  proxy/socks" in l]
        socks_ends = [l for l in sl if "connection ends > proxy/socks" in l]
        check_cat("缺行", f"{which} T7 未知版本不写 socks rejected（HTTP 回退）",
                  len(socks_rej) == 0, f"实际 {len(socks_rej)} 条: {[x[:120] for x in socks_rej]}")
        record(f"{which} T7 未知版本 HTTP 回退切片", f"socks_ends={len(socks_ends)}（应为 0）")

        # T8 合法 CONNECT 成功链
        st = len(inst.lines)
        rep, echo = b"", b""
        try:
            rep, echo = legal_connect_echo(socks_port, echo_port)
        except Exception as e:
            print(f"  [T8 客户端异常] {e!r}")
        wait_for(inst.lines, lambda ls: any("proxy/socks: TCP Connect request" in x for x in ls[st:]), timeout=4.0)
        wait_for(inst.lines, lambda ls: any(" accepted " in x and "socks-standalone-b470" in x for x in ls[st:]), timeout=4.0)
        sl = slice_from(inst, st)
        write_scenario_log(outdir, which, "T8-connect", sl, socks_port)
        write_norm(norm_f, "T8-connect", sl, socks_port)
        check(f"{which} T8 CONNECT 应答 05 00 00 01", rep[:4] == b"\x05\x00\x00\x01", rep.hex())
        check(f"{which} T8 隧道 echo 回显 ping", echo == b"ping", echo[:40])
        conn = [l for l in sl if "proxy/socks: TCP Connect request" in l]
        acc = [l for l in sl if " accepted " in l and "socks-standalone-b470" in l]
        disp = [l for l in sl if "app/dispatcher: default route for" in l]
        check_cat("缺行", f"{which} T8 TCP Connect 行恰好一条", len(conn) == 1, str(conn))
        check_cat("缺行", f"{which} T8 accepted 行恰好一条", len(acc) == 1, str(acc))
        if conn and acc:
            # 26.12.22 起 socks 账密认证的用户名以 `email: <user>` 收尾（官方与 rxray 同形，
            # 双方实测：`from tcp:… accepted tcp:… [socks-standalone-b470 >> direct] email: b470user`）。
            check_cat("文案不符", f"{which} T8 accepted 形态 tcp: 前缀 + 入站 tag + email 尾巴",
                      re.search(r"^from tcp:IP:PORT accepted tcp:IP:PORT \[socks-standalone-b470 >> direct\]"
                                r" email: b470user$",
                                norm(acc[0])) is not None, norm(acc[0]))
        # sid 同源：TCP Connect / default route / freedom 三条 Info 行同 sid（accepted access 行无 sid 括号）
        sids = {sid_of(l) for l in conn + disp if sid_of(l)}
        check_cat("sid不一致", f"{which} T8 TCP Connect 与 default route 同 sid",
                  len(sids) == 1 and None not in sids, f"sids={sids}")
        check(f"{which} T8 成功连接无 rejected/ends",
              not any("rejected  proxy/socks" in l or "connection ends > proxy/socks" in l for l in sl),
              "成功路径不应有失败行")
    finally:
        inst.stop()
        norm_f.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


def write_scenario_log(outdir, which, scn, sl, socks_port):
    path = os.path.join(outdir, f"b470-{which}-{scn}.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# b470 {which} {scn} 场景切片原始日志（行首时间戳原文；socks={socks_port}）\n")
        for ln in sl:
            f.write(ln + "\n")
    print(f"  [日志] {path}（{len(sl)} 行）")


def write_norm(norm_f, scn, sl, socks_port):
    norm_f.write(f"\n===== {scn} (socks={socks_port}, 已去时间戳/sid/端口归一化) =====\n")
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
    ap = argparse.ArgumentParser(description="b470 standalone socks 握手失败行序/文案族定点断言")
    ap.add_argument("--bin", default=DEFAULT_BIN, help="被测二进制（默认 target/debug/rxray；官方侧传 testenv/bin/xray）")
    ap.add_argument("--side", default=None, choices=["official", "rxray"], help="日志侧标签（默认按 --bin 路径自动识别）")
    ap.add_argument("--outdir", default=DEFAULT_OUTDIR, help="日志输出目录（默认 artifacts/logs）")
    args = ap.parse_args()

    outdir = args.outdir
    os.makedirs(outdir, exist_ok=True)
    which = detect_side(args.bin, args.side)

    print("=" * 78)
    print("b470 standalone socks 握手失败行序/文案族定点断言")
    print(f"运行时间: {time.strftime('%Y-%m-%d %H:%M:%S %z')}")
    print(f"仓库: {ROOT}")
    print(f"--bin={args.bin}  side={which}  outdir={outdir}")
    print(f"端口段: {PORT_LO}-{PORT_HI}（严禁 12xxx/15xxx/18xxx/24xxx/38xxx/39xxx/40xxx/25600-25899）")
    print("=" * 78)

    if not os.path.exists(args.bin):
        print(f"[致命] 二进制不存在: {args.bin}")
        sys.exit(2)

    sweep_stale_own(args.bin)
    socks_port, echo_port = pick_ports(2)
    print(f"选定端口: socks-in={socks_port}  echo-target={echo_port}（均在 {PORT_LO}-{PORT_HI}）")

    stop_echo = threading.Event()
    threading.Thread(target=echo_server, args=(echo_port, stop_echo), daemon=True).start()
    time.sleep(0.3)
    try:
        run_side(which, args.bin, outdir, socks_port, echo_port)
    finally:
        stop_echo.set()
        time.sleep(0.2)

    print("\n" + "=" * 78)
    print(f"RESULT ok={ok_n} fail={fail_n} soft={soft_n}")
    print("=" * 78)
    sys.exit(1 if fail_n else 0)


if __name__ == "__main__":
    main()
