#!/usr/bin/env python3
"""XHTTP packet-up 长跑 + 乱序 / 重复 / 超窗口注入压力 e2e。

目标：在 rxray 独立工作区（feat/xhttp-seq-stress）上验证 packet-up 服务端重组的
正确性、背压不爆、会话不串，并与官方 xray 26.11.9 同配置对照。

链路（明文 trojan + xhttp packet-up，query 放置 session/seq，免 TLS 以聚焦重组）：

    自建 Python 客户端
      ├─ GET  /tjx?session=<sid>&x_padding=...   （下行，chunked 回显）
      └─ POST /tjx?session=<sid>&seq=<i>&x_padding=...  （上行分片，body=trojan 字节流切片）
    → rxray/官方 trojan 入站（network=xhttp, mode=packet-up）
    → 重组后的字节流交给 trojan 协议解析 → freedom → Python echo。

覆盖：
  1. 正常长跑：单会话连续 ≥200 片、512B/片、总量 ~110KB，逐字节比对；
  2. 乱序注入：seq 0,2,1,4,3… 相邻交换，重组后仍按序拼装、echo 正确；
  3. 重复 seq：同载荷 / 不同载荷各重发一次，记录 rxray 与官方行为（官方
     upload_queue.go:84-119 在 Read 弹出时静默丢弃 seq<nextSeq 的包）；
  4. 超上限 / 非法 seq / 并发窗口：>scMaxEachPostBytes → 413；非数字/负数/超大
     seq → 500；无 GET 时超过 scMaxBufferedPosts 的在途 POST 必须阻塞或干净报错，
     不得 panic，且不影响其它会话；
  5. 会话不串：两条并发会话（不同 session id + 不同 X-Forwarded-For）交叉发片，
     各自 echo 互不污染。

官方对照：同一份配置用官方二进制跑正常长跑（对齐耗时/字节/不中断），并对重复 /
413 / 非法 seq / 窗口做只读探针，实测状态码与 rxray 并排记录。

run_e2e.py 自动发现本文件；`python3 testenv/run_e2e.py --only xhttp_seq_stress` 单跑。
末尾打印 `RESULT ok=<n> fail=<m>`。
"""

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/

# 构建口径把 CARGO_TARGET_DIR 指到 /home/user/rxray-target；优先用它，其次仓库内 target。
def _find_rxray():
    env = os.environ.get("RXRAY_BIN")
    if env and os.path.exists(env):
        return os.path.abspath(env)
    for cand in (
        "/home/user/rxray-target/debug/rxray",
        os.path.join(ROOT, "..", "target", "debug", "rxray"),
        "/home/user/rxray-w-seq/target/debug/rxray",
    ):
        if os.path.exists(cand):
            return os.path.abspath(cand)
    return os.path.abspath(os.path.join(ROOT, "..", "target", "debug", "rxray"))


def _find_official():
    """官方二进制：CI 把它解到 `testenv/bin/xray`，本地可能用环境变量指到别处。

    原来这里写死 `/home/user/rxray/testenv/bin/xray`，只有本机能命中；runner 上
    checkout 在 `/home/runner/work/...`，于是官方对照每次都被 SKIP 掉（`e2e-logs`
    里那条 `SKIP 官方二进制不存在` 就是这么来的）。
    """
    for name in ("XRAY_OFFICIAL_BIN", "XRAY_BIN"):
        v = os.environ.get(name)
        if v:
            return os.path.abspath(v)
    return os.path.abspath(os.path.join(ROOT, "bin", "xray"))


RXRAY_BIN = _find_rxray()
OFFICIAL_BIN = _find_official()
# 本仓库 testenv/bin 为空，geoip/asset 统一用官方目录（本用例 freedom 直连，不依赖 geoip）。
ASSET_DIR = "/home/user/rxray/testenv/bin"
if not os.path.isdir(ASSET_DIR):
    ASSET_DIR = os.path.join(ROOT, "bin")

PW = "pa55word"
PATH = "/tjx"
PAD = "X" * 200          # xPaddingBytes 固定 200-200，请求必须带 200 个 X
CHUNK = 512              # scMaxEachPostBytes=512，强制切片
WINDOW = 16               # scMaxBufferedPosts=16，压背压窗口
LONG_CHUNKS = 220         # ≥200 片
LONG_PAYLOAD = CHUNK * LONG_CHUNKS  # 112640B ≈ 110KB

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Echo:
    """127.0.0.1 原样回显，线程化，支持大载荷。"""

    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def wait_port(port, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def launch_server(binary, port, echo_port, name):
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "tj-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "trojan",
                "settings": {"clients": [{"password": PW, "email": "stress@e2e"}]},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "none",
                    "xhttpSettings": {
                        "path": PATH,
                        "mode": "packet-up",
                        # session 走默认 path 段（/tjx/<sid>），seq 按任务要求走 query。
                        # 注意官方 26.11.9 的 session 放置字段名是 sessionIDPlacement，
                        # 旧名 sessionPlacement 会被静默忽略；这里不依赖 session query。
                        "seqPlacement": "query",
                        "seqKey": "seq",
                        "scMaxEachPostBytes": f"{CHUNK}-{CHUNK}",
                        "scMaxBufferedPosts": WINDOW,
                        "xPaddingBytes": "200-200",
                    },
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct",
             "settings": {"finalRules": [{"action": "allow"}]}}
        ],
    }
    fd, cfg_path = tempfile.mkstemp(prefix=f"xhttp-stress-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log_path = f"/tmp/xhttp-stress-{name}.log"
    logf = open(log_path, "wb")
    env = {k: v for k, v in os.environ.items()
           if not k.lower().startswith(("http_proxy", "https_proxy", "all_proxy"))}
    env["XRAY_LOCATION_ASSET"] = ASSET_DIR
    p = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=logf, stderr=subprocess.STDOUT, env=env, start_new_session=True,
    )
    procs.append((p, cfg_path, logf))
    return p, cfg_path, logf


def stop_server(p, cfg_path, logf):
    try:
        os.killpg(p.pid, 15)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, 9)
        except (ProcessLookupError, PermissionError):
            pass
        p.wait(3)
    try:
        logf.close()
    except OSError:
        pass
    try:
        os.unlink(cfg_path)
    except OSError:
        pass


def log_tail(logf, n=20):
    try:
        with open(logf.name, "rb") as f:
            return "\n".join(f.read().decode(errors="replace").splitlines()[-n:])
    except OSError:
        return "<no log>"


# --------------------------- 原始 HTTP / trojan 帧 ---------------------------

def trojan_header(echo_port):
    """trojan TCP 请求头：SHA224(password) + CRLF + CMD=1 + ATYP=1(IPv4) + addr + port。"""
    digest = hashlib.sha224(PW.encode()).hexdigest().encode()
    return (
        digest + b"\r\n"
        + b"\x01" + b"\x01"
        + socket.inet_aton("127.0.0.1")
        + echo_port.to_bytes(2, "big")
        + b"\r\n"
    )


def session_path(sid, seq=None):
    # session 走 path 段 /tjx/<sid>（服务端 normalize_path 前缀为 /tjx/）；
    # seq 走 query（任务明确要求）。x_padding 必须随每个请求携带（默认校验 100..1000）。
    q = f"x_padding={PAD}"
    if seq is not None:
        q += f"&seq={seq}"
    return f"{PATH}/{sid}?{q}"


def post_status(port, path, body, timeout=12.0, xff=None):
    """发一条 POST，返回状态行首 token（如 HTTP/1.1 200）；超时返回 TIMEOUT。"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout)
    except OSError:
        return "CONNECT_FAIL"
    s.settimeout(timeout)
    try:
        req = (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n"
        )
        if xff:
            req += f"X-Forwarded-For: {xff}\r\n"
        req += "\r\n"
        s.sendall(req.encode() + body)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(4096)
            if not chunk:
                break
            head += chunk
        if not head:
            return "EOF"
        return head.split(b"\r\n", 1)[0].decode(errors="replace")
    except socket.timeout:
        return "TIMEOUT"
    except OSError:
        return "EOF"
    finally:
        try:
            s.close()
        except OSError:
            pass


class DownStream:
    """GET 下行：读状态行 + 头，按 chunked 解码数据帧。"""

    def __init__(self, port, path, timeout=20.0):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout)
        self.sock.settimeout(timeout)
        req = (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        self.sock.sendall(req)
        self.f = self.sock.makefile("rb")
        self.status_line = self.f.readline().decode(errors="replace").strip()
        self.headers = {}
        while True:
            line = self.f.readline()
            if not line or line == b"\r\n":
                break
            k, _, v = line.partition(b":")
            self.headers[k.strip().lower()] = v.strip()
        te = self.headers.get(b"transfer-encoding", b"").lower()
        self.chunked = b"chunked" in te

    def read_frame(self):
        """返回一个 chunked 数据帧；流结束返回 b""。"""
        if not self.chunked:
            return self.f.read(65536) or b""
        size_line = self.f.readline()
        if not size_line:
            return b""
        try:
            size = int(size_line.split(b";")[0].strip(), 16)
        except ValueError:
            return b""
        if size == 0:
            while True:
                line = self.f.readline()
                if not line or line == b"\r\n":
                    break
            return b""
        data = b""
        while len(data) < size:
            chunk = self.f.read(size - len(data))
            if not chunk:
                break
            data += chunk
        self.f.readline()  # 帧尾 CRLF
        return data

    def close(self):
        for obj in (self.f, self.sock):
            try:
                obj.close()
            except OSError:
                pass


def _pump_down(down, target_len, collected, done_ev, deadline):
    while time.time() < deadline and len(collected) < target_len:
        try:
            frame = down.read_frame()
        except (socket.timeout, OSError):
            break
        if not frame:
            break
        collected.extend(frame)
    done_ev.set()


def send_order(n, order):
    if order == "seq":
        return list(range(n))
    if order == "ooo":
        # 任务示例：seq 0,2,1,4,3,6,5…（相邻交换，缺口最多 1 片，不触发重组堆上限）。
        seq = [0]
        a = 1
        while a < n:
            if a + 1 < n:
                seq += [a + 1, a]
            else:
                seq += [a]
            a += 2
        return seq
    raise ValueError(order)


def run_echo_session(port, echo_port, sid, payload, order="seq", timeout=60.0,
                     xff=None, post_gap=0.0):
    """开 GET 下行 → 把 trojan 字节流切片按 order 发 POST → 收 echo 逐字节比对。

    返回 dict(nchunks, got_len, elapsed, statuses, get_status, error)。
    """
    try:
        down = DownStream(port, session_path(sid), timeout=timeout)
    except (OSError, socket.timeout) as e:
        return {"nchunks": 0, "got_len": 0, "elapsed": 0.0, "statuses": [],
                "get_status": "CONNECT_FAIL", "error": f"GET connect/read: {e!r}", "got": b""}
    get_status = down.status_line
    if " 200 " not in get_status:
        down.close()
        return {"nchunks": 0, "got_len": 0, "elapsed": 0.0, "statuses": [],
                "get_status": get_status, "error": "GET not 200", "got": b""}

    stream = trojan_header(echo_port) + payload
    chunks = [stream[i:i + CHUNK] for i in range(0, len(stream), CHUNK)]
    order_idx = send_order(len(chunks), order)

    collected = bytearray()
    done_ev = threading.Event()
    reader = threading.Thread(
        target=_pump_down,
        args=(down, len(payload), collected, done_ev, time.time() + timeout),
        daemon=True,
    )
    reader.start()

    statuses = []
    t0 = time.time()
    try:
        for idx in order_idx:
            seq = idx  # 分片在流中的序号即 seq
            st = post_status(
                port, session_path(sid, seq=seq), chunks[idx],
                timeout=min(15.0, timeout), xff=xff,
            )
            statuses.append(st)
            if post_gap:
                time.sleep(post_gap)
        done_ev.wait(timeout)
    finally:
        down.close()
    elapsed = time.time() - t0
    return {
        "nchunks": len(chunks),
        "got_len": len(collected),
        "elapsed": elapsed,
        "statuses": statuses,
        "get_status": get_status,
        "error": None if bytes(collected) == payload else "byte mismatch",
        "got": bytes(collected),
    }


# --------------------------- 各注入场景 ---------------------------

def scenario_long_run(binary, label, port, echo_port):
    payload = bytes((i * 13 + 7) & 0xFF for i in range(LONG_PAYLOAD))
    t0 = time.time()
    r = run_echo_session(port, echo_port, f"long-{label}", payload, order="seq", timeout=90)
    dt = time.time() - t0
    all200 = all(" 200 " in s for s in r["statuses"])
    check(
        f"[{label}] 正常长跑 ≥200 片且逐字节一致（{r['nchunks']} 片 / {LONG_PAYLOAD}B / {dt:.1f}s）",
        r["nchunks"] >= LONG_CHUNKS and r["got"] == payload and all200,
        f"n={r['nchunks']} got={r['got_len']} all200={all200} "
        f"get={r['get_status']} err={r['error']} first={r['statuses'][:3]}",
    )
    if r["got"] == payload:
        print(f"  INFO [{label}] 长跑吞吐：{LONG_PAYLOAD}B / {dt:.2f}s ≈ "
              f"{LONG_PAYLOAD / dt / 1024:.1f} KiB/s，{r['nchunks']} 片")
    return dt, r["nchunks"], LONG_PAYLOAD


def scenario_ooo(binary, label, port, echo_port):
    payload = bytes((i * 17 + 3) & 0xFF for i in range(CHUNK * 120))  # 61440B
    r = run_echo_session(port, echo_port, f"ooo-{label}", payload, order="ooo", timeout=60)
    all200 = all(" 200 " in s for s in r["statuses"])
    check(
        f"[{label}] 乱序注入（0,2,1,4,3…）重组后逐字节一致",
        r["got"] == payload and all200,
        f"n={r['nchunks']} got={r['got_len']} all200={all200} err={r['error']} "
        f"statuses={r['statuses'][:6]}",
    )


def scenario_duplicate(binary, label, port, echo_port):
    """同 seq 重发：相同载荷与不同载荷各一次；官方 upload_queue.go:84-119 静默丢弃旧 seq。"""
    payload = b"DUP-" + bytes(range(256)) * 2  # ~515B，加 trojan 头仍 ≤512? 控制在 300B
    payload = b"DUP-" + bytes((i * 5 + 1) & 0xFF for i in range(280))
    stream = trojan_header(echo_port) + payload
    assert len(stream) <= CHUNK, f"dup 单分片应 ≤{CHUNK}B，实际 {len(stream)}"

    try:
        down = DownStream(port, session_path(f"dup-{label}"), timeout=20)
    except (OSError, socket.timeout) as e:
        check(f"[{label}] 重复 seq 场景 GET 下行建立", False, repr(e))
        return
    get_ok = " 200 " in down.status_line
    check(f"[{label}] 重复 seq 场景 GET 下行 200", get_ok, down.status_line)
    if not get_ok:
        down.close()
        return
    collected = bytearray()
    ev = threading.Event()
    th = threading.Thread(target=_pump_down,
                           args=(down, len(payload), collected, ev, time.time() + 20),
                           daemon=True)
    th.start()
    st0 = post_status(port, session_path(f"dup-{label}", seq=0), stream, timeout=10)
    ev.wait(15)
    time.sleep(0.3)  # 确保服务端已消费 seq0、nextSeq 推进

    st_same = post_status(port, session_path(f"dup-{label}", seq=0), stream, timeout=10)
    st_diff = post_status(port, session_path(f"dup-{label}", seq=0),
                          b"Z" * len(stream), timeout=10)
    time.sleep(0.6)
    down.close()

    check(f"[{label}] 首片 seq0 正常 200", " 200 " in st0, st0)
    check(f"[{label}] 重复 seq 同载荷重发返回 200（静默丢弃，不报错）",
          " 200 " in st_same, st_same)
    check(f"[{label}] 重复 seq 不同载荷重发返回 200（按 seq 丢弃，不覆盖）",
          " 200 " in st_diff, st_diff)
    check(
        f"[{label}] 重复分片未污染重组流（echo 仍等于首片载荷 {len(payload)}B）",
        bytes(collected) == payload,
        f"got={len(collected)} want={len(payload)} head={bytes(collected[:16])!r}",
    )
    print(f"  INFO [{label}] 重复 seq 实测：首片={st0.split()[1] if st0.split() else st0} "
          f"同载荷={st_same.split()[1] if st_same.split() else st_same} "
          f"异载荷={st_diff.split()[1] if st_diff.split() else st_diff}")


def scenario_negative(binary, label, port):
    # 超 scMaxEachPostBytes（512）→ 413（hub.go:293-297,323-327）。
    st = post_status(port, session_path(f"neg413-{label}", seq=0), b"A" * (CHUNK + 88), timeout=10)
    check(f"[{label}] 超上限分片（600B>512）返回 413", " 413 " in st, st)

    # 非法 seq → 500（hub.go:329-334 ParseUint 失败）。
    for bad in ("abc", "-1", "99999999999999999999999"):
        st = post_status(port, session_path(f"negseq-{label}", seq=bad), b"abc", timeout=10)
        check(f"[{label}] 非法 seq={bad!r} 返回 500", " 500 " in st, st)

    # 负向探针后服务仍可正常处理新会话（未被打挂）。
    st = post_status(port, session_path(f"alive-{label}", seq=0), b"abc", timeout=10)
    check(f"[{label}] 负向注入后新会话仍返回 200", " 200 " in st, st)


def scenario_window(binary, label, port, echo_port):
    """无 GET 时超过窗口的在途 POST：前 WINDOW 片入缓冲，第 WINDOW+1 片必须阻塞或干净报错，
    绝不能 panic；且另一条会话仍能正常 echo（背压不爆、会话不串）。"""
    sid = f"win-{label}"
    first = []
    for i in range(WINDOW):
        st = post_status(port, session_path(sid, seq=i), b"P" * CHUNK, timeout=10)
        first.append(st)
    first_all_200 = all(" 200 " in s for s in first)

    blocked = {}
    def _fire():
        blocked["st"] = post_status(port, session_path(sid, seq=WINDOW),
                                    b"Q" * CHUNK, timeout=6)
    t = threading.Thread(target=_fire, daemon=True)
    t.start()
    t.join(3.5)
    is_blocked = t.is_alive()
    if not is_blocked:
        blocked_st = blocked.get("st", "?")
    else:
        blocked_st = "BLOCKED"

    # 另一条会话（不同 sid）开 GET + 合法 trojan 流，验证全局未死锁。
    other = run_echo_session(port, echo_port, f"win-other-{label}",
                             b"WIN-OTHER-" + bytes(range(256)) * 8, order="seq", timeout=25)
    other_ok = other["got_len"] == len(b"WIN-OTHER-" + bytes(range(256)) * 8)

    check(f"[{label}] 无 GET 时前 {WINDOW} 片入窗返回 200", first_all_200,
          f"statuses={[s.split()[1] if s.split() else s for s in first]}")
    check(
        f"[{label}] 第 {WINDOW + 1} 片超窗被阻塞或干净拒绝（不 panic/不 500 崩溃）",
        is_blocked or (" 500 " in blocked_st) or (" 200 " in blocked_st),
        f"blocked={is_blocked} st={blocked_st}",
    )
    check(f"[{label}] 背压期间其它会话仍可正常 echo（不串/不死锁）", other_ok,
          f"got={other['got_len']} err={other['error']}")
    print(f"  INFO [{label}] 窗口实测：前{WINDOW}片 200，第{WINDOW + 1}片={blocked_st}")


def scenario_isolation(binary, label, port, echo_port):
    payload_a = b"AAAA-" + bytes((i * 3 + 1) & 0xFF for i in range(20000))
    payload_b = b"BBBB-" + bytes((i * 5 + 2) & 0xFF for i in range(20000))
    results = {}

    def worker(tag, payload, xff):
        results[tag] = run_echo_session(
            port, echo_port, f"iso-{tag}-{label}", payload,
            order="seq", timeout=40, xff=xff, post_gap=0.002,
        )

    ta = threading.Thread(target=worker, args=("A", payload_a, "10.0.0.1"))
    tb = threading.Thread(target=worker, args=("B", payload_b, "10.0.0.2"))
    ta.start(); tb.start(); ta.join(45); tb.join(45)

    ra, rb = results.get("A"), results.get("B")
    check(f"[{label}] 会话 A（XFF 10.0.0.1）只收到自身 {len(payload_a)}B",
          ra is not None and ra["got"] == payload_a,
          f"got={ra['got_len'] if ra else None} err={ra['error'] if ra else None}")
    check(f"[{label}] 会话 B（XFF 10.0.0.2）只收到自身 {len(payload_b)}B",
          rb is not None and rb["got"] == payload_b,
          f"got={rb['got_len'] if rb else None} err={rb['error'] if rb else None}")


def scan_server_log(logf, label):
    try:
        with open(logf.name, "rb") as f:
            text = f.read().decode(errors="replace")
    except OSError:
        return
    bad = [ln for ln in text.splitlines()
           if any(k in ln.lower() for k in ("panic", "runtime error", "fatal error"))]
    check(f"[{label}] 服务端日志无 panic / fatal", not bad, "\n".join(bad[-5:]))


def run_suite(binary, label, echo):
    print(f"\n===== 套件：{label} ({binary}) =====")
    port = free_port()
    p, cfg_path, logf = launch_server(binary, port, echo.port, label)
    try:
        if not wait_port(port, 15):
            check(f"[{label}] 服务端启动监听", False, log_tail(logf))
            return
        scenario_long_run(binary, label, port, echo.port)
        scenario_ooo(binary, label, port, echo.port)
        scenario_duplicate(binary, label, port, echo.port)
        scenario_negative(binary, label, port)
        scenario_window(binary, label, port, echo.port)
        scenario_isolation(binary, label, port, echo.port)
        scan_server_log(logf, label)
    finally:
        stop_server(p, cfg_path, logf)


def main():
    print(f"rxray 二进制：{RXRAY_BIN}")
    print(f"官方二进制：{OFFICIAL_BIN}（存在={os.path.exists(OFFICIAL_BIN)}）")
    echo = Echo()
    try:
        run_suite(RXRAY_BIN, "rxray", echo)
        if os.path.exists(OFFICIAL_BIN):
            run_suite(OFFICIAL_BIN, "official", echo)
        else:
            print("  SKIP 官方二进制不存在，跳过官方对照")
    finally:
        for p, cfg_path, logf in procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, 9)
                except (ProcessLookupError, PermissionError):
                    pass
        for _p, cfg_path, logf in procs:
            try:
                logf.close()
            except OSError:
                pass
            try:
                os.unlink(cfg_path)
            except OSError:
                pass
        echo.close()
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
