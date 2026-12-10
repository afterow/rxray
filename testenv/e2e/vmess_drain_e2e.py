#!/usr/bin/env python3
"""批次 408：vmess 明文 TCP 入站认证失败时的 `common/drain` 行为。

官方 `proxy/vmess/encoding` 在 `invalid user` 前先 drain 掉
`54 + detRoll(3266) + Roll(Roll(64)+1)` 字节（AcknowledgeReceive 已读的 auth 头），
失败（对端提前关闭）文本为
`common/drain: common/drain: unable to drain connection > EOF > proxy/vmess/encoding: invalid user > user do not exist`，
并同时写 access 的 rejected 行。rxray 复刻同一形态。

# E2E_PORTS: 20641-20649
"""
import json, os, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
XRAY_BIN = os.path.join(ROOT, "bin", "xray")
RXRAY_BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY_LOCATION_ASSET = os.path.join(ROOT, "bin")


def free_port(start):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑时走分片窗口（`sitecustomize.py` 接管 `bind(..., 0)`），避免各分片从
        # 同一个固定起点扫到同一批端口。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 40):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def wait_port(port, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not ready")

UU = "11111111-1111-1111-1111-111111111111"

CFG = {
    "log": {"loglevel": "debug", "access": "", "error": ""},
    "inbounds": [{"tag": "vm-in", "listen": "127.0.0.1", "port": 0, "protocol": "vmess",
                  "settings": {"clients": [{"id": UU}]}}],
    "outbounds": [{"tag": "f", "protocol": "freedom"}],
}

fails = []

def check(name, cond, detail=""):
    if cond:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        fails.append(name)


INNER = "proxy/vmess/encoding: invalid user > user do not exist"
DRAINED = "common/drain: common/drain: drained connection > " + INNER
UNABLE = "common/drain: common/drain: unable to drain connection > EOF > " + INNER


def run_case(label, binary, payload, close_first):
    """发 payload 后（`close_first` 为真时立刻关闭），返回 (服务端是否先关了我们, 日志文本)。

    这里刻意分两个场景，而不是「发固定 200 字节再看文本」：drain 的字节数由进程级随机
    seed 决定（官方 `54 + detRoll(3266) + Roll(Roll(64)+1)`，55～3384），两侧 seed 各不相干，
    200 字节落在区间中间，于是「两侧都 drained」还是「两侧都 EOF」本身就是掷硬币
    （run 48472104698 / 48479834904 的两次失败都是这样来的）。发满 4 KB 必然 drained，
    发 32 字节后立刻关必然 EOF，两种文本都能稳定覆盖。
    """
    port = free_port(20641)
    cfg = json.loads(json.dumps(CFG))
    cfg["inbounds"][0]["port"] = port
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.json")
    # 日志落文件而不是管道：管道只能 `terminate` 之后 `communicate` 读一次，
    # 没法在运行期等「rejected 行出现」，并行时会「还没写」读成「没有」。
    acc = os.path.join(d, "acc.log")
    err = os.path.join(d, "err.log")
    cfg["log"] = {"loglevel": "debug", "access": acc, "error": err}
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         env={**os.environ, "XRAY_LOCATION_ASSET": XRAY_LOCATION_ASSET})
    closed_by_server = False
    try:
        wait_port(port)
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
        try:
            s.sendall(payload)
        except OSError:
            # 服务端 drain 读满就关，剩下没发出去的会吃 RST；这正是「服务端先关」的证据。
            closed_by_server = True
        if close_first:
            s.close()
        else:
            s.settimeout(4)
            try:
                closed_by_server = s.recv(64) == b""
            except socket.timeout:
                closed_by_server = False
            except OSError:
                closed_by_server = True
            s.close()
        # 等 rejected 行真的落盘再收工，上限 12s；行出现了就立刻走。
        deadline = time.time() + 12
        while time.time() < deadline:
            text = ""
            for f in (acc, err):
                try:
                    text += open(f, errors="replace").read()
                except OSError:
                    pass
            if "rejected" in text:
                break
            time.sleep(0.1)
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    out = ""
    for f in (acc, err):
        try:
            out += open(f, errors="replace").read()
        except OSError:
            pass
    print(f"--- {label} log")
    for l in out.splitlines():
        if "drain" in l or "invalid request" in l:
            print("   ", l.strip())
    return closed_by_server, out


def check_lines(label, out, expected):
    rejected = [l for l in out.splitlines() if "rejected" in l and "drain" in l]
    ends = [l for l in out.splitlines() if "invalid request from" in l]
    check(f"{label}: access rejected 行带 drain 段", bool(rejected), rejected)
    check(
        f"{label}: rejected 行文本逐字一致",
        any(l.split("rejected", 1)[1].strip() == expected for l in rejected),
        rejected,
    )
    check(f"{label}: connection ends 行带 drain 段", bool(ends), ends)
    check(
        f"{label}: ends 行是 invalid request 前缀 + drain 段",
        any("> " + expected in l for l in ends),
        ends,
    )
    check(
        f"{label}: drain 前缀只重复两次（common/drain: common/drain:）",
        all("common/drain: common/drain: " in l for l in rejected + ends)
        and not any("common/drain: common/drain: common/drain" in l for l in rejected + ends),
    )


print("== batch408 vmess drain")
for binary, label in ((XRAY_BIN, "official"), (RXRAY_BIN, "rxray")):
    # 1) 发满 4 KB（drain 上限 3384 + 已读 54）：必然读满 → 服务端主动关、文本 drained。
    closed, out = run_case(label, binary, bytes([i % 251 for i in range(4096)]), False)
    check(f"{label}: drain 读满后由服务端关闭连接", closed)
    check_lines(label, out, DRAINED)
    # 2) 只发 32 字节就关：drain 读不满 → EOF 文本。
    #    残余概率：remaining = base+rand ∈ [1,3330]，落在 ≤32 时（约 1%）会读满而报
    #    drained。这时进程 seed 换了重跑一次即可，不用把断言放宽成「任一形态」。
    for _ in range(3):
        _, out = run_case(label, binary, bytes([i % 251 for i in range(32)]), True)
        if UNABLE in out:
            break
    check_lines(label, out, UNABLE)

print("RESULT", "ok" if not fails else f"FAIL {len(fails)}")
