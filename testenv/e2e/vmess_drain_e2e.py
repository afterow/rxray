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


def run_one(label, binary):
    port = free_port(20641)
    cfg = json.loads(json.dumps(CFG))
    cfg["inbounds"][0]["port"] = port
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s.json")
    # 日志落文件而不是管道：管道只能 `terminate` 之后 `communicate` 一次读干净，
    # 没法在运行期等「rejected 行出现」。并行时 2 核抢 CPU、固定 sleep 1.6s 不够，
    # 会把「还没写」读成「没有」（run 48472104698 的 `RESULT FAIL 4`）。
    acc = os.path.join(d, "acc.log")
    err = os.path.join(d, "err.log")
    cfg["log"] = {"loglevel": "debug", "access": acc, "error": err}
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         env={**os.environ, "XRAY_LOCATION_ASSET": XRAY_LOCATION_ASSET})
    try:
        wait_port(port)
        s = socket.create_connection(("127.0.0.1", port), timeout=4)
        s.sendall(bytes([i % 251 for i in range(200)]))
        s.settimeout(1.5)
        t0 = time.time()
        held = False
        try:
            s.recv(64)
            held = False
        except socket.timeout:
            held = time.time() - t0 >= 1.4
        except OSError:
            held = False
        s.close()
        # 等 rejected 行真的落盘再收工，上限 12s；行出现了就立刻走（快路径不受影响）。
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
    inner = "common/drain: common/drain: unable to drain connection > EOF > proxy/vmess/encoding: invalid user > user do not exist"
    rejected = [l for l in out.splitlines() if "rejected" in l and "drain" in l]
    ends = [l for l in out.splitlines() if "invalid request from" in l]
    check(f"{label}: 客户端在 drain 期间未被立即关闭", held)
    check(f"{label}: access rejected 行带 drain 段", bool(rejected), rejected)
    check(f"{label}: rejected 行文本逐字一致",
          any(l.split("rejected", 1)[1].strip() == inner for l in rejected), rejected)
    check(f"{label}: connection ends 行带 drain 段",
          bool(ends), ends)
    check(f"{label}: ends 行是 invalid request 前缀 + drain 段",
          any("> " + inner in l for l in ends), ends)
    check(f"{label}: drain 前缀只重复两次（common/drain: common/drain:）",
          all("common/drain: common/drain: " in l for l in rejected + ends)
          and not any("common/drain: common/drain: common/drain" in l for l in rejected + ends))
    return held


print("== batch408 vmess drain")
o = run_one("official", XRAY_BIN)
r = run_one("rxray", RXRAY_BIN)
check("两边行为一致：都在 drain 期间保持连接", o == r == True)
print("RESULT", "ok" if not fails else f"FAIL {len(fails)}")
sys.exit(0 if not fails else 1)
