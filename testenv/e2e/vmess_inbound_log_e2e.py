#!/usr/bin/env python3
"""批次 394：vmess 入站读请求失败的日志行。

官方 `app/proxyman/inbound/worker.go` 用 `errors.LogInfoInner(ctx, err, "connection ends")`；
vmess 侧 `proxy/vmess/inbound/inbound.go:250` 对非 EOF 的失败包
`errors.New("invalid request from ", conn.RemoteAddr()).Base(err)`，而 `proxy/vmess/encoding`
自己已经包了 `failed to read request header > …` / `invalid user > user do not exist`。
所以三段的组合是：

| 场景 | 官方文本 |
| --- | --- |
| 连 auth 都没读到 | `connection ends > proxy/vmess/encoding: failed to read request header > EOF`（无 inbound 段） |
| auth 读完但用户不存在 | `connection ends > proxy/vmess/inbound: invalid request from <peer> > common/drain: common/drain: unable to drain connection > EOF > proxy/vmess/encoding: invalid user > user do not exist` |
| auth 读一半断开 | `connection ends > proxy/vmess/inbound: invalid request from <peer> > proxy/vmess/encoding: failed to read request header > unexpected EOF` |

`common/drain` 那一段是官方读掉连接剩余字节的行为（`DrainSize` 由 `dice.NewDeterministicDice`
按 behaviorSeed 随机）；批次 408 起 rxray 也复刻了 drain（见 `batch408` 与 `testenv/vmess_drain_e2e.py`），
本用例把两侧的 drain 段都去掉后再逐行比对。
本脚本对这一条按子串断言，其余两条逐字相等。
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
UU = "11111111-1111-1111-1111-111111111111"

# E2E_PORTS: 19401-19403
CASES = {"empty": 19401, "junk32": 19402, "short": 19403}
PAYLOAD = {"empty": b"", "junk32": bytes(range(32)), "short": b"\x01"}

CFG = {
    "log": {"loglevel": "info", "access": "none", "error": ""},
    "inbounds": [{"tag": "in-" + n, "listen": "127.0.0.1", "port": p, "protocol": "vmess",
                  "settings": {"clients": [{"id": UU}]}} for n, p in CASES.items()],
    "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}],
}

TS = re.compile(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d+")
SID = re.compile(r"\[\d{6,}\]")
SRC = re.compile(r"127\.0\.0\.1:\d{4,5}")
DRAIN = "common/drain: common/drain: unable to drain connection > EOF > "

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


def norm(line):
    s = SRC.sub("127.0.0.1:<port>", SID.sub("[<id>]", TS.sub("<ts>", line)))
    s = s.replace("[Info] ", "", 1)
    return re.sub(r"^<ts> (\[<id>\] )?", "", s)


def run(bin_path):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(CFG, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")}
    p = subprocess.Popen([bin_path, "run", "-c", f.name], stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    lines = []
    try:
        time.sleep(1.5)
        for n, port in CASES.items():
            s = socket.create_connection(("127.0.0.1", port), timeout=4)
            if PAYLOAD[n]:
                s.sendall(PAYLOAD[n])
            s.settimeout(2.5)
            try:
                s.recv(64)
            except OSError:
                pass
            s.close()
        time.sleep(1.2)
    finally:
        p.terminate()
        try:
            out, err = p.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        os.unlink(f.name)
    for l in out.decode(errors="replace").splitlines():
        if "connection ends" in l:
            lines.append(norm(l))
    return sorted(lines), err.decode(errors="replace")


P = "app/proxyman/inbound: connection ends > "
WANT_NO_DRAIN = {
    "empty": P + "proxy/vmess/encoding: failed to read request header > EOF",
    "junk32": P + "proxy/vmess/inbound: invalid request from 127.0.0.1:<port> > "
                   "proxy/vmess/encoding: invalid user > user do not exist",
    "short": P + "proxy/vmess/inbound: invalid request from 127.0.0.1:<port> > "
                 "proxy/vmess/encoding: failed to read request header > unexpected EOF",
}


def main():
    a_lines, a_err = run(OFFICIAL)
    b_lines, b_err = run(RXRAY)
    check("官方: 3 行 connection ends", len(a_lines) == 3, f"got={a_lines}")
    check("rxray: 3 行 connection ends", len(b_lines) == 3, f"got={b_lines}")
    for n, want in WANT_NO_DRAIN.items():
        # junk32 那一行中间有 drain 段，去掉后两侧应完全一致。
        check(f"官方: {n} 行文本", want in [l.replace(DRAIN, "") for l in a_lines],
              f"\nwant={want}\ngot={a_lines}")
        check(f"rxray: {n} 行文本", want in [l.replace(DRAIN, "") for l in b_lines],
              f"\nwant={want}\ngot={b_lines}")
    check("两侧行集合相同（去掉 drain 段后）",
          sorted(l.replace(DRAIN, "") for l in a_lines)
          == sorted(l.replace(DRAIN, "") for l in b_lines),
          f"\noff={a_lines}\nrx={b_lines}")
    check("两侧 junk32 行都带 drain 段",
          all(any("junk32" not in l and DRAIN in l for l in ls)
              for ls in (a_lines, b_lines)),
          f"off={a_lines}\nrx={b_lines}")
    check("官方 stderr 空（忽略 deprecated 警告）",
          all("deprecated" in l or l.strip() == "" for l in a_err.splitlines()),
          f"stderr={a_err[-200:]}")
    check("rxray stderr 空", b_err.strip() == "", f"stderr={b_err[-200:]}")
    print(f"RESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
