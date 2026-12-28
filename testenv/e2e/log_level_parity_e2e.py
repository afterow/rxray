#!/usr/bin/env python3
# E2E_PORTS: 26661-26669
"""日志级别过滤对拍：同一操作在 debug / info / warning / error / none 下的全部日志行。

官方 `log.loglevel` 决定 `errors.Log*` 的下限（`none` 关掉 logger）。这里用最常见的
链路 `socks 入站 + freedom 出站`（目标 127.0.0.1 回显），每个级别各起一次进程，收集
**全部**输出行（不止某几类），抹掉时间戳 / session id / 随机端口后按多重集比较。

除逐级对拍外还断言级别真的生效：debug 行数 ≥ info ≥ warning ≥ error，
warning 及以上不出现 `[Info]` 行，`none` 不出现任何带级别标签的行。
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
SOCKS_PORT = 26661
ECHO_PORT = 26663

LEVELS = ("debug", "info", "warning", "error", "none")

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def start_echo():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_PORT))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.sendall(b"hi")  # 客户端不先写，直接回显后关闭
                c.close()
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return srv


def build_cfg(level, path):
    cfg = {
        "log": {"loglevel": level},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    with open(path, "w") as fh:
        json.dump(cfg, fh, indent=2)


def one_request():
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=5)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return None
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + ECHO_PORT.to_bytes(2, "big"))
    rep = s.recv(10)
    data = b""
    s.settimeout(5)
    try:
        data = s.recv(16)
    except socket.timeout:
        pass
    s.close()
    return (rep[1] if len(rep) >= 2 else None), data


TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+")
ID_RE = re.compile(r"^(\[(?:Info|Warning|Debug|Error)\]) \[\d+\]")
VER_RE = re.compile(r"^Xray .*$")


def normalize(raw):
    line = TS_RE.sub("", raw)
    line = ID_RE.sub(r"\1 [ID]", line)
    line = re.sub(r"127\.0\.0\.1:\d+", "127.0.0.1:PORT", line)
    line = re.sub(r"\[::1\]:\d+", "[::1]:PORT", line)
    if VER_RE.match(line):
        line = "<ver>"
    return line


def collect(binary, level, cfg_path):
    log_path = os.path.join(ROOT, "logs", f"loglevel-{level}-{os.path.basename(binary)}.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    log = open(log_path, "w")
    proc = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=log,
        stderr=log,
        text=True,
        env={**os.environ, "XRAY_LOCATION_ASSET": os.path.join(ROOT, "bin")},
    )
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=1):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            return None, "起不来"
        got = one_request()
        time.sleep(0.8)
        return got, None
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


# 退出期的异步日志竞态，不参与逐行比较：
# `app/log: Logger closing` 由关闭阶段的后台 goroutine 打印，官方进程被 terminate 后
# 经常来不及 flush（实测 5 次丢 1 次），本仓是确定性打印，属于官方自身的抖动。
RACY_LINES = ("[Debug] app/log: Logger closing",)


def lines_of(level, binary):
    path = os.path.join(ROOT, "logs", f"loglevel-{level}-{os.path.basename(binary)}.log")
    text = open(path, errors="replace").read()
    return [
        normalize(ln)
        for ln in text.splitlines()
        if ln.strip() and normalize(ln) not in RACY_LINES
    ]


def main():
    for path in (BIN, OFFICIAL):
        if not os.path.exists(path):
            print(f"缺少二进制：{path}")
            return 1

    srv = start_echo()
    work = tempfile.mkdtemp(prefix="loglevel-")
    counts = {}
    for level in LEVELS:
        cfg_path = os.path.join(work, f"{level}.json")
        build_cfg(level, cfg_path)
        per = {}
        for label, binary in (("rxray", BIN), ("official", OFFICIAL)):
            print(f"[{level}] {label}")
            got, err = collect(binary, level, cfg_path)
            check(f"{label} {level} 请求成功", got == (0, b"hi"), f"got={got} {err or ''}")
            per[label] = lines_of(level, binary)
        counts[level] = per
        rx, off = per["rxray"], per["official"]
        check(
            f"{level} 两侧日志行一致（忽略行序）",
            sorted(rx) == sorted(off),
            f"\n    rxray={sorted(set(rx) - set(off))}\n    official={sorted(set(off) - set(rx))}",
        )

    srv.close()

    # 级别确实生效：行数单调不增，且高层级不该出现低层级标签。
    #
    # `infra/conf/serial: Reading config` 是配置加载期的日志：它发生在 `log` 段被解析、
    # 级别生效之前，所以任何级别（含 `none`）都会打这一行，两侧一致，不算违反过滤。
    def load_time(ln):
        return "infra/conf/serial: Reading config" in ln

    def n(level, label):
        return len(counts[level][label])

    for label in ("rxray", "official"):
        seq = [n(lv, label) for lv in LEVELS]
        check(f"{label} 行数随级别单调不增 {seq}", all(a >= b for a, b in zip(seq, seq[1:])))
        for lv in ("warning", "error"):
            bad = [
                ln for ln in counts[lv][label] if ln.startswith("[Info]") and not load_time(ln)
            ]
            check(f"{label} {lv} 下没有 [Info] 行", not bad, f"{bad[:2]}")
        tagged = [
            ln
            for ln in counts["none"][label]
            if re.match(r"^\[(Info|Warning|Debug|Error)\]", ln) and not load_time(ln)
        ]
        check(f"{label} none 下没有任何带级别标签的行", not tagged, f"{tagged[:2]}")

    print(f"\n结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
