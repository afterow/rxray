#!/usr/bin/env python3
"""批次 437 e2e：`log.access` / `log.error` 的取值语义与默认级别。

对同一份配置分别启动官方 26.11.9 与 rxray，驱动一次 socks TCP 请求，然后把结果
归一化成三个签名再逐组比对：

* `dst(access)`：`stdout`（标准输出里有 accepted 行）/ `file:<名字>`（文件里有） /
  `none`（两边都没有）；
* 文件集合：cwd 下除配置与捕获文件外新增的条目；
* `info`：去掉 `Reading config` 等启动/收尾噪声之后的 `[Info]` 行数 —— 用它验证默认
  Warning / `logLevel: "none"`（`proxy/socks: TCP Connect request` 已在批次 438 对齐，不再过滤）。
"""
import os, json

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
BIN = {"official": OFFICIAL, "rxray": RXRAY}

ok = 0
fail = 0
FAILS = []


def check(label, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        FAILS.append(f"{label}: {detail}")
        print(f"FAIL {label}: {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def echo_server(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def h(c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(d)
                finally:
                    c.close()

            threading.Thread(target=h, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


CASES = {
    "no-log-section": None,
    "loglevel-only": {"loglevel": "info"},
    "access-stdout": {"loglevel": "info", "access": "stdout"},
    "access-none": {"loglevel": "info", "access": "none"},
    "access-empty": {"loglevel": "info", "access": ""},
    "access-relative": {"loglevel": "info", "access": "rel-acc.log"},
    "error-stdout": {"loglevel": "info", "error": "stdout"},
    "access-absent-error-empty": {"loglevel": "debug", "error": ""},
    "loglevel-none": {"loglevel": "none"},
    "loglevel-bogus": {"loglevel": "verbose", "access": "none", "error": ""},
}

NOISE = re.compile(
    r"^.*(?:"
    r"infra/conf/serial: Reading config"
    r"|Xray 26\.11\.9"
    r"|Xray, Penetrates Everything"
    r"|A unified platform"
    r"|proxy: CopyRawConn splice"
    r"|app/log: Logger closing"
    r").*$"
)


def run(which, logsec):
    d = tempfile.mkdtemp()
    port, echo = free_port(), free_port()
    cfg = {
        "inbounds": [
            {
                "tag": "in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {},
            }
        ],
        "outbounds": [
            {
                "tag": "out",
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
            }
        ],
    }
    if logsec is not None:
        cfg["log"] = logsec
    cfgp = os.path.join(d, "c.json")
    logp = os.path.join(d, "out.log")
    json.dump(cfg, open(cfgp, "w"))
    e = echo_server(echo)
    out = open(logp, "w")
    p = subprocess.Popen(
        [BIN[which], "run", "-c", cfgp],
        stdout=out,
        stderr=subprocess.STDOUT,
        cwd=d,
        text=True,
    )
    try:
        # 直接用真实 socks 握手做就绪重试，避免额外 TCP 探测产生日志，也省掉固定启动等待。
        # 窗口 15s：并行（2 核抢）时官方进程可能 5s 内还没进 accept，连接失败后
        # 这一侧就少打几行 Info，表现为「Info 行数 official=1 rxray=5」。
        deadline = time.monotonic() + 15
        while True:
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        s.settimeout(3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + echo.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"ping")
        s.recv(10)
        s.close()
    except Exception as ex:
        print(f"   {which} dial err {ex}")
    # 请求/响应已经完成；SIGTERM 后等待进程退出并刷盘，不再叠加固定收尾等待。
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    out.close()
    e.close()
    stdout = open(logp).read()
    files = {}
    for f in sorted(os.listdir(d)):
        if f in ("c.json", "out.log"):
            continue
        try:
            files[f] = open(os.path.join(d, f)).read()
        except Exception:
            files[f] = ""
    return stdout, files


def signature(stdout, files):
    acc_stdout = [l for l in stdout.splitlines() if " accepted " in l]
    if acc_stdout:
        dst = "stdout"
    else:
        dst = "none"
        for name, body in files.items():
            if " accepted " in body:
                dst = f"file:{name}"
    # 返回行本身而不是计数：并行时偶尔出现「Info 行数 official=1 rxray=5」这种
    # RETRY-PASS，只有数字看不出多出来的是哪几行，定位不了。
    info = [l for l in stdout.splitlines() if "[Info]" in l and not NOISE.match(l)]
    return dst, sorted(files), info


def main():
    print(f"RXRAY_BIN={RXRAY}")
    for name, sec in CASES.items():
        o = signature(*run("official", sec))
        r = signature(*run("rxray", sec))
        check(f"{name} access 目标", o[0] == r[0], f"official={o[0]} rxray={r[0]}")
        check(f"{name} 新增文件集合", o[1] == r[1], f"official={o[1]} rxray={r[1]}")
        same = len(o[2]) == len(r[2])
        detail = (
            f"official={len(o[2])} rxray={len(r[2])}"
            f" jobs={os.environ.get('E2E_JOBS', '1')}"
        )
        if not same:
            only_r = [l.strip() for l in r[2] if l not in o[2]][:4]
            only_o = [l.strip() for l in o[2] if l not in r[2]][:4]
            detail += f"; rxray 多出={only_r} 官方多出={only_o}"
        check(f"{name} Info 行数", same, detail)

    total = len(CASES) * 3
    print(f"RESULT ok={ok} fail={fail} total={total}")
    if fail:
        for f in FAILS:
            print("  " + f)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
