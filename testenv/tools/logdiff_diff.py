#!/usr/bin/env python3
"""启动/运行日志与 `log` 配置组合对拍（官方 vs rxray）。

官方 26.11.9 的日志行为（`infra/conf/log.go` + `app/log/log.go`）：
- 缺省：`access` 落 Console（不是 none）、`error` 落 Console、级别 Warning；
- `access: "none"` / `error: "none"` 关掉；
- `access` / `error` 给路径 → 写文件（文件里同样带 `YYYY/MM/DD HH:MM:SS.ffffff` 前缀）；
- `logLevel`：debug/info/error/none（不区分大小写），其余落 Warning；
- `maskAddress`：`half` / `quarter` / `full` / `/v4+/v6`；
- 启动顺序：`infra/conf/serial: Reading config` → `app/log: Logger started` →
  每入站 `creating stream worker` + `listening …` → `[Warning] core: Xray 26.11.9 started`，
  收到 SIGTERM 后 `app/log: Logger closing`。

对拍内容：stdout（去掉两行版本横幅）、`log.error` 文件、`log.access` 文件，逐行比较。
归一化：时间戳、session id、端口、配置路径。

用法：
  python3 testenv/tools/logdiff_diff.py [--rxray target/debug/rxray] [-k 过滤] [--verbose]
"""
import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ")
SID_RE = re.compile(r"\[\d+\]")
PORT_RE = re.compile(r"(?<=:)\d{1,5}\b")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


def norm_line(line, tmppfx, port):
    line = line.rstrip("\n")
    line = TS_RE.sub("<TS> ", line)
    line = SID_RE.sub("[SID]", line)
    line = line.replace(tmppfx, "<TMP>")
    # 端口在两侧不可能相同（尤其被 `maskAddress` 打成 `[Masked IPv4]:PORT` 之后），统一抹掉。
    line = PORT_RE.sub("<PORT>", line)
    line = UUID_RE.sub("<UUID>", line)
    return line


def drop_banner(lines):
    """丢掉头部两行版本横幅（版本号/编译器本就不同）。"""
    out = list(lines)
    while out and (out[0].startswith("Xray ") and "rxray" in out[0]):
        out.pop(0)
    while out and (out[0].startswith("Xray ") or out[0].startswith("A unified platform")):
        out.pop(0)
    return out


class Backend:
    """本地 TCP 回声服务 + 拒绝连接的目标。"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(c,), daemon=True).start()

    def _echo(self, c):
        try:
            while True:
                b = c.recv(4096)
                if not b:
                    break
                c.sendall(b)
        except OSError:
            pass
        finally:
            c.close()


def free_port(start=23600, span=400):
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def socks_connect(port, dest_port, timeout=4.0):
    s = socket.create_connection(("127.0.0.1", port), timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return None
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dest_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if not rep or rep[1] != 0:
        s.close()
        return None
    return s


def wait_port(port, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.2)
            s.close()
            return True
        except OSError:
            time.sleep(0.02)
    return False


def run_case(binary, logcfg, scenario, port, backend):
    tmp = tempfile.mkdtemp(prefix="logdiff.")
    err_path = os.path.join(tmp, "err.log")
    acc_path = os.path.join(tmp, "acc.log")
    cfg_log = {}
    for k, v in logcfg.items():
        if v == "$ERR":
            cfg_log["error"] = err_path
            # 官方同样支持 `stderr` 关键字（LogType_Console），用占位符区分
        elif v == "$ACC":
            cfg_log["access"] = acc_path
        else:
            cfg_log[k] = v
    cfg = {
        "log": cfg_log,
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    cfg_path = os.path.join(tmp, "cfg.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    p = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    try:
        up = wait_port(port)
        if up and scenario == "ok":
            s = socks_connect(port, backend.port)
            if s:
                s.sendall(b"hello")
                s.recv(5)
                s.close()
        elif up and scenario == "refused":
            socks_connect(port, 1)
        time.sleep(0.25)
        p.send_signal(signal.SIGTERM)
        out, err = p.communicate(timeout=6)
    finally:
        if p.poll() is None:
            p.kill()
            p.communicate()
    errfile = []
    accfile = []
    if os.path.exists(err_path):
        errfile = open(err_path, encoding="utf-8", errors="replace").read().splitlines()
    if os.path.exists(acc_path):
        accfile = open(acc_path, encoding="utf-8", errors="replace").read().splitlines()
    # 两处必须剔除的「非确定性」行：
    # 1. `app/log: Logger closing`——官方是异步日志 + `os.Exit`，这条落不落盘/落不落屏是随机的
    #    （实测 file 1/6、console 3/6 出现），少量样本里两侧不可能稳定命中；
    # 2. `Connection closed immediately, likely health check connection`——本工具的 `wait_port`
    #    探测会连一下再关，这行与真实请求的先后完全取决于调度。
    OPTIONAL = (
        "app/log: Logger closing",
        "Connection closed immediately, likely health check connection",
    )

    def norm(ls):
        return [norm_line(x, tmp, port) for x in ls if not any(o in x for o in OPTIONAL)]

    return {
        "rc": p.returncode,
        "stdout": norm(drop_banner((out or "").splitlines())),
        "stderr": norm([x for x in (err or "").splitlines() if not x.startswith("rxray: ")]),
        "errfile": norm(errfile),
        "accfile": norm(accfile),
    }


CASES = [
    # (名字, log 配置, 场景)
    ("无 log 段", {}, "none"),
    ("level=debug", {"loglevel": "debug"}, "none"),
    ("level=info", {"loglevel": "info"}, "none"),
    ("level=warning", {"loglevel": "warning"}, "none"),
    ("level=error", {"loglevel": "error"}, "none"),
    ("level=none", {"loglevel": "none"}, "none"),
    ("level=DEBUG 大写", {"loglevel": "DEBUG"}, "none"),
    ("level=bogus", {"loglevel": "bogus"}, "none"),
    ("access=none", {"loglevel": "info", "access": "none"}, "none"),
    ("access=文件", {"loglevel": "info", "access": "$ACC"}, "ok"),
    ("access=空串", {"loglevel": "info", "access": ""}, "none"),
    ("error=none", {"loglevel": "info", "error": "none"}, "none"),
    ("error=文件", {"loglevel": "debug", "error": "$ERR"}, "none"),
    ("error=空串", {"loglevel": "info", "error": ""}, "none"),
    ("access+error 文件", {"loglevel": "debug", "access": "$ACC", "error": "$ERR"}, "ok"),
    ("dnsLog=true", {"loglevel": "debug", "dnslog": True}, "none"),
    ("maskAddress=half", {"loglevel": "info", "access": "$ACC", "maskAddress": "half"}, "ok"),
    ("maskAddress=quarter", {"loglevel": "info", "access": "$ACC", "maskAddress": "quarter"}, "ok"),
    ("maskAddress=full", {"loglevel": "info", "access": "$ACC", "maskAddress": "full"}, "ok"),
    ("maskAddress=/16+/64", {"loglevel": "info", "access": "$ACC", "maskAddress": "/16+/64"}, "ok"),
    ("maskAddress=bogus", {"loglevel": "info", "access": "$ACC", "maskAddress": "bogus"}, "ok"),
    ("拒绝连接：重试日志", {"loglevel": "debug", "error": "$ERR"}, "refused"),
    ("正常请求：access 行", {"loglevel": "debug", "access": "$ACC", "error": "$ERR"}, "ok"),
]


def compare(name, a, b):
    diffs = []
    for key in ("rc", "stdout", "stderr", "errfile", "accfile"):
        if a[key] != b[key]:
            diffs.append((key, a[key], b[key]))
    return diffs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("-k", default=None, help="只跑名字包含该子串的用例")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--official", default=OFFICIAL)
    args = ap.parse_args()

    rxray = os.path.abspath(args.rxray)
    official = os.path.abspath(args.official)
    backend = Backend()
    total = 0
    bad = 0
    for name, logcfg, scenario in CASES:
        if args.k and args.k not in name:
            continue
        total += 1
        port = free_port()
        # 两侧用同一个端口：listen 行除了端口之外也没有别的可变部分。
        off = run_case(official, logcfg, scenario, port, backend)
        rx = run_case(rxray, logcfg, scenario, port, backend)
        diffs = compare(name, off, rx)
        if diffs:
            bad += 1
            print(f"DIFF {name}")
            for key, x, y in diffs:
                print(f"  [{key}] official={x!r}")
                print(f"  [{key}] rxray   ={y!r}")
                if args.verbose and isinstance(x, list) and isinstance(y, list):
                    for i in range(max(len(x), len(y))):
                        lx = x[i] if i < len(x) else "<缺>"
                        ly = y[i] if i < len(y) else "<缺>"
                        if lx != ly:
                            print(f"    #{i} official: {lx}")
                            print(f"    #{i} rxray   : {ly}")
        else:
            print(f"OK   {name}")
    print(f"TOTAL {total - bad}/{total} 一致")
    backend.stop = True
    backend.sock.close()
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
