#!/usr/bin/env python3
"""routing 规则 `process` / `localOS`（26.12.22 新增维度）。

官方 `infra/conf/router.go` 的 `RawFieldRule` 认两个字段：

- `process`（`StringList`）：`app/router/condition.go` 的 `ProcessNameMatcher`
  按「源地址:源端口」反查本机进程（Linux 走 netlink SOCK_DIAG，其它平台走各自的
  系统调用），元素分成四类：
    * `"self/"` → 命中 xray 自身进程（按 pid 判）；
    * `"xray/"` → 换成自身可执行文件路径，再按「含 `/`」归绝对路径；
    * 以 `/` 结尾 → 文件夹前缀；
    * 含 `/` → 绝对路径精确匹配；
    * 其余 → 进程名精确匹配（`".exe"` 后缀被去掉）。
- `localOS`（`StringList`）：`LocalOSMatcher` 在**构建期**比较 `runtime.GOOS`
  （大小写不敏感）。命中任何一项 → 条件恒真；一项都不命中 → 整条规则永不命中，
  但官方仍把它算作「有效字段」（不报 `this rule has no effective fields`）。

本仓 26.12.22 之前这两个字段完全没建模：配置只要写了它们就报
`this rule has no effective fields`。这里补上建模 + 运行期匹配（`process` 复用已有
`src/net/find_process.rs` 的 `/proc` 查法，语义与官方 netlink 版本一致）。

用例把客户端换成 python 自己，所以「命中」用 `sys.executable` 的绝对路径、
它的文件夹前缀、以及 basename 三种写法表达，不依赖具体进程名。若当前环境看不到
`/proc/<pid>/fd`（查不到进程），两端都会不命中 —— 这种机型差异打 `SKIP [E]`
（只 warning，不判红），但仍要求「两端结论一致」。

# E2E_PORTS: 12689-12690
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

SOCKS = 12689
TCP_ECHO = 12690

EXE = os.path.realpath(sys.executable)  # `/proc/<pid>/exe` 是解析软链后的真实路径
EXE_DIR = os.path.dirname(EXE) + "/"
EXE_NAME = os.path.basename(EXE)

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


def go_os():
    """`runtime.GOOS`：macOS 是 `darwin`，不是 `macos`。"""
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("win"):
        return "windows"
    return "linux"


def tcp_echo(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(b"echo:" + d)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return s


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def cfg(rules):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": SOCKS, "protocol": "socks",
                      "settings": {"auth": "noauth"}}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {"rules": rules},
    }


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def killall():
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(6)
        except subprocess.TimeoutExpired:
            p.kill()
    procs.clear()


def tcp_trial():
    s = socket.create_connection(("127.0.0.1", SOCKS), timeout=8)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks noauth failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", TCP_ECHO))
    rep = s.recv(10)
    data = b""
    try:
        s.sendall(b"ping")
        s.settimeout(6)
        data = s.recv(64)
    except OSError:
        data = b""
    finally:
        s.close()
    # block 出站不回数据（连接直接被关）；freedom 会打回 `echo:ping`。
    return not data.startswith(b"echo:")


def run_case(bin_path, rules):
    p = subprocess.Popen([bin_path, "run", "-c", write_cfg(cfg(rules))],
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    try:
        if not wait_port(SOCKS):
            return None
        time.sleep(0.3)
        return tcp_trial()
    finally:
        killall()
        time.sleep(0.2)


def normalize(text):
    out = []
    for line in text.splitlines():
        if line.startswith("Xray 26.12.22 ("):
            continue
        if line.startswith("A unified platform for anti-censorship."):
            continue
        # blackhole 的废弃提示走官方异步 logger，快速失败路径上官方时常丢掉这一行
        # （本仓确定性打出）。不算行为差异，比对时去掉。
        if 'This feature "blackhole" outbound is deprecated' in line:
            continue
        line = re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ", "", line)
        line = re.sub(r"/tmp/tmp[0-9A-Za-z_.]+\.json", "<cfg>", line)
        out.append(line)
    return "\n".join(out).strip()


def build_error(bin_path, rules):
    path = write_cfg(cfg(rules))
    p = subprocess.run([bin_path, "run", "-test", "-c", path],
                       env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                       capture_output=True, text=True, timeout=30)
    # 整段输出：`unknown format of a string list` 是多行（首个元素另起一行），
    # 只看最后一行会只剩 `]`。banner（版本行）与时间戳、临时文件名两端必然不同，
    # 归一化后再比。
    return p.returncode, normalize(p.stdout + p.stderr)


# (名字, 规则, 期望命中 block)
CASES = [
    ("proc-abs-self", [{"process": [EXE], "outboundTag": "block"}], True),
    ("proc-abs-other", [{"process": ["/nonexistent/zzz-proc"], "outboundTag": "block"}], False),
    ("proc-folder-self", [{"process": [EXE_DIR], "outboundTag": "block"}], True),
    ("proc-folder-other", [{"process": ["/nonexistent/"], "outboundTag": "block"}], False),
    ("proc-name-self", [{"process": [EXE_NAME], "outboundTag": "block"}], True),
    # 客户端不是 xray 自己 → `self/` 不命中。
    ("proc-self-marker", [{"process": ["self/"], "outboundTag": "block"}], False),
    ("proc-mixed-list", [{"process": ["nosuch-proc", EXE], "outboundTag": "block"}], True),
    ("localos-hit", [{"localOS": [go_os().upper()], "outboundTag": "block"}], True),
    ("localos-miss", [{"localOS": ["no-such-os"], "outboundTag": "block"}], False),
    ("localos-and-process", [{"localOS": [go_os()], "process": [EXE],
                              "outboundTag": "block"}], True),
    ("localos-hit-process-miss", [{"localOS": [go_os()], "process": ["nosuch-proc"],
                                   "outboundTag": "block"}], False),
]

# (名字, 规则, 期望错误片段)
REJECTS = [
    ("localos-empty", [{"localOS": [], "outboundTag": "direct"}],
     "this rule has no effective fields"),
    ("process-empty", [{"process": [], "outboundTag": "direct"}],
     "this rule has no effective fields"),
    ("localos-bad-type", [{"localOS": [123], "outboundTag": "direct"}],
     "infra/conf: unknown format of a string list: ["),
    ("process-bad-type", [{"process": [{"a": 1}], "outboundTag": "direct"}],
     "infra/conf: unknown format of a string list: "),
]


def main():
    echo = tcp_echo(TCP_ECHO)
    try:
        print(f"== rxray: {RXRAY}")
        print(f"== 进程：{EXE}（name={EXE_NAME}）")
        for name, rules, expect_hit in CASES:
            print(f"== {name} ==")
            got = {}
            for bin_path, tag in ((RXRAY, "rxray"), (OFFICIAL, "official")):
                if tag == "official" and not os.path.exists(OFFICIAL):
                    continue
                hit = run_case(bin_path, rules)
                got[tag] = hit
                if hit is None:
                    check(f"[{name}] {tag} socks 起监听", False)
                    continue
                check(f"[{name}] {tag} {'命中 block' if expect_hit else '走 direct'}",
                      hit == expect_hit, f"实际 hit={hit}")
            if len(got) == 2:
                check(f"[{name}] 两端一致", got["rxray"] == got["official"], str(got))
                if got["rxray"] != expect_hit and got["official"] != expect_hit and expect_hit:
                    # 查不到进程（容器看不到 /proc/<pid>/fd）时两端都不命中：环境限制。
                    print(f"SKIP [E] {name}: 当前环境查不到进程，两端均未命中")
        for name, rules, expect in REJECTS:
            print(f"== {name} ==")
            outs = {}
            for bin_path, tag in ((RXRAY, "rxray"), (OFFICIAL, "official")):
                if tag == "official" and not os.path.exists(OFFICIAL):
                    continue
                rc, line = build_error(bin_path, rules)
                outs[tag] = (rc, line)
                check(f"[{name}] {tag} 报错", expect in line, line[-300:])
            if len(outs) == 2:
                check(f"[{name}] 两端逐字一致", outs["rxray"] == outs["official"], str(outs))
    finally:
        killall()
        try:
            echo.close()
        except OSError:
            pass
    print(f"\nRESULT ok={ok} fail={fail}")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
