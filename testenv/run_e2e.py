#!/usr/bin/env python3
"""跑 `testenv/e2e/` 下的独立用例，输出逐条结果与汇总。

这些脚本都自带配置、自己起进程、自己占端口，彼此互不依赖，所以可以串行直跑；
不需要 `testenv/run.sh up` 那套 243 实例的大测试台（那套要多 GB 内存）。

用法：
    python3 testenv/run_e2e.py -j 6           # 六分片并行，全量约 8 分钟（串行约 45 分钟）
    python3 testenv/run_e2e.py                # 串行全跑
    python3 testenv/run_e2e.py --only masque  # 只跑名字里含 masque 的
    python3 testenv/run_e2e.py --list         # 只列会跑的用例

两个环境要求（缺了会看到一堆迷惑失败）：

1. `XRAY_LOCATION_ASSET` 必须指向 `testenv/bin`：`geoip:` / `geosite:` 规则要在
   配置构建期读 `geoip.dat`，默认找可执行文件同级目录。脚本这里统一注入。
2. 代理环境变量必须清掉：容器里常有全局 `http_proxy`，会让脚本内的自环 HTTP
   请求走到外部代理上去。脚本里逐个进程剔除。
"""
import argparse
import glob
import os
import re
import signal
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E2E = os.path.join(ROOT, "testenv", "e2e")
LOG_DIR = os.path.join(ROOT, "testenv", "artifacts", "e2e-logs")
# 并行时的端口隔离：每个分片一条互不重叠的窗口，子进程里的 `bind(..., 0)` 被
# `e2e_site/sitecustomize.py` 改写为「只在本文窗口内探测」。
# 起点 27000 是因为用例里的硬编码端口与 `# E2E_PORTS` 声明都落在 19300–26800。
PORT_WINDOW_BASE = 27000
PORT_WINDOW_SPAN = 350
SITE_DIR = os.path.join(ROOT, "testenv", "e2e_site")

# 非独立用例：有的是被别的脚本 import 的公共模块（dns_outbound / dns_server /
# tls_www），有的是要外部 rig 或命令行参数的探针（fbprobe / fbtest / udp_echo /
# udp_echo_delay / udp_probe / vmess_replay / vmess_tee / ss_udp_reuse /
# xhttp_limits），还有交互式排查工具（bisect_debug / cli_contract）。
SKIP = {
    "bisect_debug.py",
    "cli_contract.py",
    "dns_outbound.py",
    "dns_server.py",
    "tls_www.py",
    "fbprobe.py",
    "fbtest.py",
    "udp_echo.py",
    "udp_echo_delay.py",
    "udp_probe.py",
    "vmess_replay.py",
    "vmess_tee.py",
    "ss_udp_reuse.py",
    "xhttp_limits.py",
}

PROXY_VARS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
)


def cleanup() -> None:
    """串行模式的兜底：全局清掉残留进程。并行模式改用进程组回收，见 run_case。"""
    for proc in ("rxray", "xray"):
        subprocess.run(["pkill", "-x", proc], capture_output=True)
    time.sleep(0.3)


def kill_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


# 用例源码里「看起来就是端口」的硬编码常量：`WEB = 39650`、`API_PORT = 24001` 这类。
PORT_CONST_RE = re.compile(r"^[ \t]*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d{3,5})[ \t]*(?:#.*)?$", re.M)
PORT_RANGE_RE = re.compile(r"(\d{4,5})\s*[-–]\s*(\d{4,5})")
PORT_SINGLE_RE = re.compile(r"(?<![\d-])(\d{4,5})(?![\d-])")
# 源码里还有以**实参**形式出现的端口（`run_case(tmp, "stale", 18533, 15373, ...)`），
# 这类没有常量名可抓，只能按「独立的 5 位数」近似认。白名单排掉常见的非端口数字
# （缓冲区大小、毫秒超时），宁可多认几个：多认只会让并行度略降，漏认会直接撞车。
PORT_ARG_RE = re.compile(r"(?<![\w.-])(\d{5})(?![\w.-])")
PORT_ARG_DENY = {10000, 16384, 20000, 30000, 32768, 40000, 50000, 60000, 65507, 65535, 65536}


def case_ports(name: str) -> set:
    """这条用例会占哪些**固定**端口，用于并行时做互斥。

    用例里大量端口是 `free_port()` 现取的（那条路靠 `e2e_site/sitecustomize.py` 的分片窗口
    隔离），但还有不少是写死的常量：`masque_sockopt.py` 的 `WEB = 39650`、
    `dns_log_e2e.py` 的 `18533/15373`…… 这些撞上就是 `Address already in use`，
    串行复跑又好了，正是那批 `RETRY-PASS` 的来源。
    """
    try:
        with open(os.path.join(E2E, name)) as f:
            src = f.read()
    except OSError:
        return set()
    ports = {
        int(num)
        for _name, num in PORT_CONST_RE.findall(src)
        if 1024 <= int(num) <= 65535
    }
    ports.update(
        int(x)
        for x in PORT_ARG_RE.findall(src)
        if 1024 <= int(x) <= 65535 and int(x) not in PORT_ARG_DENY
    )
    for line in src.splitlines():
        if "E2E_PORTS" not in line:
            continue
        body = line.split("E2E_PORTS:", 1)[1]
        for a, b in PORT_RANGE_RE.findall(body):
            lo, hi = int(a), int(b)
            if 1024 <= lo <= hi <= 65535:
                ports.update(range(lo, hi + 1))
        body = PORT_RANGE_RE.sub(" ", body)
        ports.update(int(x) for x in PORT_SINGLE_RE.findall(body) if 1024 <= int(x) <= 65535)
    return ports


# 用例的固定端口几乎全落在 32768–39999（`ip_local_port_range` 是 32768–60999），
# 也就是说它们和内核自动分配的**客户端源端口**抢同一段：并发一多，监听 bind 就会撞上
# 某个已存在连接的源端口，报 `Address already in use`——串行复跑又好了。这正是那批
# `RETRY-PASS` 的主要来源。做法是在跑之前把这段从临时端口池里**保留**出去。
PORT_RESERVE = "32768-39999"


def port_pool_note() -> str:
    """把内核临时端口池与用例固定端口段的重叠情况说清楚（必要时自己动手保留）。"""
    def read(path: str) -> str:
        try:
            with open(path) as f:
                return f.read().strip()
        except OSError:
            return ""

    rng = read("/proc/sys/net/ipv4/ip_local_port_range").split()
    reserved = read("/proc/sys/net/ipv4/ip_local_reserved_ports")
    lo = int(rng[0]) if rng and rng[0].isdigit() else 0
    hi = int(rng[1]) if len(rng) > 1 and rng[1].isdigit() else 0
    if lo and hi and lo > 32768:
        return f"临时端口池 {lo}-{hi} 与用例固定端口段不重叠，无需处理"
    if PORT_RESERVE in reserved:
        return f"临时端口池 {lo}-{hi}，已保留 {PORT_RESERVE} 给用例固定端口"
    # 没保留就试着保留（CI 里 runner 有 sudo，本地开发机一般没有，失败不致命）
    used = os.system(f'sudo -n sysctl -w net.ipv4.ip_local_reserved_ports="{PORT_RESERVE}" >/dev/null 2>&1')
    if used == 0 and PORT_RESERVE in read("/proc/sys/net/ipv4/ip_local_reserved_ports"):
        return f"临时端口池 {lo}-{hi}，已保留 {PORT_RESERVE} 给用例固定端口"
    return (
        f"警告：临时端口池 {lo}-{hi} 覆盖了用例固定端口段，"
        f"固定端口的用例偶发 `Address already in use`（CI 里由 sysctl 保留 {PORT_RESERVE} 解决）"
    )


def collect() -> list:
    names = []
    for path in glob.glob(os.path.join(E2E, "*.py")):
        name = os.path.basename(path)
        # `_` 开头的是共享模块（`_local_ip.py`、`_ipv6_required.py`），不是用例：
        # 它们没有自己的断言，被收进来只会多跑一条空壳。
        if name.startswith("_"):
            continue
        if name not in SKIP:
            names.append(name)
    return sorted(names)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--only",
        default="",
        help="只跑文件名含该子串的用例；逗号分隔可给多个子串（任一命中即跑）",
    )
    ap.add_argument("--list", action="store_true", help="只列用例不执行")
    ap.add_argument("--timeout", type=int, default=150, help="单条用例超时（秒）")
    ap.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=1,
        help="并行分片数（默认 1 = 串行；各用例已按 E2E_PORTS 预留独立端口段，可安全并行）",
    )
    ap.add_argument(
        "--no-retry-serial",
        action="store_false",
        dest="retry_serial",
        help="并行阶段失败的用例不再串行复跑（默认会复跑，用于区分端口撞车与真失败）",
    )
    args = ap.parse_args()

    names = collect()
    if args.only:
        subs = [x.strip() for x in args.only.split(",") if x.strip()]
        names = [n for n in names if any(sub in n for sub in subs)]
    if args.list:
        print("\n".join(names))
        return 0

    print(port_pool_note())
    os.makedirs(LOG_DIR, exist_ok=True)
    env = dict(os.environ)
    for k in PROXY_VARS:
        env.pop(k, None)
    env["XRAY_LOCATION_ASSET"] = os.path.join(ROOT, "testenv", "bin")
    # `sitecustomize.py` 会读 E2E_PORT_BASE/E2E_PORT_SPAN 接管 `bind(..., 0)`。
    env["PYTHONPATH"] = (
        SITE_DIR + os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else SITE_DIR
    )

    passed = []
    failed = {}
    lock = threading.Lock()
    t_all = time.time()

    def run_case(name: str, slot: int = 0, suffix: str = "") -> tuple:
        # 每条用例放进独立进程组：结束时整组回收，既不误杀别的分片，
        # 也不必再做全局 pkill（否则并行时会把邻居的进程一起清掉）。
        # `slot` 决定这条用例能用哪一段端口（见 PORT_WINDOW_BASE 的说明）。
        t = time.time()
        case_env = dict(env)
        case_env["E2E_PORT_BASE"] = str(PORT_WINDOW_BASE + slot * PORT_WINDOW_SPAN)
        case_env["E2E_PORT_SPAN"] = str(PORT_WINDOW_SPAN)
        proc = subprocess.Popen(
            [sys.executable, "-u", os.path.join(E2E, name)],
            cwd=ROOT,
            env=case_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        try:
            body, _ = proc.communicate(timeout=args.timeout)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            kill_group(proc.pid)
            body, _ = proc.communicate()
            rc = "timeout"
        finally:
            kill_group(proc.pid)
        dt = time.time() - t
        with open(os.path.join(LOG_DIR, name + suffix + ".log"), "w") as f:
            f.write(body or "")
        return rc, dt

    def record(name: str, rc, dt: float) -> None:
        with lock:
            if rc == 0:
                passed.append(name)
                print(f"PASS  {name}  {dt:.1f}s", flush=True)
            else:
                failed[name] = rc
                print(f"FAIL  {name}  rc={rc}  {dt:.1f}s", flush=True)

    if args.jobs <= 1:
        for name in names:
            cleanup()
            record(name, *run_case(name, 0))
    else:
        queue = list(names)
        idx = 0
        idx_lock = threading.Lock()
        # 固定端口互斥：端口集合有交集的用例不同时跑（谁先抢到谁跑，其余等它结束）。
        case_fixed = {n: case_ports(n) for n in queue}
        busy: dict = {}
        busy_cond = threading.Condition()

        def hold(name: str) -> None:
            ports = case_fixed[name]
            with busy_cond:
                while any(ports & held for held in busy.values()):
                    busy_cond.wait()
                busy[name] = ports

        def release(name: str) -> None:
            with busy_cond:
                busy.pop(name, None)
                busy_cond.notify_all()

        def worker(slot: int) -> None:
            nonlocal idx
            while True:
                with idx_lock:
                    if idx >= len(queue):
                        return
                    name = queue[idx]
                    idx += 1
                hold(name)
                try:
                    record(name, *run_case(name, slot))
                finally:
                    release(name)

        threads = [
            threading.Thread(target=worker, args=(i,))
            for i in range(min(args.jobs, len(queue)))
        ]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        # 端口已经按分片窗口隔离（见 e2e_site/sitecustomize.py），但用例自身的时间抖动
        # 仍可能造出偶发失败，失败的按序串行复跑一遍区分真假。
        if args.retry_serial and failed:
            print(f"\n并行阶段失败 {len(failed)} 条，串行复跑确认…", flush=True)
            for name in list(failed):
                cleanup()
                # 复跑的日志单独存 `.retry.log`，否则并行阶段那次真实失败的输出会被覆盖。
                rc, dt = run_case(name, 0, ".retry")
                if rc == 0:
                    del failed[name]
                    passed.append(name)
                    print(f"RETRY-PASS  {name}  {dt:.1f}s（并行时端口撞车）", flush=True)
                else:
                    failed[name] = rc
                    print(f"RETRY-FAIL  {name}  rc={rc}  {dt:.1f}s", flush=True)

    total = time.time() - t_all
    print()
    print(f"{len(passed)} passed / {len(failed)} failed / {len(names)} total, {total:.0f}s")
    if failed:
        print("失败用例：" + ", ".join(f"{k}(rc={v})" for k, v in failed.items()))
        print(f"日志在 {LOG_DIR}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())