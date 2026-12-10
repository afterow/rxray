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
import json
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
# 上次 CI 各用例的耗时（秒），只用于并行时的调度顺序。
TIMINGS = os.path.join(ROOT, "testenv", "e2e_timings.json")
# 并行时的端口隔离：每个分片一条互不重叠的窗口，子进程里的 `bind(..., 0)` 被
# `e2e_site/sitecustomize.py` 改写为「只在本文窗口内探测」。
# 起点 27000 是因为用例里的硬编码端口与 `# E2E_PORTS` 声明都落在 19300–26800。
#
# 窗口的**上界**不能只看 65535：出站连接会从 `ip_local_port_range`（默认 32768–60999）
# 取源端口，窗口一旦探进这个区间，用例监听时就会随机撞 `Address already in use` ——
# 并行阶段 FAIL、串行复跑又 PASS。24 路 × 350 时最高摸到 35400，正好踩进去，于是
# CI 上偶尔冒出两条 RETRY-PASS。所以每片的宽度按「窗口整体止于临时端口池之前」现算。
PORT_WINDOW_BASE = 27000
PORT_WINDOW_SPAN = 200
SITE_DIR = os.path.join(ROOT, "testenv", "e2e_site")


def ephemeral_port_start() -> int:
    """临时端口池的下界（`/proc/sys/net/ipv4/ip_local_port_range` 第一个数）。"""
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
            return int(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def slot_span(jobs: int) -> int:
    """每片窗口宽度：既不超过 `PORT_WINDOW_SPAN`，也不让最后一片越进临时端口池。"""
    room = ephemeral_port_start() - PORT_WINDOW_BASE
    return max(32, min(PORT_WINDOW_SPAN, room // max(1, jobs)))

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


# 允许静默 SKIP 的文案前缀。其余一律视为「覆盖少了一块」，在 CI 上直接红。
#
# 背景：`xhttp_seq_stress_e2e.py` 把官方二进制路径写死成 `/home/user/rxray/...`，
# runner 上必然走 `SKIP 官方二进制不存在`，用例整体仍 PASS —— 报告里看不出来，
# 实际只验证了一半。所以把「SKIP」当成一种覆盖缺口来审计：白名单是已经查清、
# 且在当前环境确实验不了的那几条（都是内核/权限层面的），其余新增或意外的 SKIP
# 会让 CI 失败。
SKIP_ALLOWED = (
    # dokodemo UDP followRedirect：内核在 REDIRECT 后不回填原始目的辅助数据
    "SKIP: udp 原始目的辅助数据拿不到",
    "SKIP: udp6 原始目的辅助数据拿不到",
    # 本机开发环境缺能力（CI runner 上不会出现）
    "SKIP: 没有免密 sudo",
    "SKIP: iptables nat 表不可用",
    "SKIP: ip6tables nat 表不可用",
)


def audit_skips(names: list) -> tuple[list, list]:
    """收集本次运行日志里的 SKIP 行。

    返回 `(覆盖缺口, 环境跳过)`：前者是 `SKIP:` 里没进白名单的，判失败；后者是
    `SKIP [E]`（`E` = Environment，这台机器缺能力，例如 runner 的 ICMP 自环不通、
    拿不到提权），只打成 warning 让人看见，不判红 —— 否则 runner 的能力抖动会把一次
    全绿的 e2e 变成 failure（`48468191506` 就是这么红的：278 passed 但退出码 1）。
    """
    hits = []
    env_skips = []
    for name in names:
        for suffix in (".log", ".retry.log"):
            path = os.path.join(LOG_DIR, name + suffix)
            if not os.path.exists(path):
                continue
            with open(path, errors="replace") as f:
                for line in f:
                    s = line.strip()
                    if not s.startswith("SKIP"):
                        continue
                    if s.startswith("SKIP [E]"):
                        env_skips.append((name, s[:200]))
                        continue
                    if s.startswith(SKIP_ALLOWED):
                        continue
                    hits.append((name, s[:200]))
    return hits, env_skips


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
        "--min-cases",
        type=int,
        default=0,
        help="用例数下限：低于它直接失败。防的是 collect 被改坏（glob 失效、共享模块误判）"
        "导致只跑几条、报告照样全绿",
    )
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
    # 最长优先（LPT）：并行时先派慢用例，分片才不会被三条 80 秒的用例拖住尾巴。
    # 没有记录的用例按名字排在后面。耗时表是从 CI 日志里抓的，过期了也只是调度差一点。
    try:
        with open(TIMINGS) as f:
            timings = json.load(f)
    except (OSError, ValueError):
        timings = {}
    names.sort(key=lambda n: (-timings.get(n, 0.0), n))
    if args.only:
        subs = [x.strip() for x in args.only.split(",") if x.strip()]
        names = [n for n in names if any(sub in n for sub in subs)]
    if args.list:
        print("\n".join(names))
        return 0
    # `--only` 是单条调试用的，不参与下限检查；全量跑低于基线说明用例被「吃掉」了。
    if args.min_cases and not args.only and len(names) < args.min_cases:
        print(f"用例数 {len(names)} 少于基线 {args.min_cases}：collect 可能坏了（被误当共享模块、"
              f"或文件名改了），拒绝在没有全量覆盖的情况下报绿")
        return 1

    os.makedirs(LOG_DIR, exist_ok=True)
    env = dict(os.environ)
    for k in PROXY_VARS:
        env.pop(k, None)
    env["XRAY_LOCATION_ASSET"] = os.path.join(ROOT, "testenv", "bin")
    # 用例里凡是对「日志行数 / 时序」敏感的断言，都要能在失败时说明当时是几路并行。
    env["E2E_JOBS"] = str(args.jobs)
    # `sitecustomize.py` 会读 E2E_PORT_BASE/E2E_PORT_SPAN 接管 `bind(..., 0)`。
    env["PYTHONPATH"] = (
        SITE_DIR + os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else SITE_DIR
    )

    span = slot_span(args.jobs)
    if args.jobs > 1:
        top = PORT_WINDOW_BASE + args.jobs * span
        print(
            f"端口窗口：每片 {span} 个，{args.jobs} 片共 {PORT_WINDOW_BASE}–{top}"
            f"（临时端口池起点 {ephemeral_port_start()}）",
            flush=True,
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
        case_env["E2E_PORT_BASE"] = str(PORT_WINDOW_BASE + slot * span)
        case_env["E2E_PORT_SPAN"] = str(span)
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
                    # 把并行那次失败的最后一行带上：只写「端口撞车」是猜的，
                    # 真原因是 `Address already in use` 还是别的，得看它自己说了什么。
                    why = ""
                    prev = os.path.join(LOG_DIR, name + ".log")
                    if os.path.exists(prev):
                        with open(prev, errors="replace") as f:
                            lines = [ln.strip() for ln in f if ln.strip()]
                        if lines:
                            why = lines[-1][:160]
                    print(f"RETRY-PASS  {name}  {dt:.1f}s（并行那次：{why or '无输出'}）", flush=True)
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

    # 全绿之后再查一遍「有没有用例其实没跑全」。
    skips, env_skips = audit_skips(names)
    for name, s in env_skips:
        print(f"::warning::环境跳过 {name}: {s}" if os.environ.get("CI") else f"环境跳过 {name}: {s}")
    if skips:
        print(f"\n有 {len(skips)} 条不在白名单内的 SKIP（覆盖缺口）：")
        for n, s in skips:
            print(f"  {n}: {s}")
        if os.environ.get("CI"):
            print("CI 下视为失败：要么让它真跑，要么把原因写进 SKIP_ALLOWED。")
            return 1
        print("（本地环境不判失败；CI 上会红）")
    return 0


if __name__ == "__main__":
    sys.exit(main())