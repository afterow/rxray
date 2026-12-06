#!/usr/bin/env python3
"""跑 `testenv/e2e/` 下的独立用例，输出逐条结果与汇总。

这些脚本都自带配置、自己起进程、自己占端口，彼此互不依赖，所以可以串行直跑；
不需要 `testenv/run.sh up` 那套 243 实例的大测试台（那套要多 GB 内存）。

用法：
    python3 testenv/run_e2e.py -j 6           # 六分片并行，全量约 9 分钟（串行约 55 分钟）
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
import signal
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E2E = os.path.join(ROOT, "testenv", "e2e")
LOG_DIR = os.path.join(ROOT, "testenv", "artifacts", "e2e-logs")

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
    ap.add_argument("--only", default="", help="只跑文件名含该子串的用例")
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
        names = [n for n in names if args.only in n]
    if args.list:
        print("\n".join(names))
        return 0

    os.makedirs(LOG_DIR, exist_ok=True)
    env = dict(os.environ)
    for k in PROXY_VARS:
        env.pop(k, None)
    env["XRAY_LOCATION_ASSET"] = os.path.join(ROOT, "testenv", "bin")

    passed = []
    failed = {}
    lock = threading.Lock()
    t_all = time.time()

    def run_case(name: str) -> tuple:
        # 每条用例放进独立进程组：结束时整组回收，既不误杀别的分片，
        # 也不必再做全局 pkill（否则并行时会把邻居的进程一起清掉）。
        t = time.time()
        proc = subprocess.Popen(
            [sys.executable, "-u", os.path.join(E2E, name)],
            cwd=ROOT,
            env=env,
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
        with open(os.path.join(LOG_DIR, name + ".log"), "w") as f:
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
            record(name, *run_case(name))
    else:
        queue = list(names)
        idx = 0
        idx_lock = threading.Lock()

        def worker() -> None:
            nonlocal idx
            while True:
                with idx_lock:
                    if idx >= len(queue):
                        return
                    name = queue[idx]
                    idx += 1
                record(name, *run_case(name))

        threads = [threading.Thread(target=worker) for _ in range(min(args.jobs, len(queue)))]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        # 只有 48 条用例声明了 E2E_PORTS，其余靠临时端口；并行时偶发端口撞车。
        # 失败的按序串行复跑一遍：真失败会再挂，撞车的会转绿。
        if args.retry_serial and failed:
            print(f"\n并行阶段失败 {len(failed)} 条，串行复跑确认…", flush=True)
            for name in list(failed):
                cleanup()
                rc, dt = run_case(name)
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