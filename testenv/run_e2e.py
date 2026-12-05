#!/usr/bin/env python3
"""串行跑 `testenv/e2e/` 下的独立用例，输出逐条结果与汇总。

这些脚本都自带配置、自己起进程、自己占端口，彼此互不依赖，所以可以串行直跑；
不需要 `testenv/run.sh up` 那套 243 实例的大测试台（那套要多 GB 内存）。

用法：
    python3 testenv/run_e2e.py                # 全跑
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
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E2E = os.path.join(ROOT, "testenv", "e2e")
LOG_DIR = os.path.join(ROOT, "testenv", "artifacts", "e2e-logs")

# 非独立用例：有的是被别的脚本 import 的公共模块（dns_outbound / dns_server /
# tls_www），有的是要外部 rig 或命令行参数的探针（fbprobe / fbtest / udp_echo /
# udp_echo_delay / udp_probe / vmess_replay / vmess_tee / ss_udp_reuse /
# xhttp_limits），还有交互式排查工具（bisect / cli_contract）。
SKIP = {
    "bisect.py",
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
    for proc in ("rxray", "xray"):
        subprocess.run(["pkill", "-x", proc], capture_output=True)
    time.sleep(0.3)


def collect() -> list:
    names = []
    for path in glob.glob(os.path.join(E2E, "*.py")):
        name = os.path.basename(path)
        if name not in SKIP:
            names.append(name)
    return sorted(names)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="只跑文件名含该子串的用例")
    ap.add_argument("--list", action="store_true", help="只列用例不执行")
    ap.add_argument("--timeout", type=int, default=150, help="单条用例超时（秒）")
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
    failed = []
    t_all = time.time()
    for name in names:
        # 上一条用例可能留下没退干净的进程，占着固定端口会让下一条「监听失败」。
        cleanup()
        t = time.time()
        try:
            r = subprocess.run(
                [sys.executable, "-u", os.path.join(E2E, name)],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=args.timeout,
            )
            rc = r.returncode
            body = (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired as e:
            rc = "timeout"
            body = e.stdout or ""
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
        dt = time.time() - t
        with open(os.path.join(LOG_DIR, name + ".log"), "w") as f:
            f.write(body)
        if rc == 0:
            passed.append(name)
            print(f"PASS  {name}  {dt:.1f}s", flush=True)
        else:
            failed.append(name)
            print(f"FAIL  {name}  rc={rc}  {dt:.1f}s", flush=True)

    total = time.time() - t_all
    print()
    print(f"{len(passed)} passed / {len(failed)} failed / {len(names)} total, {total:.0f}s")
    if failed:
        print("失败用例：" + ", ".join(failed))
        print(f"日志在 {LOG_DIR}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())