#!/usr/bin/env python3
"""rxray 与官方 xray 内存占用对比（本机回环，不进 CI，手动优化时跑）。

为什么需要这个脚本：
- throughput_bench.py 只量吞吐/延迟，不量内存；用户目标是「性能和内存占用和 Go 差不多」。
- 本脚本用同一套 socks→freedom 配置、同一个本地 HTTP 文件源，分别启动
  target/release/rxray 与 testenv/bin/xray（官方 26.11.9），采集：
    1. 二进制体积（MB）；
    2. 启动到 socks 端口可连的耗时（ms）；
    3. 空闲 RSS：端口监听稳定后采样中位（MB）；
    4. 负载峰值 RSS：N 路并发 curl 下载期间轮询 /proc/<pid>/status 的 VmRSS，
       同时读内核记录的 VmHWM（进程生命周期最高驻留，MB）；
    5. 负载结束 1.5s 后的回落 RSS（MB）。
- `--chain` 时额外起 vmess 服务端，client+server 两个进程的 RSS 求和，
  对应加密链场景（AES-GCM 缓冲与每连接状态）。

口径限制：
- 回环负载下代理转发很快，峰值主要反映「并发连接缓冲 + 运行时基线」，
  不能外推到长肥管道/公网；但两边同机同负载，相对差异可用于回归判断。
- Go 运行时倾向保留已分配堆（scavenge 慢），回落 RSS 偏高不代表泄漏；
  重点看 idle 基线与 VmHWM 峰值的横向对比。

用法：
  python3 testenv/tools/mem_bench.py                 # rxray vs 官方，socks 明文链
  python3 testenv/tools/mem_bench.py --chain         # vmess 加密链（client+server 合计）
  python3 testenv/tools/mem_bench.py --concurrency 32 --size-mb 16 --rounds 3
"""

import argparse
import asyncio
import importlib.util
import os
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
# 复用 throughput_bench.py 的配置/HTTP 服务/端口工具，避免两份实现漂移。
_spec = importlib.util.spec_from_file_location(
    "throughput_bench", os.path.join(HERE, "throughput_bench.py"))
tb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tb)

RXRAY = os.path.join(HERE, "..", "..", "target", "release", "rxray")
OFFICIAL = os.path.join(HERE, "..", "bin", "xray")


def read_status(pid: int, key: str) -> int | None:
    """读 /proc/<pid>/status 中指定字段，返回 kB；进程退出返回 None。"""
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith(key + ":"):
                    return int(line.split()[1])
    except FileNotFoundError:
        return None
    return None


def sample_idle(pid: int, samples: int = 10, interval: float = 0.1) -> float:
    vals = []
    for _ in range(samples):
        rss = read_status(pid, "VmRSS")
        if rss is not None:
            vals.append(rss / 1024.0)
        time.sleep(interval)
    return statistics.median(vals) if vals else float("nan")


def run_load(socks_port: int, http_port: int, size_mb: int, concurrency: int,
             duration_hint: float = 30.0) -> None:
    """concurrency 路并发 curl 下载，全部完成才返回。"""
    url = f"http://127.0.0.1:{http_port}/big.bin"

    def one(_idx: int) -> None:
        subprocess.run(
            ["curl", "-sS", "-x", f"socks5h://127.0.0.1:{socks_port}",
             "-o", "/dev/null", "-w", "%{http_code}", url],
            capture_output=True, text=True, timeout=120, check=True,
        )

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        list(pool.map(one, range(concurrency)))


async def _async_wave(socks_port: int, http_port: int, concurrency: int):
    """进程内 asyncio SOCKS5 客户端并发一波（无 curl 子进程开销）。

    返回每个协程的 (耗时ms, 字节数, 错误) 元组列表，由调用方检查错误。
    """
    return await asyncio.gather(*[
        tb._async_download_one(socks_port, http_port, "/conc.bin")
        for _ in range(concurrency)
    ])


def run_async_load(socks_port: int, http_port: int, concurrency: int) -> None:
    try:
        results = asyncio.run(asyncio.wait_for(
            _async_wave(socks_port, http_port, concurrency), timeout=90))
    except asyncio.TimeoutError:
        raise RuntimeError("asyncio 并发负载 90s 超时（目标可能被 finalRule 黑洞或代理卡死）")
    errors = [r[2] for r in results if r[2] is not None]
    if errors:
        raise RuntimeError(f"asyncio 并发负载 {len(errors)}/{concurrency} 个请求失败，"
                           f"样例: {errors[0]}")


def monitor_peak(pids: list[int], stop: threading.Event, peak: list[float]) -> None:
    """20ms 轮询所有进程 RSS 之和，记录峰值（MB）。"""
    while not stop.is_set():
        total = 0.0
        alive = False
        for pid in pids:
            rss = read_status(pid, "VmRSS")
            if rss is not None:
                alive = True
                total += rss / 1024.0
        if alive:
            peak[0] = max(peak[0], total)
        time.sleep(0.02)


def measure_one(label: str, binary: str, d: str, http_port: int,
                size_mb: int, concurrency: int, chain: bool,
                async_n: int = 0) -> dict:
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    bin_mb = os.path.getsize(binary) / (1024 * 1024)

    socks_port = tb.free_port(29600 if not chain else 29620)
    procs: list[subprocess.Popen] = []
    logfs = []
    t0 = time.monotonic()
    try:
        if chain:
            vmess_port = tb.free_port(29610)
            srv_cfg = os.path.join(d, f"mem-chain-srv-{label}.json")
            cli_cfg = os.path.join(d, f"mem-chain-cli-{label}.json")
            tb.write_chain_server_config(srv_cfg, vmess_port)
            tb.write_chain_client_config(cli_cfg, socks_port, vmess_port)
            srv_log = open(os.path.join(d, f"mem-chain-srv-{label}.log"), "wb")
            cli_log = open(os.path.join(d, f"mem-chain-cli-{label}.log"), "wb")
            logfs += [srv_log, cli_log]
            srv = subprocess.Popen([binary, "run", "-c", srv_cfg],
                                   stdout=srv_log, stderr=subprocess.STDOUT)
            cli = subprocess.Popen([binary, "run", "-c", cli_cfg],
                                   stdout=cli_log, stderr=subprocess.STDOUT)
            procs = [srv, cli]
            # 服务端先起，再等客户端 socks 端口。
            if not tb.wait_tcp_listen(vmess_port, timeout=20.0):
                raise RuntimeError(f"{label} vmess 服务端未监听，见 {srv_log.name}")
        else:
            cfg = os.path.join(d, f"mem-cfg-{label}.json")
            tb.write_proxy_config(cfg, socks_port)
            logf = open(os.path.join(d, f"mem-proxy-{label}.log"), "wb")
            logfs.append(logf)
            cli = subprocess.Popen([binary, "run", "-c", cfg],
                                    stdout=logf, stderr=subprocess.STDOUT)
            procs = [cli]

        if not tb.wait_tcp_listen(socks_port, timeout=20.0):
            raise RuntimeError(f"{label} socks 端口未监听，见 {logfs[-1].name}")
        start_ms = (time.monotonic() - t0) * 1000.0

        # 预热一轮，避免把首个连接的运行时初始化算进空闲基线。
        if async_n > 0:
            run_async_load(socks_port, http_port, 1)
        else:
            run_load(socks_port, http_port, size_mb, min(4, concurrency))
        time.sleep(0.5)

        idle = sum(sample_idle(p.pid) for p in procs)

        peak = [0.0]
        stop = threading.Event()
        mon = threading.Thread(target=monitor_peak, args=([p.pid for p in procs], stop, peak))
        mon.start()
        try:
            if async_n > 0:
                run_async_load(socks_port, http_port, async_n)
            else:
                run_load(socks_port, http_port, size_mb, concurrency)
        finally:
            stop.set()
            mon.join(timeout=2)

        # VmHWM 是内核记录的进程生命周期峰值（kB），比轮询更准。
        hwm = 0.0
        for p in procs:
            v = read_status(p.pid, "VmHWM")
            if v is not None:
                hwm += v / 1024.0

        time.sleep(1.5)
        settled = sum(sample_idle(p.pid, samples=5, interval=0.1) for p in procs)

        return {
            "label": label,
            "bin_mb": bin_mb,
            "start_ms": start_ms,
            "idle_mb": idle,
            "peak_poll_mb": peak[0],
            "peak_hwm_mb": hwm,
            "settled_mb": settled,
        }
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
        for lf in logfs:
            lf.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--concurrency", type=int, default=16)
    ap.add_argument("--size-mb", type=int, default=16)
    ap.add_argument("--rounds", type=int, default=1, help="每个实现重复轮数（峰值取最大）")
    ap.add_argument("--chain", action="store_true", help="vmess 加密链（client+server 合计）")
    ap.add_argument("--async", dest="async_n", type=int, default=0,
                    help="进程内 asyncio 并发数（>0 时替代 curl，量高并发连接峰值）")
    ap.add_argument("--rxray-binary", default=RXRAY)
    ap.add_argument("--official-binary", default=OFFICIAL)
    args = ap.parse_args()

    d = tempfile.mkdtemp(prefix="rxray-mem-bench-")
    tb.make_files(d, args.size_mb)
    if args.async_n > 0:
        with open(os.path.join(d, "conc.bin"), "wb") as f:
            f.truncate(args.size_mb * 1024 * 1024)
    http_port = tb.free_port(29500)
    httpd = tb.start_http_server(d, http_port)
    time.sleep(0.5)

    rows = []
    try:
        for label, binary in (("rxray", args.rxray_binary), ("official", args.official_binary)):
            best = None
            for _ in range(args.rounds):
                r = measure_one(label, binary, d, http_port, args.size_mb,
                                args.concurrency, args.chain, args.async_n)
                if "error" in r:
                    best = r
                    break
                if best is None or r["peak_hwm_mb"] > best["peak_hwm_mb"]:
                    best = r
            rows.append(best)
    finally:
        httpd.shutdown()
        httpd.server_close()

    load_desc = (f"asyncio {args.async_n} 路并发" if args.async_n > 0
                 else f"{args.concurrency} 路 curl 并发")
    print(f"\n场景: {'vmess 加密链（client+server 合计）' if args.chain else 'socks→freedom 明文链'}"
          f"，{load_desc} × {args.size_mb}MB，{args.rounds} 轮")
    print(f"{'label':<10}{'二进制MB':>10}{'启动ms':>10}{'空闲MB':>9}"
          f"{'轮询峰值MB':>12}{'VmHWM MB':>10}{'回落MB':>9}")
    for r in rows:
        if r is None:
            continue
        if "error" in r:
            print(f"{r['label']:<10} ERROR: {r['error']}")
            continue
        print(f"{r['label']:<10}{r['bin_mb']:>10.1f}{r['start_ms']:>10.0f}"
              f"{r['idle_mb']:>9.1f}{r['peak_poll_mb']:>12.1f}{r['peak_hwm_mb']:>10.1f}"
              f"{r['settled_mb']:>9.1f}")

    if len(rows) == 2 and all("error" not in r for r in rows):
        rx, go = rows
        print("\n对比（rxray / official）:")
        for key, name in (("idle_mb", "空闲 RSS"), ("peak_hwm_mb", "峰值 VmHWM"),
                          ("settled_mb", "回落 RSS"), ("start_ms", "启动耗时")):
            ratio = rx[key] / go[key] if go[key] else float("nan")
            print(f"  {name:<12} {rx[key]:8.1f} / {go[key]:8.1f}  = {ratio:.2f}x")
    print(f"\n临时目录（含代理日志）: {d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
