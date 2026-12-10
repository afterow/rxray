#!/usr/bin/env python3
"""rxray 数据面吞吐 / 延迟基准（本机回环，不依赖外网）。

为什么要有这个脚本：
- 之前性能优化全靠「感觉」，没有可复现的数字；CI 只跑功能 e2e，不量吞吐。
- 本机 4GB 无 swap，`cargo test --release` 会 OOM，release 编译要用
  `CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256
  CARGO_BUILD_JOBS=1 cargo build --release --jobs 1`。

场景（都是回环，排除外网抖动）：
1. 吞吐：经 socks 入站 + freedom 出站下载一个 64MB 稀疏文件，取多轮中位数 MB/s。
2. 延迟：经代理顺序取 1KB 小文件 N 次，取中位耗时（ms）。
3. `--both`：同一套配置分别跑 rxray 与官方 26.11.9，直接对比。

用法：
  python3 testenv/tools/throughput_bench.py --both --size-mb 64 --rounds 3
  python3 testenv/tools/throughput_bench.py --binary target/release/rxray --label rxray
  python3 testenv/tools/throughput_bench.py --direct            # 不经代理的裸回环基线

注意：本脚本不进 CI（会占编译/运行时间，且回环数字受本机负载影响），只在手动优化时跑。
"""

import argparse
import functools
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
sys.path.insert(0, os.path.join(ROOT, "e2e"))
from _wait import wait_tcp_listen  # noqa: E402

RXRAY = os.path.join(ROOT, "..", "target", "release", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")


def free_port(base: int) -> int:
    """从 base 起找一个没被占的端口（本机回环基准，不需要端口窗口那套机制）。"""
    for p in range(base, base + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError(f"找不到 {base} 附近的空闲端口")


def make_files(d: str, size_mb: int) -> tuple[str, str]:
    big = os.path.join(d, "big.bin")
    # 稀疏文件：截断即可，读出来全是 0，不实际占磁盘，http.server 照样按长度发。
    with open(big, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)
    small = os.path.join(d, "small.bin")
    with open(small, "wb") as f:
        f.write(b"x" * 1024)
    return big, small


def start_http_server(d: str, port: int) -> ThreadingHTTPServer:
    # 必须多线程：`python3 -m http.server` 默认单线程，并发下载时会成为瓶颈，
    # 量出来的是 HTTP 服务而不是代理。
    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self, fmt, *args):  # 不打每个请求的访问日志
            pass

    handler = functools.partial(QuietHandler, directory=d)
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def write_proxy_config(path: str, socks_port: int) -> None:
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [{"protocol": "freedom", "settings": {}}],
    }
    with open(path, "w") as f:
        json.dump(cfg, f)


def curl_download(socks_port: int, http_port: int, rounds: int, size_mb: int) -> list[float]:
    """返回每轮的平均速度（MB/s）。"""
    url = f"http://127.0.0.1:{http_port}/big.bin"
    speeds = []
    for _ in range(rounds):
        out = subprocess.run(
            ["curl", "-sS", "-x", f"socks5h://127.0.0.1:{socks_port}",
             "-o", "/dev/null", "-w", "%{speed_download} %{http_code}", url],
            capture_output=True, text=True, timeout=600,
        )
        if out.returncode != 0:
            raise RuntimeError(f"curl 下载失败: {out.stderr.strip()}")
        speed_bps, code = out.stdout.split()[:2]
        if code != "200":
            raise RuntimeError(f"HTTP {code}")
        speeds.append(float(speed_bps) / (1024 * 1024))
    return speeds


def curl_latency(socks_port: int, http_port: int, n: int) -> list[float]:
    url = f"http://127.0.0.1:{http_port}/small.bin"
    times = []
    for _ in range(n):
        out = subprocess.run(
            ["curl", "-sS", "-x", f"socks5h://127.0.0.1:{socks_port}",
             "-o", "/dev/null", "-w", "%{time_total}", url],
            capture_output=True, text=True, timeout=30,
        )
        if out.returncode != 0:
            raise RuntimeError(f"curl 小请求失败: {out.stderr.strip()}")
        times.append(float(out.stdout.strip()) * 1000)
    return times


def run_one(label: str, binary: str, size_mb: int, rounds: int, latency_n: int,
            http_port: int, socks_port: int, d: str) -> dict:
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    cfg = os.path.join(d, f"cfg-{label}.json")
    write_proxy_config(cfg, socks_port)
    logf = open(os.path.join(d, f"proxy-{label}.log"), "wb")
    p = subprocess.Popen([binary, "run", "-c", cfg], stdout=logf, stderr=subprocess.STDOUT)
    try:
        if not wait_tcp_listen(socks_port, timeout=20.0):
            raise RuntimeError(f"{label} socks 端口未监听，见 {os.path.join(d, f'proxy-{label}.log')}")
        # 预热一轮，避免把进程启动/连接建立算进中位数。
        curl_download(socks_port, http_port, 1, size_mb)
        speeds = curl_download(socks_port, http_port, rounds, size_mb)
        lat = curl_latency(socks_port, http_port, latency_n)
        return {
            "label": label,
            "speed_median_mbps": statistics.median(speeds),
            "speed_min_mbps": min(speeds),
            "speed_max_mbps": max(speeds),
            "latency_median_ms": statistics.median(lat),
            "latency_p95_ms": sorted(lat)[int(len(lat) * 0.95) - 1],
        }
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
        logf.close()


def run_direct(size_mb: int, rounds: int, latency_n: int, http_port: int, d: str) -> dict:
    """不经代理的裸回环基线：curl 直连 http.server。"""
    url = f"http://127.0.0.1:{http_port}/big.bin"
    speeds = []
    for _ in range(rounds):
        out = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "-w", "%{speed_download} %{http_code}", url],
            capture_output=True, text=True, timeout=600,
        )
        speed_bps, code = out.stdout.split()[:2]
        if code != "200":
            raise RuntimeError(f"HTTP {code}")
        speeds.append(float(speed_bps) / (1024 * 1024))
    lat = []
    for _ in range(latency_n):
        out = subprocess.run(
            ["curl", "-sS", "-o", "/dev/null", "-w", "%{time_total}",
             f"http://127.0.0.1:{http_port}/small.bin"],
            capture_output=True, text=True, timeout=30,
        )
        lat.append(float(out.stdout.strip()) * 1000)
    return {
        "label": "direct",
        "speed_median_mbps": statistics.median(speeds),
        "speed_min_mbps": min(speeds),
        "speed_max_mbps": max(speeds),
        "latency_median_ms": statistics.median(lat),
        "latency_p95_ms": sorted(lat)[int(len(lat) * 0.95) - 1],
    }


CHAIN_UUID = "11111111-1111-1111-1111-111111111111"


def write_chain_server_config(path: str, vmess_port: int) -> None:
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "vm-in", "listen": "127.0.0.1", "port": vmess_port,
            "protocol": "vmess",
            "settings": {"clients": [{"id": CHAIN_UUID}]},
        }],
        "outbounds": [{"protocol": "freedom", "settings": {}}],
    }
    with open(path, "w") as f:
        json.dump(cfg, f)


def write_chain_client_config(path: str, socks_port: int, vmess_port: int) -> None:
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {"vnext": [{
                "address": "127.0.0.1", "port": vmess_port,
                "users": [{"id": CHAIN_UUID, "security": "auto", "level": 0}],
            }]},
        }],
    }
    with open(path, "w") as f:
        json.dump(cfg, f)


def run_chain(label: str, binary: str, size_mb: int, rounds: int, latency_n: int,
              http_port: int, vmess_port: int, socks_port: int, d: str) -> dict:
    """vmess 加密链：client(socks→vmess) → server(vmess→freedom) → 本地 http。

    这才是真实代理场景的 CPU 热点（AES-GCM 加解密 + 协议封装），裸 freedom 路径
    已经到内存拷贝上限，量不出差异。
    """
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    srv_cfg = os.path.join(d, f"chain-srv-{label}.json")
    cli_cfg = os.path.join(d, f"chain-cli-{label}.json")
    write_chain_server_config(srv_cfg, vmess_port)
    write_chain_client_config(cli_cfg, socks_port, vmess_port)
    srv_log = open(os.path.join(d, f"chain-srv-{label}.log"), "wb")
    cli_log = open(os.path.join(d, f"chain-cli-{label}.log"), "wb")
    srv = subprocess.Popen([binary, "run", "-c", srv_cfg], stdout=srv_log, stderr=subprocess.STDOUT)
    cli = subprocess.Popen([binary, "run", "-c", cli_cfg], stdout=cli_log, stderr=subprocess.STDOUT)
    try:
        if not wait_tcp_listen(vmess_port, timeout=20.0):
            raise RuntimeError(f"{label} vmess 服务端未监听，见 {srv_log.name}")
        if not wait_tcp_listen(socks_port, timeout=20.0):
            raise RuntimeError(f"{label} socks 客户端未监听，见 {cli_log.name}")
        curl_download(socks_port, http_port, 1, size_mb)  # 预热
        speeds = curl_download(socks_port, http_port, rounds, size_mb)
        lat = curl_latency(socks_port, http_port, latency_n)
        return {
            "label": f"{label}-vmess",
            "speed_median_mbps": statistics.median(speeds),
            "speed_min_mbps": min(speeds),
            "speed_max_mbps": max(speeds),
            "latency_median_ms": statistics.median(lat),
            "latency_p95_ms": sorted(lat)[int(len(lat) * 0.95) - 1],
        }
    finally:
        for p in (cli, srv):
            p.terminate()
        for p in (cli, srv):
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
        srv_log.close()
        cli_log.close()


def run_concurrent(label: str, binary: str, concurrency: int, file_mb: int,
                   http_port: int, socks_port: int, d: str) -> dict:
    """N 条并发 socks 下载，量聚合吞吐与每条请求的延迟分布。

    用来暴露多连接下的锁竞争 / 每连接分配 / 会话表开销——回环单连接吞吐已经到顶，
    这些只有并发才看得出来。每 worker 一个 curl 进程（4GB 机器上 concurrency 别开太大，
    默认 32）。
    """
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    cfg = os.path.join(d, f"cfg-conc-{label}.json")
    write_proxy_config(cfg, socks_port)
    logf = open(os.path.join(d, f"proxy-conc-{label}.log"), "wb")
    p = subprocess.Popen([binary, "run", "-c", cfg], stdout=logf, stderr=subprocess.STDOUT)
    try:
        if not wait_tcp_listen(socks_port, timeout=20.0):
            raise RuntimeError(f"{label} socks 端口未监听，见 {logf.name}")
        url = f"http://127.0.0.1:{http_port}/conc.bin"
        # 预热：先单条下一次，避免把进程启动算进并发窗口。
        subprocess.run(["curl", "-sS", "-x", f"socks5h://127.0.0.1:{socks_port}",
                        "-o", "/dev/null", url], capture_output=True, timeout=120)

        def one(_i: int):
            out = subprocess.run(
                ["curl", "-sS", "-x", f"socks5h://127.0.0.1:{socks_port}",
                 "-o", "/dev/null", "-w", "%{time_total} %{http_code}", url],
                capture_output=True, text=True, timeout=180,
            )
            if out.returncode != 0:
                return None, out.stderr.strip()[-120:]
            parts = out.stdout.split()
            if len(parts) < 2 or parts[1] != "200":
                return None, f"http {parts[1] if len(parts) > 1 else '?'}"
            return float(parts[0]) * 1000, None

        from concurrent.futures import ThreadPoolExecutor
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            results = list(ex.map(one, range(concurrency)))
        wall = time.monotonic() - t0
        lat = [r[0] for r in results if r[0] is not None]
        errors = [r[1] for r in results if r[0] is None]
        total_bytes = len(lat) * file_mb * 1024 * 1024
        lat_sorted = sorted(lat)
        p95 = lat_sorted[int(len(lat_sorted) * 0.95) - 1] if lat_sorted else -1
        p99 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.99))] if lat_sorted else -1
        return {
            "label": f"{label}-c{concurrency}",
            "agg_mbps": total_bytes / wall / (1024 * 1024),
            "median_ms": statistics.median(lat) if lat else -1,
            "p95_ms": p95,
            "p99_ms": p99,
            "errors": len(errors),
            "error_sample": errors[0] if errors else "",
        }
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
        logf.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=RXRAY)
    ap.add_argument("--label", default="rxray")
    ap.add_argument("--both", action="store_true", help="同时跑 rxray 与官方对比")
    ap.add_argument("--direct", action="store_true", help="加跑裸回环基线")
    ap.add_argument("--chain", action="store_true", help="加跑 vmess 加密链（client→server）")
    ap.add_argument("--size-mb", type=int, default=64)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--latency-n", type=int, default=20)
    ap.add_argument("--concurrency", type=int, default=0, help="并发连接数（>0 时跑并发基准）")
    ap.add_argument("--conc-size-mb", type=int, default=4, help="并发基准每条连接下载的 MB")
    args = ap.parse_args()

    d = tempfile.mkdtemp(prefix="rxray-bench-")
    try:
        make_files(d, args.size_mb)
        if args.concurrency > 0:
            with open(os.path.join(d, "conc.bin"), "wb") as f:
                f.truncate(args.conc_size_mb * 1024 * 1024)
        http_port = free_port(28100)
        httpd = start_http_server(d, http_port)
        time.sleep(0.5)
        results = []
        try:
            if args.direct:
                results.append(run_direct(args.size_mb, args.rounds, args.latency_n, http_port, d))
            if args.both:
                results.append(run_one("rxray", RXRAY, args.size_mb, args.rounds,
                                      args.latency_n, http_port, free_port(28200), d))
                results.append(run_one("official", OFFICIAL, args.size_mb, args.rounds,
                                        args.latency_n, http_port, free_port(28300), d))
            else:
                results.append(run_one(args.label, args.binary, args.size_mb, args.rounds,
                                        args.latency_n, http_port, free_port(28200), d))
            if args.chain:
                if args.both:
                    results.append(run_chain("rxray", RXRAY, args.size_mb, args.rounds,
                                             args.latency_n, http_port,
                                             free_port(28400), free_port(28500), d))
                    results.append(run_chain("official", OFFICIAL, args.size_mb, args.rounds,
                                             args.latency_n, http_port,
                                             free_port(28600), free_port(28700), d))
                else:
                    results.append(run_chain(args.label, args.binary, args.size_mb, args.rounds,
                                             args.latency_n, http_port,
                                             free_port(28400), free_port(28500), d))
            if args.concurrency > 0:
                if args.both:
                    results.append(run_concurrent("rxray", RXRAY, args.concurrency,
                                                 args.conc_size_mb, http_port,
                                                 free_port(28800), d))
                    results.append(run_concurrent("official", OFFICIAL, args.concurrency,
                                                   args.conc_size_mb, http_port,
                                                   free_port(28900), d))
                else:
                    results.append(run_concurrent(args.label, args.binary, args.concurrency,
                                                  args.conc_size_mb, http_port,
                                                  free_port(28800), d))
        finally:
            httpd.shutdown()
            httpd.server_close()

        print(f"{'label':<10}{'吞吐中位 MB/s':>14}{'最小':>10}{'最大':>10}"
              f"{'延迟中位 ms':>13}{'p95 ms':>9}")
        for r in results:
            if "agg_mbps" in r:
                continue  # 并发行在下面单独的表里打印
            if "error" in r:
                print(f"{r['label']:<10} ERROR: {r['error']}")
                continue
            print(f"{r['label']:<10}{r['speed_median_mbps']:>14.1f}{r['speed_min_mbps']:>10.1f}"
                  f"{r['speed_max_mbps']:>10.1f}{r['latency_median_ms']:>13.2f}"
                  f"{r['latency_p95_ms']:>9.2f}")
        conc = [r for r in results if "agg_mbps" in r]
        if conc:
            print(f"\n{'label':<14}{'聚合 MB/s':>12}{'中位 ms':>10}{'p95 ms':>9}{'p99 ms':>9}{'错误':>6}")
            for r in conc:
                if "error" in r:
                    print(f"{r['label']:<14} ERROR: {r['error']}")
                    continue
                print(f"{r['label']:<14}{r['agg_mbps']:>12.1f}{r['median_ms']:>10.1f}"
                      f"{r['p95_ms']:>9.1f}{r['p99_ms']:>9.1f}{r['errors']:>6}"
                      + (f"  样例: {r['error_sample']}" if r["errors"] else ""))
        print(f"\n临时目录（含代理日志）: {d}")
        return 0
    finally:
        # 保留目录便于排查；需要清理时 rm -rf 即可。
        pass


if __name__ == "__main__":
    sys.exit(main())
