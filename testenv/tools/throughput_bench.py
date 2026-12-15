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
4. `--udp`：dokodemo-door UDP 入站 → freedom → 本地 UDP echo，量 UDP 包率/吞吐/丢包与停等 RTT。
5. `--udp-chain`：dokodemo UDP → ss 加密隧道 → freedom → UDP echo，量加密 UDP 链路基线（默认 rxray-only）。
6. `--async-concurrency N`：进程内 asyncio SOCKS5 客户端并发下载，替代每连接 curl，量高并发下代理本身的表现。

用法：
  python3 testenv/tools/throughput_bench.py --both --size-mb 64 --rounds 3
  python3 testenv/tools/throughput_bench.py --interleave 4 --size-mb 32 --rounds 1
  python3 testenv/tools/throughput_bench.py --binary target/release/rxray --label rxray
  python3 testenv/tools/throughput_bench.py --direct            # 不经代理的裸回环基线
  python3 testenv/tools/throughput_bench.py --udp --both         # UDP 数据面基线

注意：本脚本不进 CI（会占编译/运行时间，且回环数字受本机负载影响），只在手动优化时跑。
"""

import argparse
import asyncio
import functools
import json
import os
import socket
import struct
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


def free_udp_port(base: int) -> int:
    """UDP 版 free_port：用 SOCK_DGRAM 探测空闲端口。"""
    for p in range(base, base + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError(f"找不到 {base} 附近的空闲 UDP 端口")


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


def run_one_raw(label: str, binary: str, size_mb: int, rounds: int, latency_n: int,
                http_port: int, socks_port: int, d: str) -> tuple[list[float], list[float]]:
    """起一次进程量一组样本（速度、延迟），供交替测量合并使用。"""
    if not os.path.exists(binary):
        raise RuntimeError(f"二进制不存在: {binary}")
    cfg = os.path.join(d, f"cfg-{label}-{socks_port}.json")
    write_proxy_config(cfg, socks_port)
    logf = open(os.path.join(d, f"proxy-{label}-{socks_port}.log"), "wb")
    p = subprocess.Popen([binary, "run", "-c", cfg], stdout=logf, stderr=subprocess.STDOUT)
    try:
        if not wait_tcp_listen(socks_port, timeout=20.0):
            raise RuntimeError(f"{label} socks 端口未监听，见 proxy-{label}-{socks_port}.log")
        curl_download(socks_port, http_port, 1, size_mb)  # 预热
        speeds = curl_download(socks_port, http_port, rounds, size_mb)
        lat = curl_latency(socks_port, http_port, latency_n)
        return speeds, lat
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
        logf.close()


def run_interleaved(pairs: list[tuple[str, str]], size_mb: int, rounds: int, latency_n: int,
                    http_port: int, port_base: int, d: str, times: int) -> list[dict]:
    """交替测量：每轮按同一顺序把每个二进制各起一次，最后合并全部样本。

    为什么需要它：`--both` 是「先跑完 rxray 再跑完 official」，先后顺序会碰上页面缓存
    预热和 CPU 抢占的不同时刻，回环数字能差出 2 倍以上（实测官方版在同一个
    `--both` 里出现过 1697 与 3757 MB/s）。交替把顺序偏差平摊到两边，比单跑取中位可靠。
    """
    samples: dict[str, dict[str, list[float]]] = {
        label: {"speed": [], "lat": []} for label, _ in pairs
    }
    for _ in range(times):
        for label, binary in pairs:
            speeds, lat = run_one_raw(label, binary, size_mb, rounds, latency_n,
                                      http_port, free_port(port_base), d)
            samples[label]["speed"].extend(speeds)
            samples[label]["lat"].extend(lat)
    results = []
    for label, _ in pairs:
        speeds = samples[label]["speed"]
        lat = samples[label]["lat"]
        results.append({
            "label": label,
            "runs": times,
            "samples": len(speeds),
            "speed_median_mbps": statistics.median(speeds),
            "speed_min_mbps": min(speeds),
            "speed_max_mbps": max(speeds),
            "latency_median_ms": statistics.median(lat),
            "latency_p95_ms": sorted(lat)[int(len(lat) * 0.95) - 1],
        })
    return results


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
        # 显式放行回环目标：rxray 按 vmess 协议入站对私网/保留地址做默认 finalRule
        # 兜底阻断（对齐官方 session.Inbound.Name=协议名 的口径），而基准目标就是本机
        # HTTP 源；IP 型目标（asyncio 客户端发 ATYP=IPv4）会被黑洞 30–90s。
        # 显式 finalRule 优先于默认兜底，官方 xray 同样识别该规则，两边口径一致。
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [
                {"action": "allow", "network": "tcp", "ip": ["127.0.0.0/8", "::1/128"]},
            ]}}],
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


async def _socks5_connect(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                          host: str, port: int) -> None:
    """最小 SOCKS5 客户端握手（无认证），CONNECT 到 host:port。"""
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    resp = await reader.readexactly(2)
    if resp != b"\x05\x00":
        raise RuntimeError(f"socks 方法协商失败: {resp!r}")
    req = b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big")
    writer.write(req)
    await writer.drain()
    head = await reader.readexactly(4)
    if head[1] != 0:
        raise RuntimeError(f"socks CONNECT 被拒 rep={head[1]}")
    atyp = head[3]
    if atyp == 1:  # IPv4
        await reader.readexactly(4 + 2)
    elif atyp == 3:  # 域名
        ln = (await reader.readexactly(1))[0]
        await reader.readexactly(ln + 2)
    elif atyp == 4:  # IPv6
        await reader.readexactly(16 + 2)
    else:
        raise RuntimeError(f"未知 SOCKS atyp={atyp}")


async def _async_download_one(socks_port: int, http_port: int, path: str) -> tuple[float, int, str | None]:
    """经 socks 代理下载一个文件，返回 (耗时ms, 收到 body 字节数, 错误)。

    必须按 Content-Length 收满就停：不能读到 EOF——官方 socks 全双工中继在上游
    关闭后不一定立刻关客户端方向，读到 EOF 会多等约 1s 空闲超时（curl 靠长度提前结束）。
    """
    t0 = time.monotonic()
    reader, writer = await asyncio.open_connection("127.0.0.1", socks_port)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        await _socks5_connect(reader, writer, "127.0.0.1", http_port)
        req = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\n"
               "Connection: close\r\n\r\n").encode()
        writer.write(req)
        await writer.drain()
        status = await reader.readline()
        if not status:
            raise RuntimeError("代理返回空响应")
        content_length = None
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b""):
                break
            if line.lower().startswith(b"content-length:"):
                content_length = int(line.split(b":", 1)[1].strip())
        body = 0
        while content_length is None or body < content_length:
            need = 65536 if content_length is None else min(65536, content_length - body)
            chunk = await reader.read(need)
            if not chunk:
                break
            body += len(chunk)
        return (time.monotonic() - t0) * 1000, body, None
    except Exception as e:
        return (time.monotonic() - t0) * 1000, 0, repr(e)[:120]
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def run_async_concurrent(label: str, binary: str, concurrency: int, file_mb: int,
                         http_port: int, socks_port: int, d: str) -> dict:
    """进程内 asyncio 并发：N 个协程共用一个代理进程，没有每连接 curl 子进程开销。

    用来把高并发数字从 curl 进程调度噪声里解放出来，量代理本身的连接/转发能力。
    """
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    cfg = os.path.join(d, f"cfg-async-{label}.json")
    write_proxy_config(cfg, socks_port)
    logf = open(os.path.join(d, f"proxy-async-{label}.log"), "wb")
    p = subprocess.Popen([binary, "run", "-c", cfg], stdout=logf, stderr=subprocess.STDOUT)
    try:
        if not wait_tcp_listen(socks_port, timeout=20.0):
            raise RuntimeError(f"{label} socks 端口未监听，见 {logf.name}")
        path = "/conc.bin"

        async def run_all():
            # 预热一次，避免把代理启动/首连接算进窗口。
            await _async_download_one(socks_port, http_port, path)
            t0 = time.monotonic()
            results = await asyncio.gather(*[
                _async_download_one(socks_port, http_port, path) for _ in range(concurrency)
            ])
            return time.monotonic() - t0, results

        wall, results = asyncio.run(run_all())
        lat = [r[0] for r in results if r[2] is None]
        errors = [r[2] for r in results if r[2] is not None]
        total_bytes = sum(r[1] for r in results if r[2] is None)
        lat_sorted = sorted(lat)
        p95 = lat_sorted[int(len(lat_sorted) * 0.95) - 1] if lat_sorted else -1
        p99 = lat_sorted[min(len(lat_sorted) - 1, int(len(lat_sorted) * 0.99))] if lat_sorted else -1
        return {
            "label": f"{label}-a{concurrency}",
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


def print_conc_table(conc: list) -> None:
    print(f"\n{'label':<14}{'聚合 MB/s':>12}{'中位 ms':>10}{'p95 ms':>9}{'p99 ms':>9}{'错误':>6}")
    for r in conc:
        if "error" in r:
            print(f"{r['label']:<14} ERROR: {r['error']}")
            continue
        print(f"{r['label']:<14}{r['agg_mbps']:>12.1f}{r['median_ms']:>10.1f}"
              f"{r['p95_ms']:>9.1f}{r['p99_ms']:>9.1f}{r['errors']:>6}"
              + (f"  样例: {r['error_sample']}" if r["errors"] else ""))


def start_udp_echo(port: int):
    """起一个原样回显的 UDP 服务端，返回 (socket, stop_event)。"""
    stop = threading.Event()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)

    def serve():
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(65535)
            except OSError:
                continue
            try:
                s.sendto(data, addr)
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    return s, stop


def write_udp_proxy_config(path: str, doko_port: int, echo_port: int) -> None:
    # dokodemo 固定目标（settings.address/port），不依赖 IP_ORIGDSTADDR，
    # 所以本机无 CAP_NET_ADMIN 也能跑；routing 显式把 udp 导到 freedom。
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "doko", "listen": "127.0.0.1", "port": doko_port,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "port": echo_port, "network": "udp"},
        }],
        "outbounds": [{"tag": "f", "protocol": "freedom",
                        "settings": {"finalRules": [
                            {"action": "allow", "network": "udp", "ip": ["127.0.0.0/8"]}]}}],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "network": "udp", "outboundTag": "f"}]},
    }
    with open(path, "w") as f:
        json.dump(cfg, f)


def wait_udp_echo(doko_port: int, timeout: float = 20.0) -> bool:
    """UDP 没有 listen 事件可等：发一个探测包，收到回显才算链路就绪。"""
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        try:
            s.sendto(b"ping", ("127.0.0.1", doko_port))
            s.recvfrom(64)
            return True
        except OSError:
            time.sleep(0.1)
        finally:
            s.close()
    return False


def udp_blast(doko_port: int, size: int, count: int, window: int = 128,
              drain_timeout: float = 3.0) -> dict:
    """窗口式连发 count 个 size 字节 UDP 包，按回显序号确认，量有效吞吐与丢包。

    纯突发（不读回显）会把 python echo 服务端和代理的 socket 缓冲瞬间打满，
    丢的全是缓冲溢出、量不出转发能力；改成 window 个在途包的滑动窗口，
    收到回显才继续发，丢包（窗口卡死）如实计入 loss，不做重传。
    """
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    c.bind(("127.0.0.1", 0))
    acked = set()
    lock = threading.Lock()
    stop = threading.Event()

    def reader():
        c.settimeout(0.2)
        while not stop.is_set():
            try:
                data, _ = c.recvfrom(65535)
            except OSError:
                continue
            if len(data) >= 4:
                with lock:
                    acked.add(struct.unpack(">I", data[:4])[0])

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    t0 = time.monotonic()
    sent = 0
    stalled = False
    while sent < count:
        while sent < count:
            with lock:
                inflight = sent - len(acked)
            if inflight >= window:
                break
            c.sendto(struct.pack(">I", sent) + b"x" * (size - 4),
                     ("127.0.0.1", doko_port))
            sent += 1
        # 等窗口内至少一个回显；0.5s 无进展说明有包丢了，停止继续发。
        before = len(acked)
        wait_end = time.monotonic() + 0.5
        while time.monotonic() < wait_end and len(acked) == before:
            time.sleep(0.005)
        if len(acked) == before:
            stalled = True
            break
    t_send = time.monotonic()
    deadline = t_send + drain_timeout
    while time.monotonic() < deadline:
        with lock:
            if len(acked) >= sent:
                break
        time.sleep(0.01)
    t1 = time.monotonic()
    stop.set()
    c.close()
    recv_n = len(acked)
    return {
        "sent": sent,
        "recv": recv_n,
        "loss": sent - recv_n,
        "stalled": stalled,
        "send_pps": sent / max(t_send - t0, 1e-9),
        "recv_pps": recv_n / max(t1 - t0, 1e-9),
        "recv_mbps": recv_n * size / max(t1 - t0, 1e-9) / (1024 * 1024),
    }


def udp_latency(doko_port: int, n: int, size: int) -> dict:
    """停等 RTT：每发一个包等一个回显，量 UDP 转发的往返延迟分布。"""
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(2.0)
    payload = b"y" * size
    rtts = []
    loss = 0
    for _ in range(n):
        t0 = time.monotonic()
        try:
            c.sendto(payload, ("127.0.0.1", doko_port))
            c.recvfrom(65535)
            rtts.append((time.monotonic() - t0) * 1000)
        except OSError:
            loss += 1
    c.close()
    rtts.sort()
    p95 = rtts[int(len(rtts) * 0.95) - 1] if rtts else -1
    return {"lat_n": n, "lat_loss": loss,
            "median_ms": statistics.median(rtts) if rtts else -1, "p95_ms": p95}


def run_udp(label: str, binary: str, size: int, count: int, lat_n: int,
            echo_port: int, doko_port: int, d: str) -> dict:
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    echo_sock, echo_stop = start_udp_echo(echo_port)
    cfg = os.path.join(d, f"cfg-udp-{label}.json")
    write_udp_proxy_config(cfg, doko_port, echo_port)
    logf = open(os.path.join(d, f"proxy-udp-{label}.log"), "wb")
    p = subprocess.Popen([binary, "run", "-c", cfg], stdout=logf, stderr=subprocess.STDOUT)
    try:
        if not wait_udp_echo(doko_port, timeout=20.0):
            raise RuntimeError(f"{label} UDP dokodemo 未就绪，见 {logf.name}")
        udp_blast(doko_port, size, 200, drain_timeout=2.0)  # 预热
        blast = udp_blast(doko_port, size, count)
        lat = udp_latency(doko_port, lat_n, size)
        return {"label": label, **blast, **lat}
    finally:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
        logf.close()
        echo_stop.set()
        echo_sock.close()


UDP_CHAIN_PW = "udp-chain-pass"


def write_udp_chain_server_config(path: str, ss_port: int) -> None:
    """ss 服务端：TCP+UDP 入站，freedom 放行回环 UDP 到 echo。"""
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "ss-in", "listen": "127.0.0.1", "port": ss_port,
            "protocol": "shadowsocks",
            "settings": {"method": "aes-128-gcm", "password": UDP_CHAIN_PW,
                         "network": "tcp,udp"},
        }],
        "outbounds": [{"tag": "f", "protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "network": "udp", "ip": ["127.0.0.0/8"]}]}}],
    }
    with open(path, "w") as f:
        json.dump(cfg, f)


def write_udp_chain_client_config(path: str, doko_port: int, ss_port: int,
                                 echo_port: int) -> None:
    """客户端：dokodemo UDP 固定目标 echo，路由到 ss 出站（UDP 隧道）。"""
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "doko", "listen": "127.0.0.1", "port": doko_port,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "port": echo_port, "network": "udp"},
        }],
        "outbounds": [{
            "tag": "ss", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": ss_port,
                                      "method": "aes-128-gcm", "password": UDP_CHAIN_PW}]},
        }],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "network": "udp", "outboundTag": "ss"}]},
    }
    with open(path, "w") as f:
        json.dump(cfg, f)


def run_udp_chain(label: str, binary: str, size: int, count: int, lat_n: int,
                  echo_port: int, ss_port: int, doko_port: int, d: str) -> dict:
    """rxray-only（或 --both 时同构官方）ss UDP 加密链：
    client dokodemo UDP → ss 出站 → server ss 入站 → freedom → UDP echo。
    """
    if not os.path.exists(binary):
        return {"label": label, "error": f"二进制不存在: {binary}"}
    echo_sock, echo_stop = start_udp_echo(echo_port)
    srv_cfg = os.path.join(d, f"cfg-udpchain-srv-{label}.json")
    cli_cfg = os.path.join(d, f"cfg-udpchain-cli-{label}.json")
    write_udp_chain_server_config(srv_cfg, ss_port)
    write_udp_chain_client_config(cli_cfg, doko_port, ss_port, echo_port)
    srv_log = open(os.path.join(d, f"proxy-udpchain-srv-{label}.log"), "wb")
    cli_log = open(os.path.join(d, f"proxy-udpchain-cli-{label}.log"), "wb")
    srv = subprocess.Popen([binary, "run", "-c", srv_cfg], stdout=srv_log, stderr=subprocess.STDOUT)
    cli = subprocess.Popen([binary, "run", "-c", cli_cfg], stdout=cli_log, stderr=subprocess.STDOUT)
    try:
        if not wait_tcp_listen(ss_port, timeout=20.0):
            raise RuntimeError(f"{label} ss 服务端未监听，见 {srv_log.name}")
        if not wait_udp_echo(doko_port, timeout=20.0):
            raise RuntimeError(f"{label} ss UDP 链端到端未通，见 {cli_log.name} / {srv_log.name}")
        udp_blast(doko_port, size, 200, drain_timeout=2.0)  # 预热
        blast = udp_blast(doko_port, size, count)
        lat = udp_latency(doko_port, lat_n, size)
        return {"label": f"{label}-ssudp", **blast, **lat}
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
        echo_stop.set()
        echo_sock.close()


def print_udp_table(results: list) -> None:
    print(f"{'label':<12}{'发送':>8}{'接收':>8}{'丢包':>6}{'发pps':>10}"
          f"{'收pps':>10}{'收MB/s':>9}{'RTT中位ms':>11}{'p95ms':>8}{'停等丢':>7}")
    for r in results:
        if "error" in r:
            print(f"{r['label']:<12} ERROR: {r['error']}")
            continue
        stall = "!" if r.get("stalled") else " "
        print(f"{r['label']:<12}{r['sent']:>8}{r['recv']:>8}{r['loss']:>5}{stall}"
              f"{r['send_pps']:>10.0f}{r['recv_pps']:>10.0f}{r['recv_mbps']:>9.1f}"
              f"{r['median_ms']:>11.3f}{r['p95_ms']:>8.3f}{r['lat_loss']:>7}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=RXRAY)
    ap.add_argument("--label", default="rxray")
    ap.add_argument("--both", action="store_true", help="同时跑 rxray 与官方对比")
    ap.add_argument("--against", default="", metavar="PATH",
                    help="与指定二进制交替对比（配合 --interleave，用于改前/改后自我对照）")
    ap.add_argument("--interleave", type=int, default=0, metavar="N",
                    help="交替对比：两版各起 N 次进程、样本合并。回环测量受缓存/抢占影响大，"
                         "判断「谁快」优先用它，而不是 --both 的先后顺序")
    ap.add_argument("--self-check", action="store_true",
                    help="噪声基线：同一个二进制跟自己交替对测，比值应≈1.00，偏离越多说明当时机器越吵")
    ap.add_argument("--direct", action="store_true", help="加跑裸回环基线")
    ap.add_argument("--chain", action="store_true", help="加跑 vmess 加密链（client→server）")
    ap.add_argument("--size-mb", type=int, default=64)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--latency-n", type=int, default=20)
    ap.add_argument("--concurrency", type=int, default=0, help="并发连接数（>0 时跑 curl 子进程并发基准）")
    ap.add_argument("--conc-size-mb", type=int, default=4, help="并发基准每条连接下载的 MB")
    ap.add_argument("--async-concurrency", type=int, default=0,
                    help="进程内 asyncio 并发数（>0 时跑无 curl 子进程的并发基准）")
    ap.add_argument("--udp", action="store_true", help="跑 UDP 数据面基准（dokodemo→freedom→echo）")
    ap.add_argument("--udp-chain", action="store_true",
                    help="跑 UDP 加密链基准（dokodemo→ss 隧道→freedom→echo，rxray-only）")
    ap.add_argument("--udp-size", type=int, default=1400, help="UDP 每包载荷字节")
    ap.add_argument("--udp-count", type=int, default=20000, help="UDP 突发发包数")
    ap.add_argument("--udp-latency-n", type=int, default=200, help="UDP 停等 RTT 采样数")
    args = ap.parse_args()

    d = tempfile.mkdtemp(prefix="rxray-bench-")
    try:
        if args.udp or args.udp_chain:
            results = []
            if args.udp_chain:
                if args.both:
                    results.append(run_udp_chain("rxray", RXRAY, args.udp_size, args.udp_count,
                                                 args.udp_latency_n, free_udp_port(29500),
                                                 free_port(29501), free_udp_port(29502), d))
                    results.append(run_udp_chain("official", OFFICIAL, args.udp_size,
                                                 args.udp_count, args.udp_latency_n,
                                                 free_udp_port(29510), free_port(29511),
                                                 free_udp_port(29512), d))
                else:
                    results.append(run_udp_chain(args.label, args.binary, args.udp_size,
                                                 args.udp_count, args.udp_latency_n,
                                                 free_udp_port(29500), free_port(29501),
                                                 free_udp_port(29502), d))
            elif args.both:
                results.append(run_udp("rxray", RXRAY, args.udp_size, args.udp_count,
                                       args.udp_latency_n, free_udp_port(29100),
                                       free_udp_port(29200), d))
                results.append(run_udp("official", OFFICIAL, args.udp_size, args.udp_count,
                                       args.udp_latency_n, free_udp_port(29300),
                                       free_udp_port(29400), d))
            else:
                results.append(run_udp(args.label, args.binary, args.udp_size, args.udp_count,
                                       args.udp_latency_n, free_udp_port(29100),
                                       free_udp_port(29200), d))
            print_udp_table(results)
            print(f"\n临时目录（含代理日志）: {d}")
            return 0
        make_files(d, args.size_mb)
        if args.concurrency > 0 or args.async_concurrency > 0:
            with open(os.path.join(d, "conc.bin"), "wb") as f:
                f.truncate(args.conc_size_mb * 1024 * 1024)
        http_port = free_port(28100)
        httpd = start_http_server(d, http_port)
        time.sleep(0.5)
        if args.async_concurrency > 0:
            results = []
            if args.both:
                results.append(run_async_concurrent("rxray", RXRAY, args.async_concurrency,
                                                    args.conc_size_mb, http_port,
                                                    free_port(29000), d))
                results.append(run_async_concurrent("official", OFFICIAL, args.async_concurrency,
                                                   args.conc_size_mb, http_port,
                                                   free_port(29001), d))
            else:
                results.append(run_async_concurrent(args.label, args.binary, args.async_concurrency,
                                                   args.conc_size_mb, http_port,
                                                   free_port(29000), d))
            httpd.shutdown()
            httpd.server_close()
            print_conc_table(results)
            print(f"\n临时目录（含代理日志）: {d}")
            return 0
        results = []
        try:
            if args.direct:
                results.append(run_direct(args.size_mb, args.rounds, args.latency_n, http_port, d))
            if args.interleave > 0:
                if args.self_check:
                    pairs = [("self-A", args.binary), ("self-B", args.binary)]
                elif not args.against:
                    pairs = [("rxray", RXRAY), ("official", OFFICIAL)]
                else:
                    pairs = [(args.label, args.binary), ("against", args.against)]
                results.extend(run_interleaved(
                    pairs,
                    args.size_mb, args.rounds, args.latency_n, http_port, 28200, d,
                    args.interleave))
            elif args.both:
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
            print_conc_table(conc)
        inter = [r for r in results if "runs" in r]
        if len(inter) == 2:
            mine, theirs = inter[0], inter[1]
            print(f"\n交替 {theirs['runs']} 轮（每版 {mine['samples']} 个吞吐样本，顺序偏差已平摊）")
            print(f"  吞吐中位  {mine['speed_median_mbps']:.1f} / {theirs['speed_median_mbps']:.1f}"
                  f" = {mine['speed_median_mbps'] / theirs['speed_median_mbps']:.2f}x")
            print(f"  延迟中位  {mine['latency_median_ms']:.2f} / {theirs['latency_median_ms']:.2f} ms")
        print(f"\n临时目录（含代理日志）: {d}")
        return 0
    finally:
        # 保留目录便于排查；需要清理时 rm -rf 即可。
        pass


if __name__ == "__main__":
    sys.exit(main())
