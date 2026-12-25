#!/usr/bin/env python3
"""rxray 转发吞吐的第三方交叉验证（iperf3，本机回环，不依赖外网）。

为什么要有这个脚本：
- `throughput_bench.py` 用 Python 的 HTTP 服务 + curl，量的是「代理 + Python 服务端」的整体；
  这里换一个完全独立的第三方压测器 iperf3，避免自研脚本自身的开销掩盖代理差异。
- iperf3 不会走 socks，所以用 `dokodemo-door` 入站做 TCP 端口转发（语义就是连到
  `address:port`），客户端直接连代理端口即可。这样 rxray 与官方 26.11.9 用同一份配置
  对比纯 TCP 转发路径。

用法：
  sudo apt-get install -y iperf3      # 一次性
  python3 testenv/tools/iperf3_bench.py --rounds 3 --duration 5

注意：
- 本脚本不进 CI（回环数字受本机负载影响，且需要 iperf3）。
- 4GB 无 swap 的机器上 `cargo build --release` 要用低并行（见 throughput_bench.py 注释）。
"""

import argparse
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
sys.path.insert(0, os.path.join(ROOT, "e2e"))
from _wait import wait_tcp_listen  # noqa: E402

RXRAY = os.path.abspath(os.path.join(ROOT, "..", "target", "release", "rxray"))
OFFICIAL = os.path.abspath(os.path.join(ROOT, "bin", "xray"))

CONFIG = {
    "log": {"loglevel": "warning"},
    "inbounds": [
        {
            "tag": "dk",
            "listen": "127.0.0.1",
            "port": 0,  # 运行前替换成空闲端口
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1", "port": 0, "network": "tcp"},
        }
    ],
    "outbounds": [{"protocol": "freedom", "settings": {}}],
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_one(binary: str, duration: int, tmpdir: str) -> float:
    """跑一次 iperf3，返回接收侧 MB/s。"""
    srv_port, proxy_port = free_port(), free_port()
    cfg = json.loads(json.dumps(CONFIG))
    cfg["inbounds"][0]["port"] = proxy_port
    cfg["inbounds"][0]["settings"]["port"] = srv_port
    cfg_path = os.path.join(tmpdir, "dk.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    env = dict(os.environ, XRAY_LOCATION_ASSET=os.path.join(ROOT, "bin"))
    srv = subprocess.Popen(
        ["iperf3", "-s", "-p", str(srv_port), "-1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    px = subprocess.Popen(
        [binary, "-c", cfg_path],
        cwd=os.path.join(ROOT, "bin"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_tcp_listen(srv_port) or not wait_tcp_listen(proxy_port):
            raise RuntimeError("端口没起来")
        out = subprocess.run(
            [
                "iperf3", "-c", "127.0.0.1", "-p", str(proxy_port),
                "-t", str(duration), "-J",
            ],
            capture_output=True,
            text=True,
            timeout=duration + 60,
        )
        if out.returncode != 0:
            raise RuntimeError(f"iperf3 失败: {out.stderr.strip()[:200]}")
        data = json.loads(out.stdout)
        bps = data["end"]["sum_received"]["bits_per_second"]
        return bps / 8 / 1024 / 1024
    finally:
        for p in (px, srv):
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--duration", type=int, default=5, help="每次 iperf3 时长（秒）")
    ap.add_argument("--interleave", type=int, default=2, help="每组交替轮数")
    args = ap.parse_args()

    if not shutil.which("iperf3"):
        print("缺少 iperf3：sudo apt-get install -y iperf3", file=sys.stderr)
        return 2
    for label, path in (("rxray", RXRAY), ("official", OFFICIAL)):
        if not os.path.exists(path):
            print(f"缺少 {label} 二进制：{path}", file=sys.stderr)
            return 2

    samples = {"rxray": [], "official": []}
    tmpdir = tempfile.mkdtemp(prefix="rxray-iperf3-")
    for r in range(args.rounds):
        for _ in range(args.interleave):
            for label, path in (("rxray", RXRAY), ("official", OFFICIAL)):
                mbps = run_one(path, args.duration, tmpdir)
                samples[label].append(mbps)
                print(f"  轮 {r + 1} {label:8s} {mbps:8.1f} MB/s", flush=True)
        time.sleep(0.5)

    print()
    print(f"{'label':10s}{'中位 MB/s':>12s}{'最小':>10s}{'最大':>10s}")
    med = {}
    for label in ("rxray", "official"):
        v = samples[label]
        med[label] = statistics.median(v)
        print(f"{label:10s}{med[label]:12.1f}{min(v):10.1f}{max(v):10.1f}")
    print()
    print(f"交替 {args.rounds} 轮（每版 {len(samples['rxray'])} 个样本，顺序偏差已平摊）")
    print(f"  吞吐中位  {med['rxray']:.1f} / {med['official']:.1f} = {med['rxray'] / med['official']:.2f}x")
    print(f"\n临时目录: {tmpdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
