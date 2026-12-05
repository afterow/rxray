#!/usr/bin/env python3
"""与官方 Xray 的互通冒烟（双向 REALITY + VLESS）。

前置条件：
  1. testenv/bin/xray 存在（官方 Xray 可执行文件，34M，不入版本库，需自行放置）
  2. 本机能直连 configs/*-nof.json 里写的 REALITY dest（默认 www.microsoft.com:443）
  3. 仓库里已有 ../target/debug/rxray（先 cargo build）

用法：
    python3 testenv/smoke_interop.py [--rx ../target/debug/rxray]

跑两组：
  A. 官方 Xray 服务端（vless+REALITY） ← rxray 客户端（socks 入站）
  B. rxray 服务端（vless+REALITY） → 官方 Xray 客户端（socks 入站）
两组都在本机把端口改成空闲端口，避免和 run.sh 那套固定端口打架。
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
XRAY = os.path.join(HERE, "bin", "xray")
WWW = os.path.join(HERE, "www")
CFG = os.path.join(HERE, "configs")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def dump(obj: dict, path: str) -> str:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    return path


def rebase(server: dict, client: dict) -> tuple:
    """把服务端入站端口与客户端出站端口改成同一空闲端口，客户端入站也换空闲端口。"""
    srv_port, socks_port = free_port(), free_port()
    for ib in server.get("inbounds", []):
        ib["port"] = srv_port
    for ob in client.get("outbounds", []):
        for v in ob.get("settings", {}).get("vnext", []):
            v["port"] = srv_port
        for v in ob.get("settings", {}).get("servers", []):
            v["port"] = srv_port
    for ib in client.get("inbounds", []):
        ib["port"] = socks_port
    return srv_port, socks_port


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rx", default=os.path.join("target", "debug", "rxray"))
    args = ap.parse_args()
    rx = os.path.abspath(args.rx)
    for path, hint in ((rx, "先 cargo build"), (XRAY, "把官方 Xray 放到 testenv/bin/xray")):
        if not os.path.exists(path):
            print(f"缺少 {path}（{hint}）", file=sys.stderr)
            return 2

    work = tempfile.mkdtemp(prefix="rxray-interop-")
    procs = []
    try:
        web_port = free_port()
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "http.server", str(web_port), "--bind", "127.0.0.1"],
            cwd=WWW, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if not wait_port(web_port):
            print("目标 http 服务没起来", file=sys.stderr)
            return 1

        cases = [
            ("官方服务端 ← rxray 客户端", "go-server-nof.json", XRAY, "rx-client-nof.json", rx),
            ("rxray 服务端 ← 官方客户端", "rx-server.json", rx, "go-client-nof.json", XRAY),
        ]
        failed = []
        for name, srv_name, srv_bin, cli_name, cli_bin in cases:
            server, client = load(os.path.join(CFG, srv_name)), load(os.path.join(CFG, cli_name))
            srv_port, socks_port = rebase(server, client)
            srv_cfg = dump(server, os.path.join(work, f"{srv_name}"))
            cli_cfg = dump(client, os.path.join(work, f"{cli_name}"))
            started = []
            for binary, cfg in ((srv_bin, srv_cfg), (cli_bin, cli_cfg)):
                p = subprocess.Popen([binary, "run", "-c", cfg],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                started.append(p)
                procs.append(p)
            ok = wait_port(srv_port) and wait_port(socks_port)
            code = ""
            if ok:
                try:
                    out = subprocess.run(
                        ["curl", "-s", "--noproxy", "*", "--max-time", "12",
                         "-x", f"socks5h://127.0.0.1:{socks_port}",
                         "-o", "/dev/null", "-w", "%{http_code}",
                         f"http://127.0.0.1:{web_port}/"],
                        capture_output=True, text=True, timeout=20)
                    code = out.stdout.strip()
                except subprocess.TimeoutExpired:
                    code = ""
            if code == "200":
                print(f"PASS  {name}")
            else:
                print(f"FAIL  {name}（http={code or '无响应'}）")
                failed.append(name)
            for p in started:
                p.terminate()
            for p in started:
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                procs.remove(p)

        if failed:
            print("失败：" + "、".join(failed))
            return 1
        print("互通全部通过")
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())