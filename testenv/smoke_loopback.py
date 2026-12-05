#!/usr/bin/env python3
"""本机回环冒烟：socks→freedom / vless / vmess / trojan 四条链路各跑一次 HTTP 取回。

不依赖官方 xray 二进制和 testenv 里那套固定端口，纯本地自环，适合改完内核后先跑一遍：
    python3 testenv/smoke_loopback.py [--bin target/debug/rxray]

做法：起一个 python http.server 当目标站点，再为每条协议起一对 rxray（服务端 + 客户端），
用 curl 经客户端 socks 入站取 http://127.0.0.1:<port>/index.txt，比对内容。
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

UUID = "11111111-1111-1111-1111-111111111111"
PASSWORD = "pass123"
BODY = "rxray-smoke-ok"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 8.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.3)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def write_cfg(path: str, obj: dict) -> str:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    return path


def server_cfg(proto: str, port: int) -> dict:
    if proto == "vless":
        settings = {"clients": [{"id": UUID}], "decryption": "none"}
    elif proto == "vmess":
        settings = {"clients": [{"id": UUID, "alterId": 0}]}
    elif proto == "trojan":
        settings = {"clients": [{"password": PASSWORD}]}
    else:
        raise ValueError(proto)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": f"{proto}-in", "listen": "127.0.0.1", "port": port,
             "protocol": proto, "settings": settings}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }


def client_cfg(proto: str, in_port: int, out_port: int) -> dict:
    if proto == "vless":
        outbound = {"protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": out_port,
             "users": [{"id": UUID, "encryption": "none"}]}]}}
    elif proto == "vmess":
        outbound = {"protocol": "vmess", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": out_port,
             "users": [{"id": UUID, "security": "auto", "alterId": 0}]}]}}
    elif proto == "trojan":
        outbound = {"protocol": "trojan", "settings": {"servers": [
            {"address": "127.0.0.1", "port": out_port, "password": PASSWORD}]}}
    else:
        raise ValueError(proto)
    outbound["tag"] = f"{proto}-out"
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "listen": "127.0.0.1", "port": in_port,
             "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}
        ],
        "outbounds": [outbound],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join("target", "debug", "rxray"))
    args = ap.parse_args()
    binary = os.path.abspath(args.bin)
    if not os.path.exists(binary):
        print(f"找不到可执行文件：{binary}（先 cargo build）", file=sys.stderr)
        return 2

    work = tempfile.mkdtemp(prefix="rxray-smoke-")
    procs = []
    try:
        www = os.path.join(work, "www")
        os.makedirs(www)
        with open(os.path.join(www, "index.txt"), "w", encoding="utf-8") as f:
            f.write(BODY)
        web_port = free_port()
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "http.server", str(web_port), "--bind", "127.0.0.1"],
            cwd=www, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if not wait_port(web_port):
            print("目标 http 服务没起来", file=sys.stderr)
            return 1

        cases = []
        # socks → freedom：只起客户端
        socks_port = free_port()
        cfg = write_cfg(os.path.join(work, "direct.json"), {
            "log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": socks_port,
                          "protocol": "socks", "settings": {"auth": "noauth", "udp": False}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        })
        cases.append(("socks→freedom", [cfg], socks_port))

        for proto in ("vless", "vmess", "trojan"):
            srv_port, cli_port = free_port(), free_port()
            srv = write_cfg(os.path.join(work, f"{proto}-srv.json"), server_cfg(proto, srv_port))
            cli = write_cfg(os.path.join(work, f"{proto}-cli.json"), client_cfg(proto, cli_port, srv_port))
            cases.append((proto, [srv, cli], cli_port))

        failed = []
        for name, cfgs, socks_port in cases:
            started = []
            for cfg in cfgs:
                p = subprocess.Popen([binary, "run", "-c", cfg],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                started.append(p)
                procs.append(p)
            ok = wait_port(socks_port, timeout=10)
            body = ""
            if ok:
                try:
                    body = subprocess.run(
                        ["curl", "-s", "--noproxy", "*", "--max-time", "8",
                         "-x", f"socks5h://127.0.0.1:{socks_port}",
                         f"http://127.0.0.1:{web_port}/index.txt"],
                        capture_output=True, text=True, timeout=15).stdout
                except subprocess.TimeoutExpired:
                    body = ""
            if body.strip() == BODY:
                print(f"PASS  {name}")
            else:
                print(f"FAIL  {name}（取回 {body!r}）")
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
        print("全部通过")
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())