#!/usr/bin/env python3
"""`xray run` 启动失败路径对拍（官方 vs rxray）。

启动期失败官方统一是 `main` 的 `fmt.Println("Failed to start: ", err)`：**stdout**、
退出码 255（`os.Exit(-1)`），错误链从 `app/proxyman/inbound: failed to listen TCP on`
一路包到 `listen tcp …: bind: address already in use`。rxray 早先在若干路径上直接
`eprintln!` 原始 io 错误、rc=1。

对拍内容：stdout（去横幅）、stderr、退出码。归一化时间戳、端口、临时目录。
每个用例可能先占住端口（bind 冲突类）。

用法：
  python3 testenv/tools/runfail_diff.py [--rxray target/debug/rxray] [-k 过滤] [--verbose]
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")
CERT = os.path.join(ROOT, "certs", "h3.crt")
KEY = os.path.join(ROOT, "certs", "h3.key")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ")
PORT_RE = re.compile(r":\d{1,5}\b")

SOCKS = {"listen": "127.0.0.1", "protocol": "socks", "settings": {"auth": "noauth"}}


def free_port(start=23700, span=400):
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        finally:
            s.close()
    raise RuntimeError("no free port")


def occupy(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(1)
    return s


def build_cases():
    """返回 [(名字, config dict, 需要预先占住的端口列表)]。"""
    cases = []

    def add(name, cfg, occupy_ports=()):
        cases.append((name, cfg, list(occupy_ports)))

    p = free_port()
    add(
        "socks 端口被占",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [dict(SOCKS, port=p)],
            "outbounds": [{"protocol": "freedom"}],
        },
        [p],
    )

    p = free_port(p + 1)
    add(
        "vless 端口被占",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": p,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                        "decryption": "none",
                    },
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        },
        [p],
    )

    p = free_port(p + 1)
    add(
        "dokodemo 端口被占",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": p,
                    "protocol": "dokodemo-door",
                    "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"},
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        },
        [p],
    )

    p = free_port(p + 1)
    add(
        "listen 非本机地址",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "8.8.8.8", "port": p, "protocol": "socks",
                          "settings": {"auth": "noauth"}}],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    add(
        "端口越界 70000",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": 70000, "protocol": "socks",
                          "settings": {"auth": "noauth"}}],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    add(
        "入站协议未知",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": free_port(p + 2),
                          "protocol": "nosuchproto", "settings": {}}],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    add(
        "出站协议未知",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [dict(SOCKS, port=free_port(p + 3))],
            "outbounds": [{"protocol": "nosuchproto"}],
        },
    )

    add(
        "vless 证书文件不存在",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": free_port(p + 4),
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [
                                {"certificateFile": "/nonexist/a.crt", "keyFile": KEY}
                            ]
                        },
                    },
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    add(
        "vless 证书与私钥不匹配",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": free_port(p + 5),
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{"certificateFile": CERT, "keyFile": CERT}]
                        },
                    },
                }
            ],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    add(
        "dns 服务器地址非法",
        {
            "log": {"loglevel": "warning"},
            "dns": {"servers": ["not a valid address"]},
            "inbounds": [dict(SOCKS, port=free_port(p + 6))],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    add(
        "routing 规则指向不存在的出站",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [dict(SOCKS, port=free_port(p + 7))],
            "outbounds": [{"protocol": "freedom"}],
            "routing": {"rules": [{"domain": ["example.com"], "outboundTag": "nosuch"}]},
        },
    )

    p8 = free_port(p + 8)
    add(
        "metrics 端口被占",
        {
            "log": {"loglevel": "warning"},
            "metrics": {"listen": f"127.0.0.1:{p8}"},
            "inbounds": [dict(SOCKS, port=free_port(p8 + 1))],
            "outbounds": [{"protocol": "freedom"}],
        },
        [p8],
    )

    p9 = free_port(p + 20)
    add(
        "unix socket 目录不存在",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"listen": "/nonexist/dir/x.sock", "protocol": "socks",
                 "settings": {"auth": "noauth"}}
            ],
            "outbounds": [{"protocol": "freedom"}],
        },
    )
    _ = p9

    add(
        "两个入站监听同一端口",
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                dict(SOCKS, port=free_port(p + 30)),
                {"listen": "127.0.0.1", "port": free_port(p + 30),
                 "protocol": "http", "settings": {}},
            ],
            "outbounds": [{"protocol": "freedom"}],
        },
    )

    return cases


def norm(text, tmp, held_ports):
    out = []
    for line in (text or "").splitlines():
        if line.startswith("Xray ") or line.startswith("A unified platform"):
            continue
        line = TS_RE.sub("<TS> ", line)
        line = line.replace(tmp, "<TMP>")
        for p in held_ports:
            line = line.replace(str(p), "<PORT>")
        line = PORT_RE.sub(":<PORT>", line)
        out.append(line)
    return out


def run_one(binary, cfg, held_ports, tmp):
    cfg_path = os.path.join(tmp, "cfg.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    try:
        r = subprocess.run(
            [binary, "run", "-c", cfg_path],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        return r.returncode, norm(r.stdout, tmp, held_ports), norm(r.stderr, tmp, held_ports)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", [], []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(ROOT, "..", "target", "debug", "rxray"))
    ap.add_argument("--official", default=OFFICIAL)
    ap.add_argument("-k", default=None)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    rxray = os.path.abspath(args.rxray)
    official = os.path.abspath(args.official)

    total = 0
    bad = 0
    for name, cfg, held in build_cases():
        if args.k and args.k not in name:
            continue
        total += 1
        socks = [occupy(p) for p in held]
        try:
            with tempfile.TemporaryDirectory(prefix="runfail.") as t1:
                off = run_one(official, cfg, held, t1)
            with tempfile.TemporaryDirectory(prefix="runfail.") as t2:
                rx = run_one(rxray, cfg, held, t2)
        finally:
            for s in socks:
                s.close()
        # 临时目录已删，归一化 <TMP> 时用的是各自的 tmp，比较的是内容
        if off == rx:
            print(f"OK   {name}")
            continue
        bad += 1
        print(f"DIFF {name}")
        for label, a, b in (("rc", off[0], rx[0]), ("stdout", off[1], rx[1]),
                            ("stderr", off[2], rx[2])):
            if a != b:
                print(f"  [{label}] official={a!r}")
                print(f"  [{label}] rxray   ={b!r}")
    print(f"TOTAL {total - bad}/{total} 一致")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
