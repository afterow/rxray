#!/usr/bin/env python3
"""配置与协议的健壮性抽查：喂畸形输入，看进程会不会 panic 或异常退出。

`-test` 走的是解析 + 校验 + 建对象这一整条路，配置写错只会「报错退出」，不该 panic；
入站监听口收垃圾字节同理——线上真正会遇到的是一堆半截包和乱码，不是规矩请求。

两条子命令：

  config  —— 拿一批正常配置做随机变异（删字段、换类型、插垃圾键、塞 null/超大数），
             每个都过一遍 `rxray -test`，统计 `panicked at` 与「既不是 0 也不是 23 的退出码」。
  proto   —— 起一个多协议服务端（socks / http / vless+ws / trojan+httpupgrade /
             shadowsocks），往每个端口灌空包、半截 SOCKS 握手、畸形 TLS 记录、
             超长请求头、随机字节与「发三字节就挂着」，最后看进程还活着、日志无 panic。

用法：
    python3 testenv/tools/fuzz_robustness.py config [--rounds 600]
    python3 testenv/tools/fuzz_robustness.py proto

两条都是「发现问题就打印并返回 1」，没有发现返回 0。默认种子固定（可复现），
`--seed` 可换。这不是 e2e：随机输入不适合放进每天的全量回归，改动解析/协议层之后手动跑。
"""
import argparse
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

BASE_CONFIGS = [
    {"inbounds": [{"protocol": "socks", "port": 1080}], "outbounds": [{"protocol": "freedom"}]},
    {
        "inbounds": [
            {
                "protocol": "vless",
                "port": 443,
                "settings": {
                    "clients": [
                        {
                            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                            "email": "a@x",
                            "flow": "xtls-rprx-vision",
                        }
                    ],
                    "decryption": "none",
                    "fallbacks": [{"dest": 80, "xver": 1}],
                },
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    },
    {
        "inbounds": [
            {
                "protocol": "trojan",
                "port": 443,
                "settings": {"clients": [{"password": "p"}]},
                "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    },
    {
        "inbounds": [
            {
                "protocol": "shadowsocks",
                "port": 8388,
                "settings": {"method": "aes-128-gcm", "password": "x"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    },
    {
        "inbounds": [
            {
                "protocol": "dokodemo-door",
                "port": 8080,
                "settings": {"address": "1.1.1.1", "port": 53, "network": "udp"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    },
    {
        "dns": {"servers": ["1.1.1.1", "https://dns.google/dns-query"]},
        "inbounds": [{"protocol": "socks", "port": 1080}],
        "outbounds": [{"protocol": "freedom", "tag": "d"}],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "domain": ["full:a.com", r"regexp:^b\.c$", "geosite:cn"],
                    "ip": ["1.0.0.0/8"],
                    "outboundTag": "d",
                }
            ],
            "balancers": [{"tag": "b", "selector": ["d"]}],
        },
    },
    {
        "inbounds": [{"protocol": "http", "port": 8080}],
        "outbounds": [
            {
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": "a.com",
                            "port": 443,
                            "users": [
                                {
                                    "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                                    "alterId": 0,
                                    "security": "auto",
                                }
                            ],
                        }
                    ]
                },
            }
        ],
    },
    {
        "inbounds": [
            {
                "protocol": "masque",
                "port": 443,
                "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u", "pass": "p"}]},
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    },
]

JUNK = [None, True, False, 0, -1, 1e308, "", "x", [], {}, [1, 2], {"a": 1}]
JUNK_KEYS = ["__junk", "prot", "tage", "Port", "settngs"]


def mutate(obj, depth=0):
    if isinstance(obj, dict) and obj:
        k = random.choice(list(obj))
        r = random.random()
        if r < 0.25:
            obj.pop(k, None)
        elif r < 0.5:
            obj[k] = random.choice(JUNK)
        elif r < 0.75 and depth < 3:
            mutate(obj[k], depth + 1)
        else:
            obj[random.choice(JUNK_KEYS)] = random.choice(JUNK)
    elif isinstance(obj, list) and obj:
        i = random.randrange(len(obj))
        r = random.random()
        if r < 0.3:
            obj.pop(i)
        elif r < 0.6:
            obj[i] = random.choice(JUNK)
        elif depth < 3:
            mutate(obj[i], depth + 1)
        else:
            obj.append(random.choice(JUNK))
    return obj


def run_test(text, timeout=20):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    f.write(text)
    f.close()
    try:
        p = subprocess.run(
            [BIN, "-test", "-c", f.name], capture_output=True, text=True, timeout=timeout
        )
        return p.returncode, p.stderr or ""
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    finally:
        os.unlink(f.name)


def fuzz_config(rounds):
    bad = 0
    ran = 0
    for n in range(rounds):
        cfg = json.loads(json.dumps(random.choice(BASE_CONFIGS)))
        for _ in range(random.randint(1, 4)):
            mutate(cfg)
        try:
            text = json.dumps(cfg)
        except ValueError:
            continue  # 变异出循环引用，跳过这一轮
        ran += 1
        code, err = run_test(text)
        if "panicked at" in err:
            bad += 1
            print(f"PANIC #{n}: {err.strip().splitlines()[0]}")
            print(f"  cfg: {text[:300]}")
        elif code == "TIMEOUT":
            bad += 1
            print(f"TIMEOUT #{n}: {text[:300]}")
        elif code not in (0, 23):
            bad += 1
            print(f"EXIT {code} #{n}: {text[:300]}")
    print(f"config: {ran} 个变异配置，异常 {bad}")
    return 1 if bad else 0


PROTO_PORTS = {"socks": 26190, "http": 26191, "vless": 26192, "trojan": 26193, "ss": 26194}

PROTO_CFG = {
    "log": {"loglevel": "warning"},
    "inbounds": [
        {"protocol": "socks", "port": PROTO_PORTS["socks"], "settings": {"auth": "noauth"}},
        {"protocol": "http", "port": PROTO_PORTS["http"], "settings": {}},
        {
            "protocol": "vless",
            "port": PROTO_PORTS["vless"],
            "settings": {
                "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                "decryption": "none",
            },
            "streamSettings": {"network": "ws", "wsSettings": {"path": "/ws"}},
        },
        {
            "protocol": "trojan",
            "port": PROTO_PORTS["trojan"],
            "settings": {"clients": [{"password": "pw"}]},
            "streamSettings": {
                "network": "httpupgrade",
                "httpupgradeSettings": {"path": "/hu"},
            },
        },
        {
            "protocol": "shadowsocks",
            "port": PROTO_PORTS["ss"],
            "settings": {"method": "aes-128-gcm", "password": "x"},
        },
    ],
    "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
}


def send(port, data):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        s.settimeout(0.2)
        s.sendall(data)
        try:
            s.recv(64)
        except OSError:
            pass
        s.close()
    except OSError:
        pass


def fuzz_proto():
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(PROTO_CFG, f)
    f.close()
    log_path = "/tmp/fuzz_robustness_proto.log"
    log = open(log_path, "wb")
    proc = subprocess.Popen([BIN, "run", "-c", f.name], stdout=log, stderr=subprocess.STDOUT)
    try:
        time.sleep(2.0)
        payloads = [
            b"",
            b"\x00",
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Key: AAAA\r\n\r\n",
            b"\x05\x01\x00",
            b"\x05\x02\x00\x01",
            b"\x05\x01\x00\x03\x01a",
            b"\x16\x03\x01\x00\x05hello",
            os.urandom(64),
            os.urandom(1024),
            b"POST /hu HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            + os.urandom(32),
            b"\x00" * 5000,
        ]
        for port in PROTO_PORTS.values():
            for pl in payloads:
                for _ in range(2):
                    send(port, pl)
            for _ in range(2):  # 半截包：发三个字节就挂着
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
                    s.sendall(os.urandom(3))
                    time.sleep(0.1)
                    s.close()
                except OSError:
                    pass
        alive = proc.poll() is None
        time.sleep(0.3)
        log.close()
        text = open(log_path, "rb").read().decode(errors="replace")
        panics = [ln for ln in text.splitlines() if "panicked at" in ln]
        print(f"proto: 进程存活={alive} panic={len(panics)}")
        for ln in panics[:5]:
            print("  " + ln[:160])
        if not alive:
            print(text[-800:])
        return 0 if alive and not panics else 1
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        os.unlink(f.name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["config", "proto"])
    ap.add_argument("--rounds", type=int, default=600)
    ap.add_argument("--seed", type=int, default=20261210)
    args = ap.parse_args()
    random.seed(args.seed)
    if not os.path.exists(BIN):
        print(f"缺 rxray 二进制：{BIN}")
        return 1
    return fuzz_config(args.rounds) if args.mode == "config" else fuzz_proto()


if __name__ == "__main__":
    sys.exit(main())