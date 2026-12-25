#!/usr/bin/env python3
# E2E_PORTS: 26611-26619
"""wireguard 出站的 `allowedIPs` 过滤：官方把它当 netstack 路由表，越界目标「连上但无数据」。

官方 `proxy/wireguard/client.go` 把每条 `allowed_ip` 直接写进 wireguard-go 的 UAPI
（`route_allowed_ips=true`），于是内层目的地必须命中某个 peer 的 `allowedIPs` 才有路由；
越界时 `DialContext` 会一直挂住：SOCKS 侧已经回过 `REP=0`（连接已建立），但一个字节都
不会进隧道，也不报错、不关连接。rxray 早期无视该字段，任何目标都照发，属于真实差异。

断言点：
  1. `allowedIPs: ["fd00::/8"]` 覆盖目标 → 隧道内 TCP 正常收到 `wg-tcp-ok`（正向对照，
     防止「一律拒绝」式的假通过）；
  2. `allowedIPs: ["10.0.0.0/8"]` 与目标 `[fd00::1]:80` 不匹配 → SOCKS `REP=0`、2.5s 内
     无任何数据（静默挂住）；
  3. 完全不给 `allowedIPs` → 同上（官方无路由）；
  4. 以上三条 rxray 与官方 xray 结论逐条一致。
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wireguard_outbound_v6_e2e as v6  # noqa: E402  （复用密钥/对端/收发工具）

ROOT = v6.ROOT
BIN = v6.BIN
OFFICIAL = v6.OFFICIAL
GO_PEER = v6.GO_PEER
SOCKS_PORT = 26611
RESTART_PORT = 26613
TCP_TARGET = ("fd00::1", 80)

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name}" + (f"  [{detail}]" if detail else ""))


def build_cfg(secret, go_pub, go_port, allowed, port=SOCKS_PORT):
    peer = {
        "publicKey": go_pub,
        "endpoint": f"127.0.0.1:{go_port}",
    }
    if allowed is not None:
        peer["allowedIPs"] = allowed
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }
        ],
        "outbounds": [
            {
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": secret,
                    "address": ["fd00::2/128"],
                    "peers": [peer],
                    "mtu": 1420,
                },
            }
        ],
    }


def socks_connect(port=SOCKS_PORT):
    """返回 (连接, REP 码)：REP 非 0 时连接已关，返回 None。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=20)
    s.sendall(b"\x05\x01\x00")
    if v6.recv_exact(s, 2) != b"\x05\x00":
        s.close()
        return None, None
    s.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, TCP_TARGET[0]) + struct.pack("!H", TCP_TARGET[1]))
    rep = v6.recv_exact(s, 4)
    if len(rep) < 2:
        s.close()
        return None, None
    code = rep[1]
    if code != 0:
        s.close()
        return None, code
    atyp = rep[3]
    if atyp == 1:
        v6.recv_exact(s, 4 + 2)
    elif atyp == 4:
        v6.recv_exact(s, 16 + 2)
    else:
        n = v6.recv_exact(s, 1)
        v6.recv_exact(s, (n[0] if n else 0) + 2)
    return s, code


def wait_up(port, deadline=15):
    end = time.time() + deadline
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def port_busy(port):
    """端口被上一轮残留进程占着时，本用例会「两侧同时连不上」，要提前点明。"""
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def run_case(label, binary, cfg_path, log_path, expect_data, port=SOCKS_PORT):
    """跑一次：返回 (REP 码, 是否拿到 wg-tcp-ok, 连接是否被对端关闭)。"""
    if port_busy(port):
        check(f"{label} 端口 {port} 未被占用", False, f"先 pkill -f '{binary} run' 再重跑")
        return None, False, False
    errlog = open(log_path, "w")
    proc = subprocess.Popen([binary, "run", "-c", cfg_path], stdout=errlog, stderr=errlog, text=True)
    try:
        if not wait_up(port):
            return None, False, False
        s, code = socks_connect(port)
        if s is None:
            return code, False, False
        s.settimeout(2.5)
        data = b""
        closed = False
        end = time.time() + 2.5
        while time.time() < end:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            except OSError:
                break
            if not chunk:
                closed = True
                break
            data += chunk
            if b"wg-tcp-ok" in data:
                break
        s.close()
        got = b"wg-tcp-ok" in data
        if expect_data:
            check(f"{label} 正向对照拿到 wg-tcp-ok", got)
        else:
            check(f"{label} REP=0（连接已建立）", code == 0, f"REP={code}")
            check(f"{label} 2.5s 内无任何数据", data == b"", f"data={data[:40]!r}")
            check(f"{label} 连接未被关闭（静默挂住）", not closed)
        return code, got, closed
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        errlog.close()
        log = open(log_path, errors="replace").read()
        check(f"{label} 无 panic", "panicked" not in log, log[-200:])


def main():
    for path, what in ((BIN, "rxray"), (OFFICIAL, "官方 xray"), (GO_PEER, "wireguard-go 对端")):
        if not os.path.exists(path):
            print(f"缺少{what}：{path}")
            return 1

    os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="wg-allowedips-")
    secret, our_pub = v6.gen_key()

    cases = [
        ("[1] allowedIPs 覆盖目标（fd00::/8）", ["fd00::/8"], True),
        ("[2] allowedIPs 与目标不匹配（10.0.0.0/8）", ["10.0.0.0/8"], False),
        # 官方 `infra/conf/wireguard.go:50`：allowedIPs 缺省补 `0.0.0.0/0` + `::0/0`，全放行
        ("[3] 完全不给 allowedIPs（官方补默认全放行）", None, True),
    ]
    results = {}
    for idx, (title, allowed, expect_data) in enumerate(cases):
        # 每个用例起一套独立对端：wireguard-go 的内存假 TUN 只服务有限条 flow，
        # 复用同一 peer 连跑三轮时后面几轮会「两侧同时拿不到数据」，看起来像被测代码坏了。
        peer, go_port, go_pub = v6.start_peer(
            our_pub, os.path.join(ROOT, "logs", f"wireguard-allowedips-peer-{idx}.log")
        )
        if peer is None:
            check(f"{title}：wireguard-go 对端起不来", False)
            continue
        cfg = build_cfg(secret, go_pub, go_port, allowed, port=SOCKS_PORT + idx * 2)
        cfg_path = os.path.join(workdir, f"case{idx}.json")
        with open(cfg_path, "w") as f:
            json.dump(cfg, f, indent=2)
        r = subprocess.run([BIN, "run", "-test", "-c", cfg_path], capture_output=True, text=True)
        check(f"{title}：rxray -test 通过", r.returncode == 0, (r.stdout + r.stderr).strip()[-200:])
        print(title)

        res = {}
        for label, binary in (("rxray", BIN), ("official", OFFICIAL)):
            log_path = os.path.join(ROOT, "logs", f"wireguard-allowedips-{idx}-{label}.log")
            res[label] = run_case(label, binary, cfg_path, log_path, expect_data, port=SOCKS_PORT + idx * 2)
        check(
            f"{title}：rxray 与官方结论一致",
            res["rxray"] == res["official"],
            f"rxray={res['rxray']} official={res['official']}",
        )
        results[idx] = res
        peer.kill()
        peer.wait()

    print(f"\n结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
