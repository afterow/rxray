#!/usr/bin/env python3
"""批次 463 e2e：observatory 代理出站 alive 覆盖 + 切片计数。

官方 26.11.9 取证（artifacts/logs/b463-forensics-alive.log、b463-forensics-slice.log）：
- 单成员 vless/trojan/ss/vmess/socks/http 经本地 204 探活，官方都打
  `app/observatory: the outbound <tag> is alive:<秒>`，无 dead / no-match。
- 切片计数（官方 app/observatory/observer.go background）：
  * 默认串行（enableConcurrency 缺省/false）：先 sort.Strings，每个 interval 切片只探一个
    成员、探完 sleep 一个 interval，跨轮按字典序轮询。两成员 1s/4.6s 官方仅 5 行 p1→p2 交替；
    三成员 1s/7.4s 为 p1,p2,p3,p1,p2,p3,...（乱序 selector [p3,p1,p2] 也被排成 p1,p2,p3）。
  * enableConcurrency=true：一轮并发探全部成员、等齐后只 sleep 一次，三成员 1s/4.4s 得 15 行
    （5 轮 ×3），轮内完成顺序不定。

本脚本对官方与 rxray 各跑一遍：
1. 六协议（vless/trojan/ss/vmess/socks/http）单成员 alive 整行结构逐字校验；
2. 串行多成员的切片计数与字典序轮询；
3. 并发多成员的每轮全成员计数。

不稳定字段说明：alive 行末尾的探活耗时（如 0.003540261）每次运行、每个二进制都不同，
属于时间戳类不稳定字段，用 `\\d+\\.\\d+` 正则占位；其余前缀与 tag 均整行逐字断言。
"""
import os, concurrent.futures

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time

OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.environ.get("XRAY_LOCATION_ASSET") or os.path.join(ROOT, "bin")
UUID = "b2f3d4c5-1111-2222-3333-444455556666"

ok = 0
fail = 0
FAILS = []


def check(label, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        FAILS.append(f"{label}: {detail}")
        print(f"FAIL {label}: {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http204(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    c.recv(4096)
                    c.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def start(cfg, binary=OFFICIAL):
    d = tempfile.mkdtemp(prefix="b463-")
    f = os.path.join(d, "c.json")
    with open(f, "w") as fh:
        json.dump(cfg, fh)
    return subprocess.Popen([binary, "run", "-c", f],
                            env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), d


def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def server(kind, port):
    if kind == "vless":
        inbound = {"protocol": "vless", "port": port, "listen": "127.0.0.1",
                   "settings": {"clients": [{"id": UUID}], "decryption": "none"}}
    elif kind == "trojan":
        inbound = {"protocol": "trojan", "port": port, "listen": "127.0.0.1",
                   "settings": {"clients": [{"password": "pw"}]}}
    elif kind == "ss":
        inbound = {"protocol": "shadowsocks", "port": port, "listen": "127.0.0.1",
                   "settings": {"method": "aes-128-gcm", "password": "pw"}}
    elif kind == "vmess":
        inbound = {"protocol": "vmess", "port": port, "listen": "127.0.0.1",
                   "settings": {"clients": [{"id": UUID, "alterId": 0}]}}
    elif kind == "socks":
        inbound = {"protocol": "socks", "port": port, "listen": "127.0.0.1", "settings": {}}
    elif kind == "http":
        inbound = {"protocol": "http", "port": port, "listen": "127.0.0.1", "settings": {}}
    else:
        raise ValueError(kind)
    cfg = {"log": {"loglevel": "warning", "access": "none"},
           "inbounds": [inbound],
           "outbounds": [{"protocol": "freedom",
                          "settings": {"finalRules": [{"action": "allow"}]}}]}
    p, _ = start(cfg)
    assert wait_port(port), f"server {kind} on {port} not up"
    return p


def client_outbound(kind, tag, port):
    if kind == "vless":
        return {"protocol": "vless", "tag": tag,
                "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                        "users": [{"id": UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp"}}
    if kind == "trojan":
        return {"protocol": "trojan", "tag": tag,
                "settings": {"servers": [{"address": "127.0.0.1", "port": port, "password": "pw"}]},
                "streamSettings": {"network": "tcp"}}
    if kind == "ss":
        return {"protocol": "shadowsocks", "tag": tag,
                "settings": {"servers": [{"address": "127.0.0.1", "port": port,
                                          "method": "aes-128-gcm", "password": "pw"}]}}
    if kind == "vmess":
        return {"protocol": "vmess", "tag": tag,
                "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                                        "users": [{"id": UUID, "security": "auto"}]}]},
                "streamSettings": {"network": "tcp"}}
    if kind == "socks":
        return {"protocol": "socks", "tag": tag,
                "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}
    if kind == "http":
        return {"protocol": "http", "tag": tag,
                "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}
    raise ValueError(kind)


def run_client(binary, outbounds, selector, probe, interval="2s", duration=5.2,
               concurrency=None):
    logd = tempfile.mkdtemp(prefix="b463-cli-")
    logp = os.path.join(logd, "e.log")
    obs = {"subjectSelector": selector, "probeURL": probe, "probeInterval": interval}
    if concurrency is not None:
        obs["enableConcurrency"] = concurrency
    cfg = {
        "log": {"loglevel": "info", "access": "none", "error": logp},
        "observatory": obs,
        "inbounds": [{"protocol": "socks", "port": free_port(), "listen": "127.0.0.1"}],
        "outbounds": outbounds,
    }
    p, _ = start(cfg, binary)
    time.sleep(duration)
    p.terminate()
    try:
        p.wait(6)
    except subprocess.TimeoutExpired:
        p.kill()
    text = open(logp).read() if os.path.exists(logp) else ""
    return [l[l.index("app/observatory:"):] for l in text.splitlines()
            if "app/observatory:" in l]


def run_pair(outbounds, selector, probe, **kwargs):
    """官方与 rxray 使用独立客户端进程，并行经过同一个语义观察窗。"""
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = {
            name: pool.submit(run_client, binary, outbounds, selector, probe, **kwargs)
            for name, binary in (("官方", OFFICIAL), ("rxray", RXRAY))
        }
        return {name: future.result() for name, future in futures.items()}


# alive 行：末尾探活秒数为不稳定浮点，用 \d+\.\d+ 占位；前缀与 tag 逐字。
ALIVE_RE = re.compile(r"^app/observatory: the outbound (?P<tag>\S+) is alive:\d+\.\d+$")
SEC_RE = re.compile(r":\d+\.\d+$")


def alive_tags(lines):
    tags = []
    for l in lines:
        m = ALIVE_RE.match(l)
        if m:
            tags.append(m.group("tag"))
    return tags


def norm_secs(line):
    return SEC_RE.sub(":<secs>", line)


def main():
    probe_port = free_port()
    probe_srv = http204(probe_port)
    probe = f"http://127.0.0.1:{probe_port}/generate_204"
    servers = {}
    try:
        for kind in ("vless", "trojan", "ss", "vmess", "socks", "http"):
            port = free_port()
            servers[kind] = (server(kind, port), port)
            check(f"服务端 {kind} 起来", wait_port(port))

        # ---------- A. 六协议单成员 alive 覆盖 ----------
        for kind in ("vless", "trojan", "ss", "vmess", "socks", "http"):
            results = run_pair(
                [client_outbound(kind, "p1", servers[kind][1])],
                ["p1"], probe, interval="2s", duration=5.2)
            for name in ("官方", "rxray"):
                lines = results[name]
                alive = [l for l in lines if " is alive:" in l]
                check(f"{kind}/{name} 有 alive 行", bool(alive), f"lines={len(lines)}")
                check(f"{kind}/{name} alive 整行结构",
                      all(ALIVE_RE.match(l) and ALIVE_RE.match(l).group("tag") == "p1"
                          for l in alive), alive[:1])
                check(f"{kind}/{name} 无 dead", not any(" is dead" in l for l in lines))
                check(f"{kind}/{name} 无 no-match",
                      not any("no outbound matches" in l for l in lines))
            # 去掉不稳定秒数后，官方与 rxray 的 alive 行逐字一致（取各自第一条）。
            oa = [l for l in results["官方"] if " is alive:" in l]
            ra = [l for l in results["rxray"] if " is alive:" in l]
            check(f"{kind} 官方/rxray alive 归一化逐字一致",
                  bool(oa) and bool(ra) and norm_secs(oa[0]) == norm_secs(ra[0]),
                  f"\no={oa[:1]}\nr={ra[:1]}")

        # ---------- B. 切片计数（vless 服务端，三成员指向同一官方服务端） ----------
        vport = servers["vless"][1]
        three = [client_outbound("vless", t, vport) for t in ("p1", "p2", "p3")]
        two = [client_outbound("vless", "p1", vport), client_outbound("vless", "p2", vport)]

        # B1 串行三成员：默认（无 enableConcurrency），每切片一个、字典序轮询。
        results = run_pair(three, ["p1", "p2", "p3"], probe,
                           interval="1s", duration=4.6)
        for name in ("官方", "rxray"):
            lines = results[name]
            tags = alive_tags(lines)
            check(f"串行3/{name} alive 计数在窗口内", 3 <= len(tags) <= 7, f"n={len(tags)}")
            cycle = ["p1", "p2", "p3"]
            ordered = all(tags[i] == cycle[i % 3] for i in range(len(tags)))
            check(f"串行3/{name} 字典序循环轮询", ordered and tags and tags[0] == "p1",
                  f"tags={tags}")
            check(f"串行3/{name} 无 dead/no-match",
                  not any(" is dead" in l or "no outbound matches" in l for l in lines))

        # B2 串行两成员：p1→p2 交替。
        results = run_pair(two, ["p1", "p2"], probe,
                           interval="1s", duration=4.6)
        for name in ("官方", "rxray"):
            lines = results[name]
            tags = alive_tags(lines)
            check(f"串行2/{name} alive 计数在窗口内", 3 <= len(tags) <= 7, f"n={len(tags)}")
            alternates = all(tags[i] == ("p1" if i % 2 == 0 else "p2") for i in range(len(tags)))
            check(f"串行2/{name} p1/p2 交替且首条 p1", alternates and tags and tags[0] == "p1",
                  f"tags={tags}")
            check(f"串行2/{name} 无 dead/no-match",
                  not any(" is dead" in l or "no outbound matches" in l for l in lines))

        # B3 并发三成员：enableConcurrency=true，每轮全成员，总数 ≈ 轮数×3。
        results = run_pair(three, ["p1", "p2", "p3"], probe,
                           interval="1s", duration=3.8, concurrency=True)
        for name in ("官方", "rxray"):
            lines = results[name]
            tags = alive_tags(lines)
            check(f"并发3/{name} 总 alive 数 >= 3 轮×3", len(tags) >= 9, f"n={len(tags)}")
            per = {t: tags.count(t) for t in ("p1", "p2", "p3")}
            check(f"并发3/{name} 每个成员至少 3 行", all(c >= 3 for c in per.values()), str(per))
            check(f"并发3/{name} 无 dead/no-match",
                  not any(" is dead" in l or "no outbound matches" in l for l in lines))
    finally:
        for p, _ in servers.values():
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        probe_srv.close()

    print(f"RESULT ok={ok} fail={fail}")
    for f in FAILS:
        print("  " + f)
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
