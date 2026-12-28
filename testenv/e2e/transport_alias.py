#!/usr/bin/env python3
"""阶段 9-2 验收：transport 别名与 finalmask 的显式拒绝、rawSettings.header 的官方语义。

对应官方 `infra/conf/transport_internet.go`：
- `xhttpSettings` 与 `splithttpSettings` 是同一个 `SplitHTTPConfig`；
- `tcpSettings` 与 `rawSettings` 是同一个 `TCPConfig`；
- `finalmask` 里任何 tcp/udp mask（fragment / header-* / noise / salamander / sudoku /
  xdns / xicmp / mkcp-*）都还没实现 → 必须报错，不能静默忽略；
- 但 `finalmask.quicParams` 已经实现（批次 164），官方 `-test` 也接受它 → 这里要求通过。

用例：
1. 客户端用 `splithttpSettings` 写 xhttp，跑通 socks → vless(xhttp) → 本地 HTTP 源 200；
2. `finalmask.tcp[0].type=fragment` → `-test` 失败且报文含 finalmask；
3. `rawSettings.header.type=http` → `-test` **通过**（官方 26.11.9 实测 Configuration OK，批次 246）；
4. `rawSettings.header.type=none` → `-test` 通过（合法空配置）；
5. `finalmask.quicParams` → `-test` 通过（官方同样接受，对应 quicParams 已实现）。

用法：python3 testenv/transport_alias.py
端口：rx 服务端 12426、rx 客户端 socks 12427、本地源 12428。
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
SERVER_PORT = 12426
SOCKS_PORT = 12427
ORIGIN_PORT = 12428
UUID = "b2c3d4e5-6789-4abc-8def-0123456789ab"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""))


def wait_port(port, timeout=25.0):
    import socket
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def server_config():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": SERVER_PORT,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/x", "mode": "stream-one"}},
            }
        ],
        # 与矩阵里的服务端一致：默认私有 IP 策略会挡 vless 入站打到 127.0.0.1 的源。
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {
                    "finalRules": [
                        {
                            "action": "allow",
                            "ip": [
                                "127.0.0.0/8",
                                "10.0.0.0/8",
                                "172.16.0.0/12",
                                "192.168.0.0/16",
                                "169.254.0.0/16",
                                "::1/128",
                                "fc00::/7",
                                "fe80::/10",
                            ],
                        }
                    ]
                },
            }
        ],
    }


def client_config(transport_key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
    "address": "127.0.0.1",
    "port": SERVER_PORT,
    "id": UUID,
    "encryption": "none"
},
                "streamSettings": {"network": "xhttp", transport_key: {"path": "/x", "mode": "stream-one"}},
            }
        ],
        "routing": {"domainStrategy": "AsIs"},
    }


def run_test_cfg(cfg, workdir, name):
    path = os.path.join(workdir, name)
    with open(path, "w") as f:
        json.dump(cfg, f)
    return subprocess.run([BIN, "run", "-test", "-c", path], capture_output=True, text=True, timeout=20)


def main():
    workdir = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="9-2-transport-")
    os.makedirs(workdir, exist_ok=True)
    if not os.path.exists(BIN):
        print(f"missing binary: {BIN} (run cargo build first)")
        return 2
    for port in (SERVER_PORT, SOCKS_PORT, ORIGIN_PORT):
        if wait_port(port, 0.1):
            print(f"port {port} already in use; stop the stale process first")
            return 2

    origin = subprocess.Popen(
        [sys.executable, "-m", "http.server", str(ORIGIN_PORT), "--bind", "127.0.0.1"],
        cwd=workdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    # 源站是 python 起的，绑端口要一会儿；不等它就先跑 curl 会撞上
    # 「服务端回连 12428 被拒」，而 socks 连接还挂着 → curl 只能等到超时。
    if not wait_port(ORIGIN_PORT, 5.0):
        print("origin http server did not come up")
        origin.kill()
        return 2
    scfg = os.path.join(workdir, "server.json")
    with open(scfg, "w") as f:
        json.dump(server_config(), f)
    server = subprocess.Popen([BIN, "run", "-c", scfg], cwd=workdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ccfg = os.path.join(workdir, "client.json")
    with open(ccfg, "w") as f:
        json.dump(client_config("splithttpSettings"), f)
    client = subprocess.Popen([BIN, "run", "-c", ccfg], cwd=workdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        check("server up", wait_port(SERVER_PORT))
        check("client up", wait_port(SOCKS_PORT))
        rc = subprocess.run(
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--socks5-hostname", f"127.0.0.1:{SOCKS_PORT}", "--noproxy", "",
             f"http://127.0.0.1:{ORIGIN_PORT}/"],
            capture_output=True, text=True, timeout=45,
        )
        check("splithttpSettings alias carries traffic (200)", rc.stdout.strip() == "200", rc.stdout.strip())
    finally:
        for p in (client, server):
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        origin.terminate()
        try:
            origin.wait(timeout=5)
        except subprocess.TimeoutExpired:
            origin.kill()

    # 2) finalmask 显式拒绝
    cfg = client_config("xhttpSettings")
    cfg["outbounds"][0]["streamSettings"]["finalmask"] = {"tcp": [{"type": "fragment", "settings": {}}]}
    p = run_test_cfg(cfg, workdir, "finalmask.json")
    check("finalmask.tcp fragment rejected by -test",
          p.returncode != 0 and "finalmask" in (p.stdout + p.stderr), (p.stdout + p.stderr).strip().splitlines()[-1][:100] if (p.stdout + p.stderr).strip() else "")

    # 3) finalmask.quicParams
    cfg = client_config("xhttpSettings")
    cfg["outbounds"][0]["streamSettings"]["finalmask"] = {"tcp": [], "udp": [], "quicParams": {"congestion": "brutal"}}
    p = run_test_cfg(cfg, workdir, "quicparams.json")
    check("finalmask.quicParams accepted by -test",
          p.returncode == 0 and "Configuration OK." in (p.stdout + p.stderr),
          (p.stdout + p.stderr).strip().splitlines()[-1][:100] if (p.stdout + p.stderr).strip() else "")

    # 4) rawSettings.header.type=http：官方 26.11.9 接受（Configuration OK），rxray 同样放行
    cfg = server_config()
    cfg["inbounds"][0]["streamSettings"] = {"network": "tcp", "rawSettings": {"header": {"type": "http", "request": {"path": ["/"]}}}}
    p = run_test_cfg(cfg, workdir, "raw-http.json")
    check("rawSettings.header.type=http accepted by -test",
          p.returncode == 0 and "Configuration OK." in (p.stdout + p.stderr), "")

    # 5) rawSettings.header.type=none 合法
    cfg = server_config()
    cfg["inbounds"][0]["streamSettings"] = {"network": "tcp", "rawSettings": {"header": {"type": "none"}}}
    p = run_test_cfg(cfg, workdir, "raw-none.json")
    check("rawSettings.header.type=none accepted", p.returncode == 0, (p.stderr or "").strip()[:80])

    fails = [r for r in results if not r[1]]
    print(f"\nSUMMARY: {len(results) - len(fails)} passed, {len(fails)} failed")
    for name, _, detail in fails:
        print(f"  FAILED {name} {detail}")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
