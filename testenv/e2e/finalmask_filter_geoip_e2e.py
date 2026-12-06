#!/usr/bin/env python3
"""finalmask.filter 的 GeoIP 规则与多 filter 链（批次 482）。

官方 `transport/internet/finalmask/filter` 用 `geodata.IPReg.BuildIPMatcher`
编译 `allowedSourceIPs` / `blockedSourceIPs`，因此支持 `geoip:<code>`、
`ext:<file>:<code>` 与 `!` 反向前缀；一条链里出现多个 `filter` 时官方把每个
包一层 listener，等价于逐层过筛（逻辑与）。

断言：
  1. `blockedSourceIPs: ["geoip:cn"]` 放行本机来源（127/8 不在 CN）；
  2. `allowedSourceIPs: ["geoip:cn"]` 拒绝本机来源；
  3. 两条 filter 叠加（allowed 0.0.0.0/0 + blocked 127/8）→ 拒绝；
  4. 两条 filter 叠加（blocked geoip:cn + allowed 127/8）→ 放行；
  5. 未知 GeoIP code 的报错文案与官方二进制逐字一致；
  6. 多 filter 的配置在 `-test` 下与官方一样通过。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.path.join(TESTENV, "bin", "xray")
ASSET = os.path.join(TESTENV, "bin")
PW = "p"

ok = 0
fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def chain(filters):
    """把若干个 filter settings 拼成 tcp 链（按官方语义逐个包一层）。"""
    return {"tcp": [{"type": "filter", "settings": s} for s in filters]}


def inbound_cfg(port, filters):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "ss-in",
                "protocol": "shadowsocks",
                "listen": "127.0.0.1",
                "port": port,
                "settings": {"method": "aes-256-gcm", "password": PW},
                "streamSettings": {"network": "tcp", "finalmask": chain(filters)},
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]},
            }
        ],
    }


def client_cfg(port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "settings": {},
            }
        ],
        "outbounds": [
            {
                "tag": "ss-out",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": "127.0.0.1",
                            "port": port,
                            "method": "aes-256-gcm",
                            "password": PW,
                        }
                    ]
                },
            }
        ],
    }


def echo_server(port, ready):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(10)
    ready.set()

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def socks_connect(host, port, socks_port, timeout=8):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks CONNECT 被拒: {rep.hex()}")
    return s


def run_case(label, filters, expect_blocked):
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    port, socks_port, echo_port = free_port(), free_port(), free_port()
    ready = threading.Event()
    echo = echo_server(echo_port, ready)
    ready.wait(3)
    logs = os.path.join(TESTENV, "logs")
    os.makedirs(logs, exist_ok=True)
    srv_log = open(os.path.join(logs, f"filtergeoip-{label}-srv.log"), "w")
    cli_log = open(os.path.join(logs, f"filtergeoip-{label}-cli.log"), "w")
    srv = subprocess.Popen(
        [BIN, "run", "-c", write_cfg(inbound_cfg(port, filters))],
        stdout=srv_log, stderr=srv_log, text=True, env=env,
    )
    cli = None
    try:
        if not wait_port(port):
            check(f"[{label}] 服务端已监听", False)
            return
        cli = subprocess.Popen(
            [BIN, "run", "-c", write_cfg(client_cfg(port, socks_port))],
            stdout=cli_log, stderr=cli_log, text=True, env=env,
        )
        if not wait_port(socks_port):
            check(f"[{label}] 客户端 socks 已监听", False)
            return
        time.sleep(0.4)
        got = b""
        try:
            s = socks_connect("127.0.0.1", echo_port, socks_port)
            s.sendall(b"geoip-filter-ok\n")
            s.settimeout(5)
            got = s.recv(64)
            s.close()
        except Exception:  # noqa: BLE001
            got = b""
        if expect_blocked:
            check(f"[{label}] 被 filter 拒绝（无回显）", got != b"geoip-filter-ok\n", repr(got))
        else:
            check(f"[{label}] 隧道回显正确", got == b"geoip-filter-ok\n", repr(got))
    finally:
        for proc in (cli, srv):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        echo.close()
        srv_log.close()
        cli_log.close()
        time.sleep(0.3)


def official_error(bin_path, cfg_path):
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    p = subprocess.run(
        [bin_path, "run", "-test", "-c", cfg_path],
        capture_output=True, text=True, env=env, timeout=40,
    )
    out = p.stdout + p.stderr
    idx = out.find('invalid "')
    return out[idx:].strip().splitlines()[0] if idx >= 0 else ""


def test_config_errors():
    cfg = write_cfg(inbound_cfg(free_port(), [{"blockedSourceIPs": ["geoip:zzz"]}]))
    ours = official_error(BIN, cfg)
    theirs = official_error(OFFICIAL, cfg) if os.path.exists(OFFICIAL) else ""
    check("未知 GeoIP code 报文与官方逐字一致", theirs != "" and ours == theirs, f"ours={ours!r} theirs={theirs!r}")

    cfg = write_cfg(
        inbound_cfg(
            free_port(),
            [{"allowedSourceIPs": ["geoip:cn"]}, {"blockedSourceIPs": ["10.0.0.0/8"]}],
        )
    )
    p = subprocess.run(
        [BIN, "run", "-test", "-c", cfg],
        capture_output=True, text=True, env=dict(os.environ, XRAY_LOCATION_ASSET=ASSET), timeout=40,
    )
    check("多 filter 链在 -test 下通过", "Configuration OK." in (p.stdout + p.stderr), p.stdout + p.stderr)
    if os.path.exists(OFFICIAL):
        q = subprocess.run(
            [OFFICIAL, "run", "-test", "-c", cfg],
            capture_output=True, text=True, env=dict(os.environ, XRAY_LOCATION_ASSET=ASSET), timeout=40,
        )
        check("同一配置官方也通过", "Configuration OK." in (q.stdout + q.stderr))


def main():
    print("== 1. blocked=geoip:cn 放行本机来源 ==")
    run_case("blocked-cn", [{"blockedSourceIPs": ["geoip:cn"]}], False)
    print("== 2. allowed=geoip:cn 拒绝本机来源 ==")
    run_case("allowed-cn", [{"allowedSourceIPs": ["geoip:cn"]}], True)
    print("== 3. 两条 filter 叠加：allowed 全放 + blocked 127/8 ==")
    run_case(
        "two-layers",
        [{"allowedSourceIPs": ["0.0.0.0/0"]}, {"blockedSourceIPs": ["127.0.0.0/8"]}],
        True,
    )
    print("== 4. 两条 filter 叠加：blocked geoip:cn + allowed 127/8 ==")
    run_case(
        "two-layers-allow",
        [{"blockedSourceIPs": ["geoip:cn"]}, {"allowedSourceIPs": ["127.0.0.0/8"]}],
        False,
    )
    print("== 5. 配置期报错与多 filter 校验 ==")
    test_config_errors()
    print(f"SUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())