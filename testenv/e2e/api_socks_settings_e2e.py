#!/usr/bin/env python3
"""socks 入站通过 `xray api adi` 添加时，`settings` 的接受范围。

官方 `infra/conf.SocksServerConfig` 的字段是
`auth(uint32 authType←字符串) / users / accounts / udp / ip / userLevel`，
`accounts` 是 `[]*conf.SocksAccount`；proto 名字段 `authType` / `udpEnabled`
走 `encoding/json` 时被静默忽略。

所以：
- `udpEnabled` 只出现 → 官方接受（当未知键忽略，UDP 仍关）；
- `accounts` 写成对象（proto 的 map 形态）→ 官方在 loader 阶段
  `json: cannot unmarshal object into ... []*conf.SocksAccount` 失败；
- `accounts` 写成 `[{user,pass}]` → 两边都接受。

这里对同一份配置分别起 rxray 与官方，各跑 `api adi`，比 return code 与
stderr 文案；再确认接受的形态端口真的起来、socks 握手正常。

# E2E_PORTS: 由 E2E_PORT_BASE 动态分配
"""
import json
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.path.join(TESTENV, "bin", "xray")
ASSET = os.path.join(TESTENV, "bin")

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


def base_config(api_port):
    return {
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["HandlerService"]},
        "inbounds": [
            {
                "tag": "api-in",
                "listen": "127.0.0.1",
                "port": api_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            }
        ],
        "outbounds": [{"protocol": "freedom"}, {"tag": "api", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]},
    }


def launch(binary, cfg):
    fd, path = tempfile.mkstemp(prefix="socksapi-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(os.path.join(TESTENV, "logs", "socks-api.log"), "ab")
    return subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )


def wait_port(port, proc, secs=12.0):
    end = time.time() + secs
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def api(binary, api_port, *args):
    r = subprocess.run(
        [binary, "api", args[0], f"--server=127.0.0.1:{api_port}", *args[1:]],
        capture_output=True,
        text=True,
        timeout=40,
    )
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def socks_hello(port, secs=5.0):
    """连接并做无认证握手；只要收到 0x05 开头的应答就算端口活着。

    配了 `auth: password` 的入站会回 0x05 0x02（无可接受方法），也算活着。
    """
    end = time.time() + secs
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
                c.sendall(b"\x05\x01\x00")
                rep = c.recv(2)
                return bool(rep) and rep[0] == 0x05
        except OSError:
            time.sleep(0.05)
    return False


CASES = {
    "udp_enabled_only": {"udpEnabled": True},
    "accounts_map": {"auth": "password", "accounts": {"u": "p"}, "udpEnabled": True},
    "auth_type_enum": {"authType": "PASSWORD", "accounts": {"u": "p"}},
    "conf_list": {"auth": "password", "users": [{"user": "u", "pass": "p"}], "udp": True},
    "accounts_list": {"auth": "password", "accounts": [{"user": "u", "pass": "p"}], "udp": True},
}


def run_all(binary, label):
    api_port = free_port()
    proc = launch(binary, base_config(api_port))
    out = {}
    try:
        if not wait_port(api_port, proc):
            check(f"[{label}] api 入站已监听", False)
            return out
        for tag, settings in CASES.items():
            sport = free_port()
            inb = {
                "inbounds": [
                    {
                        "tag": tag,
                        "listen": "127.0.0.1",
                        "port": sport,
                        "protocol": "socks",
                        "settings": settings,
                    }
                ]
            }
            fd, path = tempfile.mkstemp(suffix=".json")
            with os.fdopen(fd, "w") as f:
                json.dump(inb, f)
            rc, stdout, stderr = api(binary, api_port, "adi", path)
            os.unlink(path)
            listening = socks_hello(sport) if rc == 0 else False
            out[tag] = (rc, stderr, listening)
            print(f"  [{label}/{tag}] rc={rc} listening={listening} err={stderr[-120:]!r}")
            api(binary, api_port, "rmi", tag)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        time.sleep(0.2)
    return out


def main():
    os.makedirs(os.path.join(TESTENV, "logs"), exist_ok=True)
    print("== 1. 各形态的 return code 与文案 ==")
    ours = run_all(BIN, "rxray")
    theirs = run_all(OFFICIAL, "official") if os.path.exists(OFFICIAL) else {}
    for tag in CASES:
        if tag not in ours or tag not in theirs:
            continue
        check(
            f"[{tag}] return code 一致（{ours[tag][0]}）",
            ours[tag][0] == theirs[tag][0],
            f"rxray={ours[tag][0]} official={theirs[tag][0]}",
        )
        check(f"[{tag}] stderr 逐字一致", ours[tag][1] == theirs[tag][1], f"rxray={ours[tag][1]!r} official={theirs[tag][1]!r}")

    print("== 2. 被接受的形态端口真的监听、socks 握手正常 ==")
    for tag in ("udp_enabled_only", "conf_list", "accounts_list"):
        if tag in ours:
            check(f"[{tag}] rxray 端口监听且握手正常", ours[tag][2], f"rc={ours[tag][0]}")

    print("== 3. 主配置路径（run -test）文案也一致 ==")
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "s",
                "protocol": "socks",
                "listen": "127.0.0.1",
                "port": free_port(),
                "settings": CASES["accounts_map"],
            }
        ],
        "outbounds": [{"protocol": "freedom"}],
    }
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    # 并行（24 路、2 核 4GB）时官方进程可能在启动早期被调度/内存压力拖死，
    # 输出停在 "Reading config" 那一行，最后一行对不上。配置校验是确定性的，
    # 最多重试 3 轮；仍不一致才判失败（外层 run_e2e 还有串行复跑兜底）。
    lines = {}
    for _attempt in range(3):
        lines = {}
        for binary, label in ((BIN, "rxray"), (OFFICIAL, "official")):
            p = subprocess.run([binary, "run", "-test", "-c", path],
                               capture_output=True, text=True, env=env, timeout=60)
            text = (p.stdout + p.stderr).strip()
            lines[label] = text.splitlines()[-1] if text else ""
        if lines.get("rxray") == lines.get("official"):
            break
        time.sleep(1.0)
    check("run -test 最后一行逐字一致", lines.get("rxray") == lines.get("official"), f"{lines}")
    os.unlink(path)

    print(f"\nSUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())