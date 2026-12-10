#!/usr/bin/env python3
"""批次 351：`dns.script` 的 Build 期互斥校验与启动期脚本准备（官方 = gopher-lua）。

官方口径：
- `infra/conf/dns.go` `DNSConfig.Build`：`script != ""` 时先查互斥（disableFallback /
  disableFallbackIfMatch / enableParallelQuery → 一条文案；任一 server 带 domains / skipFallback /
  finalQuery → 带 server 下标的第二条文案），这条校验排在 `clientIP`、`servers[]` 之前。
- `app/dns` `New` → `xlua.Compile` → `filesystem.ResolveLuaFile`：`base64:`/`base64+gzip:`
  前缀「暂时不可用」；扩展名（大小写不敏感）必须 `.lua`；绝对路径直接读（读不到是
  `open <path>: no such file or directory`）；相对路径按 `XRAY_LOCATION_CONFDIR` →
  `XRAY_LOCATION_CONFIG` → 当前目录 → 可执行文件目录找，都找不到是 `file does not exist`。
  最终错误链是 `Failed to start: main: failed to create server > app/dns: failed to prepare DNS script > <e>`。

本脚本逐条比较 rxray 与官方二进制的 rc / stdout / stderr（去掉横幅、`Reading config`、时间戳），
并额外断言关键文案。最后一条是运行期：脚本存在但 rxray 不执行脚本体，仍按 `servers` 作答。
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

SENT1 = "DNS script cannot be used with disableFallback, disableFallbackIfMatch or enableParallelQuery"
SENT2 = "DNS script cannot be used with domains, skipFallback or finalQuery in server "
EXT = "Lua file extension must be .lua"
UNAVAIL = "common/lua: currently unavailable"
PREP = "main: failed to create server > app/dns: failed to prepare DNS script > "

TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(\.\d+)? ")

ok = 0
fail = 0
procs = []


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def norm(text, tmp):
    out = []
    for line in text.replace(tmp, "<tmp>").splitlines():
        if line.startswith("Xray ") or line == "A unified platform for anti-censorship.":
            continue
        if "infra/conf/serial: Reading config" in line:
            continue
        out.append(TS.sub("<ts> ", line))
    return "\n".join(out)


def write_cfg(obj, tmp, name):
    path = os.path.join(tmp, name)
    with open(path, "w") as f:
        json.dump(obj, f)
    return path


def run_test(binary, path, env_extra):
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    env.pop("XRAY_LOCATION_CONFDIR", None)
    env.pop("XRAY_LOCATION_CONFIG", None)
    env.update(env_extra)
    p = subprocess.run([binary, "run", "-test", "-c", path], capture_output=True, text=True, timeout=60, env=env)
    return p.returncode, p.stdout, p.stderr


def base():
    return {
        "inbounds": [{"port": 1080, "protocol": "socks", "settings": {}}],
        "outbounds": [{"protocol": "freedom"}],
    }


def make_cases(tmp):
    lua = os.path.join(tmp, "ok.lua")
    with open(lua, "w") as f:
        f.write("HandleDNSQuery = function(domain) return nil end\n")
    upper = os.path.join(tmp, "ok.LUA")
    with open(upper, "w") as f:
        f.write("HandleDNSQuery = function(domain) return nil end\n")
    confdir = os.path.join(tmp, "conf")
    os.makedirs(confdir, exist_ok=True)
    with open(os.path.join(confdir, "rel.lua"), "w") as f:
        f.write("HandleDNSQuery = function(domain) return nil end\n")
    return lua, upper, confdir


def cfg_with(dns):
    c = base()
    c["dns"] = dns
    return c


def main():
    tmp = tempfile.mkdtemp(prefix="dns-script-")
    lua, upper, confdir = make_cases(tmp)
    cases = [
        # name, dns 配置, 期望片段（None = Configuration OK）, 额外环境变量
        ("script+disableFallback", cfg_with({"script": lua, "servers": ["1.1.1.1"], "disableFallback": True}), SENT1, {}),
        ("script+disableFallbackIfMatch", cfg_with({"script": lua, "servers": ["1.1.1.1"], "disableFallbackIfMatch": True}), SENT1, {}),
        ("script+enableParallelQuery", cfg_with({"script": lua, "servers": ["1.1.1.1"], "enableParallelQuery": True}), SENT1, {}),
        ("script+server-domains", cfg_with({"script": lua, "servers": [{"address": "1.1.1.1", "domains": ["a.com"]}]}), SENT2 + "0", {}),
        ("script+server-skipFallback", cfg_with({"script": lua, "servers": [{"address": "1.1.1.1", "skipFallback": True}]}), SENT2 + "0", {}),
        ("script+server-finalQuery", cfg_with({"script": lua, "servers": [{"address": "1.1.1.1", "finalQuery": True}]}), SENT2 + "0", {}),
        ("script+server2-domains", cfg_with({"script": lua, "servers": [{"address": "1.1.1.1"}, "2.2.2.2", {"address": "3.3.3.3", "domains": ["b.com"]}]}), SENT2 + "2", {}),
        # 互斥校验比 clientIP 的地址校验更早（官方 Build 顺序）。
        ("script-conflict-before-clientIp", cfg_with({"script": lua, "servers": ["1.1.1.1"], "clientIp": "not-ip", "disableFallback": True}), SENT1, {}),
        ("empty-script+disableFallback", cfg_with({"script": "", "servers": ["1.1.1.1"], "disableFallback": True}), None, {}),
        ("null-script", cfg_with({"script": None, "servers": ["1.1.1.1"], "disableFallback": True}), None, {}),
        ("script-number", cfg_with({"script": 1, "servers": ["1.1.1.1"]}), "Config.dns.script of type string", {}),
        ("script-no-ext", cfg_with({"script": os.path.join(tmp, "x"), "servers": ["1.1.1.1"]}), PREP + EXT, {}),
        ("script-dir", cfg_with({"script": confdir, "servers": ["1.1.1.1"]}), PREP + EXT, {}),
        ("script-abs-missing", cfg_with({"script": os.path.join(tmp, "missing.lua"), "servers": ["1.1.1.1"]}), PREP + "open ", {}),
        ("script-rel-missing", cfg_with({"script": "nope.lua", "servers": ["1.1.1.1"]}), PREP + "file does not exist", {}),
        ("script-base64", cfg_with({"script": "base64:AAAA", "servers": ["1.1.1.1"]}), PREP + UNAVAIL, {}),
        ("script-base64-gzip", cfg_with({"script": "base64+gzip:AAAA", "servers": ["1.1.1.1"]}), PREP + UNAVAIL, {}),
        ("script-ok-abs", cfg_with({"script": lua, "servers": ["1.1.1.1"]}), None, {}),
        ("script-ok-upper-ext", cfg_with({"script": upper, "servers": ["1.1.1.1"]}), None, {}),
        ("script-ok-confdirenv", cfg_with({"script": "rel.lua", "servers": ["1.1.1.1"]}), None, {"XRAY_LOCATION_CONFDIR": confdir}),
        ("script-ok-cwd-rel", cfg_with({"script": "conf/rel.lua", "servers": ["1.1.1.1"]}), None, {}),
    ]

    for name, cfg, expect, env_extra in cases:
        path = write_cfg(cfg, tmp, re.sub(r"[^a-z0-9]+", "-", name) + ".json")
        # `script-ok-cwd-rel` 的路径相对当前目录，必须从 tmp 里跑。
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            rx = run_test(BIN, path, env_extra)
            off = run_test(OFFICIAL, path, env_extra)
        finally:
            os.chdir(cwd)
        rxn = (rx[0], norm(rx[1], tmp), norm(rx[2], tmp))
        ofn = (off[0], norm(off[1], tmp), norm(off[2], tmp))
        check(f"[{name}] rxray 与官方一致", rxn == ofn, f"\n    rx={rxn}\n    of={ofn}")
        if expect is None:
            check(f"[{name}] rxray Configuration OK", "Configuration OK." in rx[1] and rx[0] == 0, f"rc={rx[0]} out={rx[1][-200:]}")
        else:
            check(f"[{name}] rxray 文案含 {expect[:40]}…", expect in rx[1], f"out={rx[1][-300:]}")

    # ---- 运行期：脚本存在时 rxray 不执行脚本体，仍按 servers 作答（官方会用脚本作答，见 KNOWN-DIFF）----
    print("== 运行期：脚本存在仍按 servers 解析 ==")
    socks_port, dns_port = 12485, 15391
    srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "e2e", "dns_server.py"), str(dns_port), "127.0.0.1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(srv)
    cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"script": lua, "servers": [{"address": "127.0.0.1", "port": dns_port}]},
        "inbounds": [{"protocol": "socks", "port": socks_port, "listen": "127.0.0.1", "settings": {"udp": True}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    path = write_cfg(cfg, tmp, "runtime.json")
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    rxr = subprocess.Popen([BIN, "run", "-c", path], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    procs.append(rxr)
    up = False
    end = time.time() + 20
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", socks_port), timeout=0.4)
            s.close()
            up = True
            break
        except OSError:
            time.sleep(0.2)
    answer = ""
    if up:
        try:
            sys.path.insert(0, ROOT)
            from dns_outbound import socks_udp, udp_query  # noqa: E402  （复用 SOCKS5 UDP 辅助）

            ctrl, relay = socks_udp(socks_port)
            try:
                # 正常这一跳是「本机 dns_server 立即回」，几十毫秒；但并行跑时几十个进程
                # 抢 2 个核，默认 6s 都可能读不到回包（32 路时实测偶发 `err timed out`）。
                # 放宽到 20s 只影响「多久算超时」，不改变它该答什么。
                data = udp_query(
                    relay, ("127.0.0.1", dns_port), build_query(0x1234, "example.com"), timeout=20
                )
                answer = ".".join(str(b) for b in data[-4:])
            finally:
                ctrl.close()
        except Exception as e:  # noqa: BLE001
            answer = f"err {e}"
    check("[runtime] 脚本配置下 rxray 仍按 servers 作答", answer == "127.0.0.1", f"answer={answer}")

    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    print(f"\nALLDONE total={ok + fail} fail={fail}")
    return 0 if fail == 0 else 1


def build_query(qid, name):
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)


if __name__ == "__main__":
    raise SystemExit(main())
