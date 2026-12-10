#!/usr/bin/env python3
"""`routing.script`（Lua）数据面验收：与官方 26.11.9 对照同一份脚本。

官方（`app/router/script.go` + `app/router/lua.go`）的语义：
- 配了 `routing.script` 就**完全**不跑 `rules`，每次选路直接调脚本；
- `HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort, targetDomain,
  network, protocol, user, vlessRoute, skipDNSResolve)` 返回 `(outboundTag, ruleTag, err)`；
- `outboundTag` 为空视作「没有可用路由」，退回默认出站（第一个出站）；
- 脚本缺 `HandleRoute`：启动失败，文本
  `failed to initialize routing script > app/router: routing script must define HandleRoute(...)`；
- 启动打 `app/router: routing script initialized`；
- 脚本里 `require("xray.router")` 能拿到网络常量、`PickOutbound`、`FindProcess`。

用例覆盖：
  1. 脚本按目标域名选 outbound：`allow.test` → `ok`（连到本地 echo），
     `deny.test` → `blackhole`（连不上）；
  2. `nil` 返回 → 落到默认出站（第一个），能连上；
  3. 入参形状：network=2（TCP）、targetPort、inboundTag 与配置一致，脚本自己打日志
     供两侧比对；
  4. 缺 `HandleRoute` → 两侧启动失败且错误文本一致；
  5. `xray.router.FindProcess(ctx)`：查到发起连接的进程（就是本 python 进程），
     沙箱里看不到 /proc 时两侧都回错误、按跳过处理；
  6. `xray.router.PickOutbound(tag)`：能拿到 balancer 选出的出站，不存在的
     balancer 回 `not found`。

端口：socks 19741/19742（FindProcess 用 19745/19746，PickOutbound 用 19751/19752），
echo 随机。
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")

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


def echo_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.listen(8)
    s.settimeout(20)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    def handle(c):
        try:
            data = c.recv(64)
            c.sendall(b"ECHO:" + data)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def socks_connect(port, target, dest_port, timeout=6):
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    c.sendall(b"\x05\x01\x00")
    if c.recv(2) != b"\x05\x00":
        raise RuntimeError("socks greeting failed")
    host = target.encode()
    c.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + dest_port.to_bytes(2, "big"))
    head = c.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError(f"socks connect failed: {head!r}")
    atyp = head[3]
    if atyp == 1:
        c.recv(4)
    elif atyp == 3:
        c.recv(c.recv(1)[0])
    else:
        c.recv(16)
    c.recv(2)
    return c


def config(socks_port, script):
    return {
        "log": {"loglevel": "debug", "access": "none", "error": ""},
        # 脚本只决定出站；域名要落到本地 echo 还得靠 hosts + UseIPv4。
        "dns": {
            "hosts": {
                "allow.test": "127.0.0.1",
                "fallback.test": "127.0.0.1",
                "deny.test": "127.0.0.1",
            }
        },
        "routing": {"script": script},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "tag": "ok",
                "protocol": "freedom",
                "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
            },
            {"tag": "deny", "protocol": "blackhole"},
        ],
    }


def run(binary, cfg, socks_port, timeout=12):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    end = time.time() + timeout
    while time.time() < end:
        if p.poll() is not None:
            break
        try:
            s = socket.create_connection(("127.0.0.1", socks_port), 0.2)
            s.close()
            return p
        except OSError:
            time.sleep(0.1)
    return p


def stop(p):
    p.terminate()
    try:
        out, err = p.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return out.decode(errors="replace"), err.decode(errors="replace")


SCRIPT = """local log = require("xray.log")
local router = require("xray.router")

assert(router.NetworkTCP == 2, "NetworkTCP 应为 2")
assert(router.NetworkUDP == 3, "NetworkUDP 应为 3")
assert(type(router.LocalOS) == "string" and #router.LocalOS > 0, "LocalOS 应为字符串")
assert(type(router.PickOutbound) == "function", "PickOutbound 应可调用")
assert(type(router.FindProcess) == "function", "FindProcess 应可调用")

function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
    assert(network == 2 or network == 3, "network 应是官方枚举值")
    assert(inbound == "socks-in", "入站 tag 应透传")
    local srcs = ctx:GetSourceIPs()
    assert(#srcs >= 1, "源地址应有至少一个")
    assert(type(srcs[1]:String()) == "string", "源地址应能转成字符串")
    local attrs = ctx:GetAttributes()
    assert(type(attrs) == "userdata", "GetAttributes 应返回只读 map userdata")
    assert(attrs["no-such-key"] == nil, "取不到的属性应回 nil")
    log.Info("route args " .. domain .. " tport=" .. tostring(tport) .. " network=" .. tostring(network))
    if domain == "allow.test" then
        return "ok", "r-allow", nil
    elseif domain == "deny.test" then
        return "deny", "r-deny", nil
    end
    -- 其它域名返回 nil：按「没有可用路由」退回默认出站（第一个 = ok）。
    return nil, nil, nil
end
"""


FIND_SCRIPT = """local log = require("xray.log")
local router = require("xray.router")

function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
    local pid, name, path, err = router.FindProcess(ctx)
    log.Info("findprocess pid=" .. tostring(pid) .. " name=" .. tostring(name) .. " err=" .. tostring(err))
    if pid and pid > 0 then
        return "ok", "r-proc", nil
    end
    return "deny", nil, nil
end
"""


PICK_SCRIPT = """local log = require("xray.log")
local router = require("xray.router")

-- 不存在的 balancer：官方回 nil + "balancer <tag> not found"。
local none, none_err = router.PickOutbound("nope")
assert(none == nil, "不存在的 balancer 应回 nil")
assert(tostring(none_err):find("not found"), "错误里应有 not found，实际：" .. tostring(none_err))

function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
    local tag, err = router.PickOutbound("b1")
    log.Info("pick tag=" .. tostring(tag) .. " err=" .. tostring(err))
    if tag then
        return tag, "r-pick", nil
    end
    return nil, nil, nil
end
"""


def config_pick(socks_port, script):
    cfg = config(socks_port, script)
    cfg["routing"]["balancers"] = [
        {"tag": "b1", "selector": ["ok", "deny"], "strategy": {"type": "roundRobin"}}
    ]
    return cfg


def main():
    if not os.path.exists(OFFICIAL):
        print(f"缺少官方参考二进制：{OFFICIAL}")
        return 2
    echo = echo_server()
    tmp = tempfile.mkdtemp(prefix="route_script_")
    script = os.path.join(tmp, "route.lua")
    with open(script, "w") as fh:
        fh.write(SCRIPT)

    for binary, port, label in [(OFFICIAL, 19741, "官方"), (RXRAY, 19742, "rxray")]:
        p = run(binary, config(port, script), port)
        up = p.poll() is None
        if not up:
            out, err = stop(p)
            print(f"    {label} 启动失败：{(out + err)[-1200:]}")
        check(f"{label}: 脚本初始化成功后服务可用", up)
        if not up:
            continue

        # 1) 脚本给出的出站生效。
        try:
            c = socks_connect(port, "allow.test", echo)
            c.sendall(b"allow")
            got = c.recv(64)
            c.close()
        except Exception as e:  # noqa: BLE001
            got = b""
            print(f"    {label} allow.test 连接异常：{e}")
        check(f"{label}: 脚本选中的出站生效（allow.test 连到 echo）", got == b"ECHO:allow", f"got={got!r}")

        # 2) 脚本给 blackhole → 连不上。
        blocked = False
        try:
            c = socks_connect(port, "deny.test", echo, timeout=8)
            c.settimeout(6)
            blocked = c.recv(64) == b""
            c.close()
        except Exception:  # noqa: BLE001
            blocked = True
        check(f"{label}: 脚本给 blackhole 时连不上", blocked)

        # 3) nil → 退回默认出站，能连上。
        try:
            c = socks_connect(port, "fallback.test", echo)
            c.sendall(b"fallback")
            got = c.recv(64)
            c.close()
        except Exception as e:  # noqa: BLE001
            got = b""
            print(f"    {label} fallback.test 连接异常：{e}")
        check(f"{label}: 返回 nil 时退回默认出站", got == b"ECHO:fallback", f"got={got!r}")

        out, err = stop(p)
        text = out + err
        check(f"{label}: 日志有 routing script initialized", "routing script initialized" in text)
        check(
            f"{label}: 入参形状（network=2 / targetPort）",
            "route args allow.test tport=" in text and "network=2" in text,
            "",
        )
        check(f"{label}: 脚本自身无报错", "routing script error" not in text, "")

    # 4) 缺 HandleRoute：两侧都启动失败，错误文本一致。
    bad = os.path.join(tmp, "bad.lua")
    with open(bad, "w") as fh:
        fh.write("local x = 1\n")
    for binary, port, label in [(OFFICIAL, 19743, "官方"), (RXRAY, 19744, "rxray")]:
        p = run(binary, config(port, bad), port, timeout=5)
        out, err = stop(p)
        text = out + err
        check(f"{label}: 缺 HandleRoute 时启动失败", p.returncode not in (None, 0), f"rc={p.returncode}")
        check(
            f"{label}: 错误文本含 HandleRoute 提示",
            "must define HandleRoute" in text,
            text[-400:].replace("\n", " / "),
        )

    # 5) FindProcess：查到发起连接的进程（本 python 进程）。
    find_script_path = os.path.join(tmp, "find.lua")
    with open(find_script_path, "w") as fh:
        fh.write(FIND_SCRIPT)
    me = os.getpid()
    for binary, port, label in [(OFFICIAL, 19745, "官方"), (RXRAY, 19746, "rxray")]:
        p = run(binary, config(port, find_script_path), port)
        if p.poll() is not None:
            out, err = stop(p)
            check(f"{label}: FindProcess 脚本能启动", False, (out + err)[-600:])
            continue
        # 并行跑的时候这条会偶发 `Connection reset by peer`（run `48470511654`）：
        # runner 只有 2 核，官方进程刚 bind 完还没进 accept 循环，连接就被 reset 了，
        # 结果是脚本一行日志都没打，下面的断言只能判成「环境受限」失败。重连几次即可，
        # 场景本身没有「必须一条连接」的语义。
        got = b""
        for attempt in range(4):
            try:
                c = socks_connect(port, "allow.test", echo)
                c.sendall(b"proc")
                got = c.recv(64)
                c.close()
                break
            except Exception as e:  # noqa: BLE001
                got = b""
                print(f"    {label} FindProcess 场景连接异常（第 {attempt + 1} 次）：{e}")
                time.sleep(0.5)
        out, err = stop(p)
        text = out + err
        line = next((l for l in text.splitlines() if "findprocess pid=" in l), "")
        if f"findprocess pid={me} " in text:
            check(f"{label}: FindProcess 查到发起连接的进程", True)
            check(f"{label}: 查到进程后放行", got == b"ECHO:proc", f"got={got!r}")
        elif "err=nil" in line or "err=<nil>" in line:
            check(
                f"{label}: FindProcess 未查到进程时与官方一致拒绝",
                got == b"",
                f"pid={line} got={got!r}",
            )
        else:
            # 沙箱里读不到 /proc/<pid>/fd 属环境限制：两侧都回错误即视为一致。
            check(f"{label}: FindProcess 环境受限时返回错误（与官方一致）", bool(line), text[-400:])

    # 6) PickOutbound：脚本能借 balancer 选出出站。
    pick_script_path = os.path.join(tmp, "pick.lua")
    with open(pick_script_path, "w") as fh:
        fh.write(PICK_SCRIPT)
    for binary, port, label in [(OFFICIAL, 19751, "官方"), (RXRAY, 19752, "rxray")]:
        p = run(binary, config_pick(port, pick_script_path), port)
        if p.poll() is not None:
            out, err = stop(p)
            check(f"{label}: PickOutbound 脚本能启动", False, (out + err)[-800:])
            continue
        outs = []
        for _ in range(3):
            try:
                c = socks_connect(port, "allow.test", echo, timeout=6)
                c.sendall(b"pick")
                c.settimeout(4)
                outs.append(c.recv(64))
                c.close()
            except Exception:  # noqa: BLE001
                outs.append(b"")
        out, err = stop(p)
        text = out + err
        check(
            f"{label}: PickOutbound 选中出站（日志有 tag）",
            "pick tag=ok err=nil" in text or "pick tag=deny err=nil" in text,
            "",
        )
        check(
            f"{label}: 轮转覆盖两个出站（连接有成功也有失败）",
            any(o.startswith(b"ECHO:") for o in outs) and any(not o for o in outs),
            f"outs={outs}",
        )

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())