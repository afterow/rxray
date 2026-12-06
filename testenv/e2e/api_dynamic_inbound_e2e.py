#!/usr/bin/env python3
"""批次 471：`xray api adi` 动态添加入站要真的开始监听。

官方 `handlerServer.AddInbound` 只做两件事：`AddHandler` 到 inbound manager，然后
manager 立刻 `Start()` 这个 handler —— 端口当场可连。rxray 早先只把条目塞进 API
快照（`lsi` 里看得到 `dyn`），端口根本没人听，`adi` 等于写了个假的。

这里对同一份配置起官方与 rxray，各自 `api adi` 加 socks / http / vless 入站，
直接对新端口做协议握手；再 `rmi` 看端口是否真的关掉、同 tag 能否重新加回来。
错误路径（重复 tag、rmi 不存在 tag、未知协议）stderr 逐字比。

# E2E_PORTS: 25021-25039
"""
import json
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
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
    port = s.getsockname()[1]
    s.close()
    return port


def base_config(api_port):
    # api 入站必须配 routing 规则指到 api 出站（官方文档的标准写法，两侧一致）。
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
        "routing": {
            "rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]
        },
    }


def launch(binary, cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"adi-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(f"/tmp/api_adi-{name}.log", "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path


def wait_port(port, proc, secs=10.0):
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
    # Go 的 `flag` 遇到第一个位置参数就停，所以 `--server` 必须排在文件/tag 前面。
    r = subprocess.run(
        [binary, "api", args[0], f"--server=127.0.0.1:{api_port}", *args[1:]],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return r.returncode, r.stdout, r.stderr


def adi(binary, api_port, inbounds):
    fd, path = tempfile.mkstemp(prefix="adi-arg-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump({"inbounds": inbounds}, f)
    try:
        return api(binary, api_port, "adi", path)
    finally:
        os.unlink(path)


def socks_ok(port, secs=5.0):
    end = time.time() + secs
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as c:
                c.sendall(b"\x05\x01\x00")
                return c.recv(2) == b"\x05\x00"
        except OSError:
            time.sleep(0.05)
    return False


def closed(port, secs=5.0):
    """监听确实撤掉了：连不上（refused / reset）。"""
    end = time.time() + secs
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                time.sleep(0.05)
        except OSError:
            return True
    return False


def lsi_tags(binary, api_port):
    rc, out, _err = api(binary, api_port, "lsi")
    if rc != 0:
        return []
    try:
        obj = json.loads(out)
    except ValueError:
        return []
    return sorted(i.get("tag", "") for i in obj.get("inbounds", []))


def run_case(binary, name):
    """对单个二进制跑完整流程，返回可比较的结果字典。"""
    api_port = free_port()
    socks_port = free_port()
    socks2_port = free_port()
    http_port = free_port()
    vless_port = free_port()
    proc, cfg_path = launch(binary, base_config(api_port), name)
    res = {"name": name}
    try:
        res["api_up"] = wait_port(api_port, proc)

        # A. socks 入站：adi 之后端口就要能握手
        rc, out, err = adi(
            binary,
            api_port,
            [
                {
                    "tag": "dyn",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"udp": False},
                }
            ],
        )
        res["a_rc"] = rc
        res["a_out"] = out.strip()
        res["a_err"] = err.strip()
        res["a_listen"] = socks_ok(socks_port)
        res["a_lsi"] = lsi_tags(binary, api_port)

        # B. rmi 之后端口必须真的关掉
        rc, out, err = api(binary, api_port, "rmi", "dyn")
        res["b_rc"] = rc
        res["b_err"] = err.strip()
        res["b_closed"] = closed(socks_port)
        res["b_lsi"] = lsi_tags(binary, api_port)

        # C. rmi 之后同 tag 能重新加回来，端口恢复监听
        rc, _out, err = adi(
            binary,
            api_port,
            [
                {
                    "tag": "dyn",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"udp": False},
                }
            ],
        )
        res["c_rc"] = rc
        res["c_err"] = err.strip()
        res["c_listen"] = socks_ok(socks_port)
        api(binary, api_port, "rmi", "dyn")
        closed(socks_port)

        # D. 一次 adi 多个入站（http + socks）都要监听
        rc, out, err = adi(
            binary,
            api_port,
            [
                {
                    "tag": "h",
                    "listen": "127.0.0.1",
                    "port": http_port,
                    "protocol": "http",
                    "settings": {},
                },
                {
                    "tag": "s2",
                    "listen": "127.0.0.1",
                    "port": socks2_port,
                    "protocol": "socks",
                    "settings": {},
                },
            ],
        )
        res["d_rc"] = rc
        res["d_out"] = out.strip()
        res["d_err"] = err.strip()
        res["d_http"] = wait_port(http_port, proc)
        res["d_socks"] = socks_ok(socks2_port)
        res["d_lsi"] = lsi_tags(binary, api_port)

        # E. vless 入站走的是另一条路径（要复制出站/路由，起子服务）
        rc, _out, err = adi(
            binary,
            api_port,
            [
                {
                    "tag": "v",
                    "listen": "127.0.0.1",
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                        "decryption": "none",
                    },
                    "streamSettings": {"network": "tcp"},
                }
            ],
        )
        res["e_rc"] = rc
        res["e_err"] = err.strip()
        res["e_listen"] = wait_port(vless_port, proc)
        api(binary, api_port, "rmi", "v")
        res["e_closed"] = closed(vless_port)

        # F. 错误路径：stderr 逐字比
        rc, _o, err = adi(
            binary,
            api_port,
            [
                {
                    "tag": "dyn",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {},
                }
            ],
        )
        res["f_dup"] = (rc, err.strip())

        rc, out, err = api(binary, api_port, "rmi", "nosuch")
        res["f_rmi"] = (rc, err.strip())

        rc, _o, err = adi(
            binary,
            api_port,
            [{"tag": "bad", "port": free_port(), "protocol": "nosuchproto", "settings": {}}],
        )
        res["f_bad"] = (rc, err.strip())

        # 协议认识、但 handler 构建阶段失败：官方是另一层包装文案
        rc, _o, err = adi(
            binary,
            api_port,
            [
                {
                    "tag": "nodec",
                    "port": free_port(),
                    "protocol": "vless",
                    "settings": {"clients": []},
                }
            ],
        )
        res["f_nodec"] = (rc, err.strip())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        if os.path.exists(cfg_path):
            os.unlink(cfg_path)
    return res


def main():
    official = run_case(OFFICIAL, "official")
    rxray = run_case(RXRAY, "rxray")

    print("== 行为对拍（两侧都按官方语义断言）")
    for side in (official, rxray):
        tag = side["name"]
        check(f"{tag}: api 端口可连", side["api_up"])
        check(f"{tag}: adi socks 返回成功", side["a_rc"] == 0, side["a_err"])
        check(
            f"{tag}: adi 输出 `adding: dyn` 后跟空响应体",
            side["a_out"].splitlines()[0] == "adding: dyn",
            side["a_out"],
        )
        check(f"{tag}: adi 后 socks 端口真能握手", side["a_listen"])
        check(f"{tag}: adi 后 lsi 含 dyn", "dyn" in side["a_lsi"], side["a_lsi"])
        check(f"{tag}: rmi 返回成功", side["b_rc"] == 0, side["b_err"])
        check(f"{tag}: rmi 后端口关闭", side["b_closed"])
        check(f"{tag}: rmi 后 lsi 不含 dyn", "dyn" not in side["b_lsi"], side["b_lsi"])
        check(f"{tag}: rmi 后同 tag 能重新 adi", side["c_rc"] == 0, side["c_err"])
        check(f"{tag}: 重新 adi 后端口恢复监听", side["c_listen"])
        check(f"{tag}: 一次 adi 多入站成功", side["d_rc"] == 0, side["d_err"])
        check(f"{tag}: 多入站的 http 端口在听", side["d_http"])
        check(f"{tag}: 多入站的 socks 端口在握手", side["d_socks"])
        check(f"{tag}: 多入站都进了 lsi", {"h", "s2"} <= set(side["d_lsi"]), side["d_lsi"])
        check(f"{tag}: adi 加 vless 成功", side["e_rc"] == 0, side["e_err"])
        check(f"{tag}: vless 端口在听", side["e_listen"])
        check(f"{tag}: rmi vless 后端口关闭", side["e_closed"])

    print("== 错误文案与官方逐字一致")
    check("重复 tag 的错误码一致", official["f_dup"][0] == rxray["f_dup"][0],
          f"{official['f_dup'][0]} vs {rxray['f_dup'][0]}")
    check("重复 tag 的错误文案一致", official["f_dup"][1] == rxray["f_dup"][1],
          f"{official['f_dup'][1]!r} vs {rxray['f_dup'][1]!r}")
    check("rmi 不存在 tag 的错误文案一致", official["f_rmi"][1] == rxray["f_rmi"][1],
          f"{official['f_rmi'][1]!r} vs {rxray['f_rmi'][1]!r}")
    check("未知协议的错误文案一致", official["f_bad"][1] == rxray["f_bad"][1],
          f"{official['f_bad'][1]!r} vs {rxray['f_bad'][1]!r}")
    check("vless 缺 decryption 的错误文案一致",
          official["f_nodec"][1] == rxray["f_nodec"][1],
          f"{official['f_nodec'][1]!r} vs {rxray['f_nodec'][1]!r}")

    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()