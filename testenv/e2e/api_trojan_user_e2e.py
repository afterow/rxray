#!/usr/bin/env python3
"""批次 473：`xray api adu/rmu` 对 trojan 入站要真的生效。

官方 `trojan.Validator` 同样实现 `proxy.UserManager`（`Add`/`Del` 改两个 `sync.Map`），
所以 `api adu` 加进来的 password 当场能过认证、`rmu` 删掉的当场失效。rxray 批次 472 只把
vless 接进了运行期用户表，trojan 还停在「只改 API 快照」：`adu` 打印 `result: ok`，
新 password 依旧 `proxy/trojan: not a valid user`。

这里对同一份配置起官方与 rxray，用手写 trojan 请求头直接验证「换个密码还能不能上去」，
再比 `inbounduser`/`inboundusercount` 与错误路径文案。

# E2E_PORTS: 25061-25079
"""
import hashlib
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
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


def echo_server():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def handle(c=c):
                try:
                    d = c.recv(4096)
                    c.sendall(d)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=handle, daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def trojan_ok(port, password, target_port, payload=b"hi"):
    """手写 trojan 请求：hex(sha224(password))(56) | CRLF | cmd | atyp | addr | port | CRLF | 载荷。"""
    try:
        head = (
            hashlib.sha224(password.encode()).hexdigest().encode()
            + b"\r\n"
            + b"\x01"
            + b"\x01"
            + socket.inet_aton("127.0.0.1")
            + struct.pack(">H", target_port)
            + b"\r\n"
        )
        with socket.create_connection(("127.0.0.1", port), timeout=2) as c:
            c.sendall(head + payload)
            c.settimeout(1.5)
            buf = b""
            try:
                while True:
                    chunk = c.recv(64)
                    if not chunk:
                        break
                    buf += chunk
                    if buf.endswith(payload):
                        break
            except OSError:
                pass
            return buf.endswith(payload)
    except OSError:
        return False


def base_config(api_port, trojan_port, socks_port):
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
            },
            {
                "tag": "t",
                "listen": "127.0.0.1",
                "port": trojan_port,
                "protocol": "trojan",
                # 第三个用户 p9 没有 email：官方 validator.GetAll/GetCount 走 email map，
                # 所以它既不进 inbounduser 也不计入数量 —— 这条一起验证。
                "settings": {"clients": [{"password": "p1", "email": "a"}, {"password": "p9"}]},
                "streamSettings": {"network": "tcp"},
            },
            {"tag": "s", "listen": "127.0.0.1", "port": socks_port, "protocol": "socks", "settings": {}},
        ],
        # trojan 入站默认带「私网目标 block」的 finalrule，这里显式 allow 回环方便打回环 echo。
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]},
            },
            {"tag": "api", "protocol": "blackhole"},
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]},
    }


def run_case(binary, name):
    echo_port = echo_server()
    api_port, trojan_port, socks_port = free_port(), free_port(), free_port()
    fd, cfg_path = tempfile.mkstemp(prefix=f"trojan-user-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(base_config(api_port, trojan_port, socks_port), f)
    log = open(f"/tmp/api_trojan_user-{name}.log", "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    res = {"name": name}

    def api(*args):
        r = subprocess.run(
            [binary, "api", args[0], f"--server=127.0.0.1:{api_port}", *args[1:]],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return r.returncode, r.stdout, r.stderr

    def adu(users, tag="t", port=None):
        body = {
            "inbounds": [
                {
                    "tag": tag,
                    "port": port if port is not None else trojan_port,
                    "protocol": "trojan",
                    "settings": {"clients": users},
                }
            ]
        }
        fd2, ap = tempfile.mkstemp(prefix="adu-arg-", suffix=".json")
        with os.fdopen(fd2, "w") as f:
            json.dump(body, f)
        try:
            return api("adu", ap)
        finally:
            os.unlink(ap)

    try:
        end = time.time() + 10
        up = False
        while time.time() < end:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", trojan_port), timeout=0.3):
                    up = True
                    break
            except OSError:
                time.sleep(0.05)
        res["up"] = up

        res["before"] = (
            trojan_ok(trojan_port, "p1", echo_port),
            trojan_ok(trojan_port, "p2", echo_port),
        )

        rc, out, err = adu([{"password": "p2", "email": "b"}])
        res["adu_rc"] = rc
        res["adu_out"] = out.strip()
        res["adu_err"] = err.strip()
        res["after_add"] = (
            trojan_ok(trojan_port, "p1", echo_port),
            trojan_ok(trojan_port, "p2", echo_port),
        )

        rc, out, _err = api("lsi")
        emails = []
        try:
            for inb in json.loads(out).get("inbounds", []):
                if inb.get("tag") == "t":
                    ps = inb.get("proxySettings") or {}
                    emails = sorted(u.get("email", "") for u in ps.get("users", []))
        except ValueError:
            pass
        res["lsi_emails"] = emails

        rc, out, _err = api("inbounduser", "-tag=t")
        res["inuser"] = (rc, out.strip())
        rc, out, _err = api("inboundusercount", "-tag=t")
        res["inuser_count"] = (rc, out.strip())

        rc, out, _err = adu([{"password": "p2", "email": "b"}])
        res["dup"] = (rc, out.strip())

        rc, out, _err = api("rmu", "-tag=t", "a")
        res["rmu_rc"] = rc
        res["rmu_out"] = out.strip()
        res["after_rm"] = (
            trojan_ok(trojan_port, "p1", echo_port),
            trojan_ok(trojan_port, "p2", echo_port),
        )

        rc, out, _err = api("rmu", "-tag=t", "zzz")
        res["rm_missing"] = (rc, out.strip())
        rc, out, _err = api("rmu", "-tag=t", "")
        res["rm_empty"] = (rc, out.strip())

        rc, out, _err = adu([{"password": "p1", "email": "x"}], tag="s")
        res["socks_adu"] = (rc, out.strip())

        # adi 动态加进来的 trojan 入站也要能 adu（两条路径共用同一张表）
        dyn_port = free_port()
        fd3, dp = tempfile.mkstemp(prefix="adi-arg-", suffix=".json")
        with os.fdopen(fd3, "w") as f:
            json.dump(
                {
                    "inbounds": [
                        {
                            "tag": "d",
                            "listen": "127.0.0.1",
                            "port": dyn_port,
                            "protocol": "trojan",
                            "settings": {"clients": [{"password": "p1", "email": "a"}]},
                            "streamSettings": {"network": "tcp"},
                        }
                    ]
                },
                f,
            )
        try:
            api("adi", dp)
        finally:
            os.unlink(dp)
        dyn_before = (
            trojan_ok(dyn_port, "p1", echo_port),
            trojan_ok(dyn_port, "p3", echo_port),
        )
        adu([{"password": "p3", "email": "c"}], tag="d", port=dyn_port)
        dyn_after = (
            trojan_ok(dyn_port, "p1", echo_port),
            trojan_ok(dyn_port, "p3", echo_port),
        )
        res["dyn"] = (dyn_before, dyn_after)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        if os.path.exists(cfg_path):
            os.unlink(cfg_path)
    return res


def scrub(text):
    """官方 26.11.9 对 trojan 会打一条 `[Warning] common/errors: The feature Trojan ... deprecated`
    到 stdout（rxray 没有 deprecated 机制），逐字比前先剔掉这一行。"""
    return "\n".join(
        line
        for line in text.splitlines()
        if "[Warning] common/errors: The feature Trojan" not in line
    )


def norm_users(text):
    """官方 `GetInboundUsers` 走 validator 的 `sync.Map`（`GetAll` 遍历 map），顺序随机，
    只比集合不比顺序。"""
    try:
        obj = json.loads(text)
    except ValueError:
        return text
    users = obj.get("users") or []
    return sorted(users, key=lambda u: u.get("email", ""))


def main():
    official = run_case(OFFICIAL, "official")
    rxray = run_case(RXRAY, "rxray")

    for side in (official, rxray):
        tag = side["name"]
        check(f"{tag}: trojan 入站起来了", side["up"])
        check(f"{tag}: 初始只有 p1 能通过", side["before"] == (True, False), side["before"])
        check(f"{tag}: adu 返回成功", side["adu_rc"] == 0, side["adu_err"])
        check(f"{tag}: adu 输出含 add user: b", "add user: b" in side["adu_out"], side["adu_out"])
        check(
            f"{tag}: adu 之后 p2 当场能通过（运行期生效）",
            side["after_add"] == (True, True),
            side["after_add"],
        )
        check(f"{tag}: rmu 返回成功", side["rmu_rc"] == 0, side["rmu_out"])
        check(
            f"{tag}: rmu 之后 p1 当场失效、p2 不受影响",
            side["after_rm"] == (False, True),
            side["after_rm"],
        )
        check(
            f"{tag}: adu 后 lsi 仍是启动时的 a（官方 ProxySettings 不随 validator 变）",
            side["lsi_emails"] == ["", "a"],
            side["lsi_emails"],
        )
        check(
            f"{tag}: adi 加进来的 trojan 入站 adu 也生效",
            side["dyn"] == ((True, False), (True, True)),
            side["dyn"],
        )

    print("== inbounduser / inboundusercount 与官方逐字一致")
    check(
        "inbounduser 输出一致（按 email 归一）",
        norm_users(official["inuser"][1]) == norm_users(rxray["inuser"][1]),
        f"{official['inuser']!r} vs {rxray['inuser']!r}",
    )
    check(
        "inboundusercount 输出一致",
        official["inuser_count"] == rxray["inuser_count"],
        f"{official['inuser_count']!r} vs {rxray['inuser_count']!r}",
    )
    check(
        "没有 email 的用户不计入 count（p9 之后是 a、b 两个）",
        "2" in official["inuser_count"][1] and "2" in rxray["inuser_count"][1],
        official["inuser_count"],
    )

    print("== 错误路径与官方逐字一致")
    check(
        "重复 email 的整段输出一致",
        scrub(official["dup"][1]) == scrub(rxray["dup"][1]),
        f"{official['dup']!r} vs {rxray['dup']!r}",
    )
    check(
        "rmu 不存在 email 的输出一致",
        official["rm_missing"] == rxray["rm_missing"],
        f"{official['rm_missing']!r} vs {rxray['rm_missing']!r}",
    )
    check(
        "rmu 空 email 的输出一致",
        official["rm_empty"] == rxray["rm_empty"],
        f"{official['rm_empty']!r} vs {rxray['rm_empty']!r}",
    )
    check(
        "socks 入站 adu 的输出一致",
        scrub(official["socks_adu"][1]) == scrub(rxray["socks_adu"][1]),
        f"{official['socks_adu']!r} vs {rxray['socks_adu']!r}",
    )

    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()