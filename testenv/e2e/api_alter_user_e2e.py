#!/usr/bin/env python3
"""批次 472：`xray api adu/rmu`（AlterInbound 的 AddUser/RemoveUser）要真的改运行期用户表。

官方 `handlerServer.AlterInbound` 拿到 handler 后调 `UserManager.AddUser/RemoveUser`，
改的是 validator —— 加完的用户当场能登录、删掉的当场失效。rxray 早先只改 API 快照里的
`proxySettings.users`，监听循环用的还是启动时那份 `Vec`：`adu` 输出「result: ok」，
新 UUID 依然被 `invalid request user id` 拒掉。

这里对同一份配置起官方与 rxray，用手写 VLESS 请求（UUID 明文头，无加密）直接验证
「换了 UUID 还能不能上去」，再逐字比三条错误路径的文案。

# E2E_PORTS: 25041-25059
"""
import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # 仓库根
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

UUID_A = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_B = "11111111-2222-3333-4444-555555555555"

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


def vless_ok(port, uuid_str, target_port, payload=b"hi"):
    """手写 VLESS 请求：ver(1) | uuid(16) | addonLen(1) | cmd(1) | port(2) | atyp(1) | addr(4) | 载荷。"""
    try:
        head = (
            b"\x00"
            + uuid.UUID(uuid_str).bytes
            + b"\x00"
            + b"\x01"
            + struct.pack(">H", target_port)
            + b"\x01"
            + socket.inet_aton("127.0.0.1")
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


def base_config(api_port, vless_port, socks_port):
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
                "tag": "v",
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": UUID_A, "email": "a"}], "decryption": "none"},
                "streamSettings": {"network": "tcp"},
            },
            {
                "tag": "s",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {},
            },
        ],
        # vless 入站默认带「私网目标 block」的 finalrule，这里显式 allow 回环，方便打回环 echo。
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
    api_port, vless_port, socks_port = free_port(), free_port(), free_port()
    echo_port = echo_server()
    fd, cfg_path = tempfile.mkstemp(prefix=f"alter-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(base_config(api_port, vless_port, socks_port), f)
    log = open(f"/tmp/api_alter_user-{name}.log", "wb")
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

    def adu(users, tag="v"):
        body = {
            "inbounds": [
                {
                    "tag": tag,
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {"clients": users, "decryption": "none"},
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
                with socket.create_connection(("127.0.0.1", vless_port), timeout=0.3):
                    up = True
                    break
            except OSError:
                time.sleep(0.05)
        res["up"] = up

        res["before"] = (vless_ok(vless_port, UUID_A, echo_port), vless_ok(vless_port, UUID_B, echo_port))

        rc, out, err = adu([{"id": UUID_B, "email": "b"}])
        res["adu_rc"] = rc
        res["adu_out"] = out.strip()
        res["adu_err"] = err.strip()
        res["after_add"] = (
            vless_ok(vless_port, UUID_A, echo_port),
            vless_ok(vless_port, UUID_B, echo_port),
        )

        rc, out, _err = adu([{"id": UUID_B, "email": "b"}])
        res["dup"] = (rc, out.strip())

        rc, out, _err = api("lsi")
        emails = []
        try:
            for inb in json.loads(out).get("inbounds", []):
                if inb.get("tag") == "v":
                    ps = inb.get("proxySettings") or {}
                    emails = sorted(u.get("email", "") for u in ps.get("users", []))
        except ValueError:
            pass
        res["lsi_emails"] = emails

        # `lsi` 读静态 ProxySettings（不随 adu 变），而 inbounduser/count 读 validator（跟着变）。
        rc, out, _err = api("inbounduser", "-tag=v")
        res["inuser"] = (rc, out.strip())
        rc, out, _err = api("inboundusercount", "-tag=v")
        res["inuser_count"] = (rc, out.strip())

        rc, out, _err = api("rmu", "-tag=v", "a")
        res["rmu_rc"] = rc
        res["rmu_out"] = out.strip()
        res["after_rm"] = (
            vless_ok(vless_port, UUID_A, echo_port),
            vless_ok(vless_port, UUID_B, echo_port),
        )

        rc, out, _err = api("rmu", "-tag=v", "zzz")
        res["rm_missing"] = (rc, out.strip())

        rc, out, _err = api("rmu", "-tag=v", "")
        res["rm_empty"] = (rc, out.strip())

        rc, out, _err = adu([{"id": UUID_A, "email": "x"}], tag="s")
        res["socks_adu"] = (rc, out.strip())

        # adi 动态加进来的 vless 入站同样要能被 adu 改（两条路径共用同一张表）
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
                            "protocol": "vless",
                            "settings": {
                                "clients": [{"id": UUID_A, "email": "a"}],
                                "decryption": "none",
                            },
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
        dyn_before = (vless_ok(dyn_port, UUID_A, echo_port), vless_ok(dyn_port, UUID_B, echo_port))
        adu([{"id": UUID_B, "email": "b"}], tag="d")
        dyn_after = (vless_ok(dyn_port, UUID_A, echo_port), vless_ok(dyn_port, UUID_B, echo_port))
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


def norm_users(text):
    """官方 `GetInboundUsers` 走 validator 的 `sync.Map`（`GetAll` 遍历 map），
    用户顺序本来就随机，所以只比集合、不比顺序。"""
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
        check(f"{tag}: vless 入站起来了", side["up"])
        check(
            f"{tag}: 初始只有 A 能通过",
            side["before"] == (True, False),
            side["before"],
        )
        check(f"{tag}: adu 返回成功", side["adu_rc"] == 0, side["adu_err"])
        check(f"{tag}: adu 输出含 add user: b", "add user: b" in side["adu_out"], side["adu_out"])
        check(
            f"{tag}: adu 之后 B 当场能登录（运行期生效）",
            side["after_add"] == (True, True),
            side["after_add"],
        )
        check(f"{tag}: rmu 返回成功", side["rmu_rc"] == 0, side["rmu_out"])
        check(
            f"{tag}: rmu 之后 A 当场失效、B 不受影响",
            side["after_rm"] == (False, True),
            side["after_rm"],
        )

    for side in (official, rxray):
        tag = side["name"]
        check(
            f"{tag}: adu 后 lsi 仍是启动时的 a（官方 ProxySettings 不随 validator 变）",
            side["lsi_emails"] == ["a"],
            side["lsi_emails"],
        )
        check(
            f"{tag}: adi 加进来的 vless 入站 adu 也生效",
            side["dyn"] == ((True, False), (True, True)),
            side["dyn"],
        )

    print("== inbounduser / inboundusercount 与官方逐字一致")
    check("inbounduser 输出一致（按 email 归一，官方 sync.Map 顺序随机）",
          norm_users(official["inuser"][1]) == norm_users(rxray["inuser"][1]),
          f"{official['inuser']!r} vs {rxray['inuser']!r}")
    check("inboundusercount 输出一致", official["inuser_count"] == rxray["inuser_count"],
          f"{official['inuser_count']!r} vs {rxray['inuser_count']!r}")
    check("adu 后 inboundusercount 为 2", official["inuser_count"] == rxray["inuser_count"]
          and "2" in official["inuser_count"][1], official["inuser_count"])

    print("== 错误路径与官方逐字一致")
    check("重复 email 的整段输出一致", official["dup"] == rxray["dup"],
          f"{official['dup']!r} vs {rxray['dup']!r}")
    check("rmu 不存在 email 的输出一致", official["rm_missing"] == rxray["rm_missing"],
          f"{official['rm_missing']!r} vs {rxray['rm_missing']!r}")
    check("rmu 空 email 的输出一致", official["rm_empty"] == rxray["rm_empty"],
          f"{official['rm_empty']!r} vs {rxray['rm_empty']!r}")
    check("socks 入站 adu 的输出一致", official["socks_adu"] == rxray["socks_adu"],
          f"{official['socks_adu']!r} vs {rxray['socks_adu']!r}")

    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()