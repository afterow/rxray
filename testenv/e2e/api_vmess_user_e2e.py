#!/usr/bin/env python3
"""批次 474：`xray api adu/rmu` 对 vmess 入站要真的生效，且 `inbounduser` 输出 vmess 的 account。

两处真实缺口：

1. `is_user_manager()` 只认 `proxySettings.users`，而 vmess 的 `inbound.Config` 里这个重复
   字段叫 `user`，于是 `adu` 直接被判成 `proxy is not a UserManager`。
2. 就算放行，`inbounduser` 也会吐出 `xray.proxy.vless.Account`（缺 `securitySettings` 与
   `testsEnabled`）；官方是 `vmess.MemoryAccount.ToProto()` 的形状，`securitySettings.type`
   还在 `AsAccount()` 里按 `GetSecurityType()` 归一过（`auto`/`none`/`zero` 都变成具体算法）。

连通性用官方 xray 当客户端来验：socks 进、vmess 出，直接看新 UUID 能不能穿过去。

# E2E_PORTS: 25081-25099
"""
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

UUID_A = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_B = "11111111-2222-3333-4444-555555555555"
# 第二个启动用户单独给一个 UUID：官方 vmess validator 的 aead holder 按 cmdkey（uuid 派生）
# 索引，同一 UUID 挂多个用户时删掉其中一条会把共用 cmdkey 的另一条一并踢掉；那是另一条边
# 界（rxray 目前按 email 只删一条），本轮不在这里断言。
UUID_C = "22222222-3333-4444-5555-666666666666"
# 第三个用户：官方 vmess 的删人是「拿最后一条填坑」，三个以上才看得出顺序变化。
UUID_D = "33333333-4444-5555-6666-777777777777"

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


def socks_echo(socks_port, target_port, payload=b"hi"):
    """经 socks 出站打回环 echo：能收到自己的字节说明整条 vmess 链路通。"""
    try:
        with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as c:
            c.sendall(b"\x05\x01\x00")
            if len(c.recv(2)) < 2:
                return False
            c.sendall(
                b"\x05\x01\x00\x01"
                + socket.inet_aton("127.0.0.1")
                + struct.pack(">H", target_port)
            )
            r = c.recv(4)
            if len(r) < 4 or r[1] != 0:
                return False
            c.recv({1: 4, 4: 16}.get(r[3], 0) + 2)
            c.sendall(payload)
            c.settimeout(3)
            buf = b""
            while len(buf) < len(payload):
                chunk = c.recv(64)
                if not chunk:
                    break
                buf += chunk
            return buf.startswith(payload)
    except OSError:
        return False


def start(binary, cfg, log_path):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    log = open(log_path, "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path


def wait_port(port, proc, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def run_case(binary, name, echo_port):
    api_port, vmess_port = free_port(), free_port()
    server_cfg = {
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
                "port": vmess_port,
                "protocol": "vmess",
                # 第一个用户带 experiments，顺带验证 `testsEnabled` 的透传；
                # 第二个用户没 email、security=chacha20：验证 email 可不填、算法能区分；
                # 第三个用户只为了让 `rmu` 之后的交换删除顺序可见。
                "settings": {
                    "clients": [
                        {
                            "id": UUID_A,
                            "email": "a",
                            "experiments": "AuthenticatedLength",
                        },
                        {"id": UUID_C, "security": "chacha20-poly1305"},
                        # 第三个用户排在后面：`rmu a` 之后官方拿它填坑，顺序会变。
                        {"id": UUID_D, "email": "c"},
                    ]
                },
                "streamSettings": {"network": "tcp"},
            },
        ],
        # vmess 入站默认对私网目标 blackhole，这里显式 allow 回环。
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]},
            },
            {"tag": "api", "protocol": "blackhole"},
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]},
    }
    proc, cfg_path = start(binary, server_cfg, f"/tmp/api_vmess_user-{name}-server.log")
    res = {"name": name}

    def api(*args):
        r = subprocess.run(
            [binary, "api", args[0], f"--server=127.0.0.1:{api_port}", *args[1:]],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return r.returncode, r.stdout, r.stderr

    def adu(users, tag="v", port=None):
        body = {
            "inbounds": [
                {
                    "tag": tag,
                    "port": port if port is not None else vmess_port,
                    "protocol": "vmess",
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

    def through(uuid_str, label):
        """用官方 xray 当客户端（socks 进、vmess 出），看这个 UUID 能不能穿过去。"""
        socks_port = free_port()
        client_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "s",
                    "listen": "127.0.0.1",
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {"udpEnabled": False},
                }
            ],
            "outbounds": [
                {
                    "protocol": "vmess",
                    "settings": {
                        "vnext": [
                            {
                                "address": "127.0.0.1",
                                "port": vmess_port,
                                "users": [{"id": uuid_str, "security": "auto", "level": 0}],
                            }
                        ]
                    },
                }
            ],
        }
        cproc, cpath = start(OFFICIAL, client_cfg, f"/tmp/api_vmess_user-{name}-cli-{label}.log")
        try:
            if not wait_port(socks_port, cproc):
                return False
            return socks_echo(socks_port, echo_port)
        finally:
            cproc.terminate()
            try:
                cproc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                cproc.kill()
            if os.path.exists(cpath):
                os.unlink(cpath)

    try:
        res["up"] = wait_port(vmess_port, proc)

        res["before"] = (through(UUID_A, "a"), through(UUID_B, "b"))

        rc, out, err = adu([{"id": UUID_B, "email": "b"}])
        res["adu_rc"] = rc
        res["adu_out"] = out.strip()
        res["adu_err"] = err.strip()
        res["after_add"] = (through(UUID_A, "a2"), through(UUID_B, "b2"))

        rc, out, _err = api("lsi")
        emails = []
        try:
            for inb in json.loads(out).get("inbounds", []):
                if inb.get("tag") == "v":
                    ps = inb.get("proxySettings") or {}
                    emails = sorted(u.get("email", "") for u in ps.get("user", []))
        except ValueError:
            pass
        res["lsi_emails"] = emails

        rc, out, _err = api("inbounduser", "-tag=v")
        res["inuser"] = (rc, out.strip())
        rc, out, _err = api("inboundusercount", "-tag=v")
        res["count"] = (rc, out.strip())

        rc, out, _err = adu([{"id": UUID_B, "email": "b"}])
        res["dup"] = (rc, out.strip())

        rc, out, _err = api("rmu", "-tag=v", "a")
        res["rmu_rc"] = rc
        res["rmu_out"] = out.strip()
        res["after_rm"] = (through(UUID_A, "a3"), through(UUID_B, "b3"))
        rc, out, _err = api("inbounduser", "-tag=v")
        res["inuser_after_rm"] = (rc, out.strip())

        rc, out, _err = api("rmu", "-tag=v", "zzz")
        res["rm_missing"] = (rc, out.strip())
        rc, out, _err = api("rmu", "-tag=v", "")
        res["rm_empty"] = (rc, out.strip())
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
    """官方 26.11.9 会往 stdout 打一条 VMess deprecation warning（rxray 没有），比前剔掉。"""
    return "\n".join(
        line
        for line in text.splitlines()
        if "[Warning] common/errors: The feature VMess" not in line
        and "[Warning] common/errors: The feature Trojan" not in line
    )


def main():
    echo_port = echo_server()
    official = run_case(OFFICIAL, "official", echo_port)
    rxray = run_case(RXRAY, "rxray", echo_port)

    for side in (official, rxray):
        tag = side["name"]
        check(f"{tag}: vmess 入站起来了", side["up"])
        check(f"{tag}: 初始只有 A 能通", side["before"] == (True, False), side["before"])
        # 这一条正是本轮修的 bug：vmess 的 proxySettings 用 `user` 字段，
        # 早先 is_user_manager 只认 `users`，adu 直接被判 not a UserManager。
        check(
            f"{tag}: adu 不再报 not a UserManager",
            "not a UserManager" not in side["adu_err"] + side["adu_out"],
            side["adu_err"] + side["adu_out"],
        )
        check(f"{tag}: adu 返回成功", side["adu_rc"] == 0, side["adu_err"])
        check(
            f"{tag}: adu 之后 B 当场能通（运行期生效）",
            side["after_add"] == (True, True),
            side["after_add"],
        )
        check(f"{tag}: rmu 返回成功", side["rmu_rc"] == 0, side["rmu_out"])
        check(
            f"{tag}: rmu 之后 A 当场失效、B 不受影响",
            side["after_rm"] == (False, True),
            side["after_rm"],
        )
        check(
            f"{tag}: adu 后 lsi 仍是启动时的三个用户（静态 ProxySettings）",
            side["lsi_emails"] == ["", "a", "c"],
            side["lsi_emails"],
        )

    print("== inbounduser / inboundusercount 与官方一致")
    try:
        ua = json.loads(official["inuser"][1])["users"]
        ub = json.loads(rxray["inuser"][1])["users"]
    except ValueError:
        ua, ub = official["inuser"][1], rxray["inuser"][1]
    # vmess 的 GetAll 是 slice，顺序就是 Add 顺序，可以逐字比。
    check("inbounduser 输出逐字一致（含 account typed 名）", ua == ub, f"{ua!r} vs {ub!r}")
    check(
        "inbounduser 用的是 vmess.Account 且带 securitySettings",
        all(
            u["account"]["_TypedMessage_"] == "xray.proxy.vmess.Account"
            and "securitySettings" in u["account"]
            for u in ub
        )
        if isinstance(ub, list)
        else False,
        ub,
    )
    check(
        "chacha20-poly1305 用户没被归一成 AES128_GCM",
        any(
            u["account"]["securitySettings"]["type"] == "CHACHA20_POLY1305"
            for u in ub
        )
        if isinstance(ub, list)
        else False,
        ub,
    )
    check(
        # 官方的 `ToProto()` 会给 AuthenticatedLength 补一个结尾竖线，正好是逐字比对点。
        "experiments 归一成 testsEnabled（AuthenticatedLength 带结尾竖线）",
        any(u["account"].get("testsEnabled") == "AuthenticatedLength|" for u in ub)
        if isinstance(ub, list)
        else False,
        ub,
    )
    check(
        "inboundusercount 一致",
        official["count"] == rxray["count"],
        f"{official['count']!r} vs {rxray['count']!r}",
    )

    print("== rmu 之后的列表顺序与官方一致")
    try:
        ua2 = json.loads(official["inuser_after_rm"][1])["users"]
        ub2 = json.loads(rxray["inuser_after_rm"][1])["users"]
    except ValueError:
        ua2, ub2 = official["inuser_after_rm"][1], rxray["inuser_after_rm"][1]
    # 官方 `TimedUserValidator.Remove` 拿最后一条填坑，删第一个人之后顺序会翻过来。
    check("rmu 之后 inbounduser 逐字一致（含交换删除的顺序）", ua2 == ub2, f"{ua2!r} vs {ub2!r}")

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

    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    raise SystemExit(1 if fail else 0)


if __name__ == "__main__":
    main()