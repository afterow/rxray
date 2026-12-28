#!/usr/bin/env python3
"""批次 476：VLESS 反向代理数据面（portal / bridge 两端）端到端。

拓扑（全部 127.0.0.1）：

    socks 客户端 → portal(socks 入站) → reverse-out（运行期出站）
        → 反向通道（mux，一条 VLESS rvs 连接）
        → bridge(内网侧) → mux 子流 → echo 服务

断言：经反向通道的往返数据完整、连续多包不乱序；portal 侧日志出现通道建立与
派发行，bridge 侧出现 `proxy/vless/multiplex: received request`。

# E2E_PORTS: 12710-12730
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

UUID = "ac04551d-6ebf-4685-86e2-17c12491f7f4"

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


class Echo:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            while True:
                data = c.recv(65536)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()


def launch(cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"rvs-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logpath = f"/tmp/vless_reverse-{name}.log"
    log = open(logpath, "wb")
    proc = subprocess.Popen(
        [RXRAY, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    return proc, path, logpath


def wait_port(port, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def read_log(path):
    if not os.path.exists(path):
        return ""
    with open(path, "r", errors="replace") as f:
        return f.read()


def socks_connect(port, host, dport):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + dport.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None
    return s


def main():
    echo = Echo()
    vless_port, socks_port, noop_port = free_port(), free_port(), free_port()

    portal = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": vless_port,
                "protocol": "vless",
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": UUID, "reverse": {"tag": "reverse-out"}}],
                },
            },
            {
                "tag": "portal",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            },
        ],
        "outbounds": [{"protocol": "freedom"}],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["portal"], "outboundTag": "reverse-out"}
            ]
        },
    }
    bridge = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "noop",
                "listen": "127.0.0.1",
                "port": noop_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": 1},
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {
                "protocol": "vless",
                "tag": "to-portal",
                "settings": {
                    "address": "127.0.0.1",
                    "port": vless_port,
                    "id": UUID,
                    "encryption": "none",
                    "reverse": {"tag": "reverse-in"},
                },
            },
        ],
    }

    # 官方 `app/dispatcher/default.go`：bridge 子流也过 dispatcher，access 行是
    # `from tcp:<反向连接对端> accepted tcp:<目标> [<bridge tag> >> <outTag>]`。
    bridge_access = "/tmp/vless_reverse-bridge-access.log"
    portal_access = "/tmp/vless_reverse-portal-access.log"
    for f in (bridge_access, portal_access):
        if os.path.exists(f):
            os.remove(f)
    bridge["log"] = {"loglevel": "info", "access": bridge_access}
    portal["log"] = {"loglevel": "info", "access": portal_access}

    pp, pcfg, plog = launch(portal, "portal")
    try:
        check("portal 起来", wait_port(socks_port))
        bp, bcfg, blog = launch(bridge, "bridge")
        try:
            check("bridge 起来", wait_port(noop_port))
            # bridge 每 2 秒重连一次，给通道留一点建立时间。
            deadline = time.time() + 8
            while time.time() < deadline:
                if "portal worker established" in read_log(plog):
                    break
                time.sleep(0.1)
            check("反向通道建立", "portal worker established for tag reverse-out" in read_log(plog))

            s = socks_connect(socks_port, "127.0.0.1", echo.port)
            check("socks 连接经反向通道建立", s is not None)
            if s:
                payload = b"hello-through-reverse"
                s.sendall(payload)
                s.settimeout(6)
                got = b""
                while len(got) < len(payload):
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    got += chunk
                check("回程数据完整", got == payload, repr(got))

                # 连续多包：验证子流上的分片与顺序。
                seq = b"".join(b"packet-%03d;" % i for i in range(40))
                s.sendall(seq)
                got = b""
                while len(got) < len(seq):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                check("连续 40 包顺序一致", got == seq, f"len={len(got)}/{len(seq)}")
                s.close()

            plog_text = read_log(plog)
            blog_text = read_log(blog)
            check(
                "portal 落派发行",
                "app/reverse: dispatching request to tcp:127.0.0.1" in plog_text,
            )
            check(
                "bridge 落 mux 子流行",
                "proxy/vless/multiplex: received request for tcp:127.0.0.1:%d" % echo.port in blog_text,
            )
            check(
                "bridge 落 access 行",
                "accepted tcp:127.0.0.1:%d [reverse-in >> direct]" % echo.port in read_log(bridge_access),
                read_log(bridge_access)[-300:],
            )
            check(
                "bridge access 的 from 是反向连接对端",
                "from tcp:127.0.0.1:%d accepted" % vless_port in read_log(bridge_access),
                read_log(bridge_access)[-300:],
            )
            # 官方把 `reverse.tag` 注册成运行期 handler，portal 侧照样打
            # `taking detour [reverse-out]` 并写 access 行，Detour 是 `->`（命中规则）。
            check(
                "portal 侧落 access 行",
                "accepted tcp:127.0.0.1:%d [portal -> reverse-out]" % echo.port
                in read_log(portal_access),
                read_log(portal_access)[-300:],
            )
            check(
                "portal 侧打 taking detour 行",
                "app/dispatcher: taking detour [reverse-out] for [tcp:127.0.0.1:%d]" % echo.port
                in read_log(plog),
                read_log(plog)[-300:],
            )
            check(
                "bridge 未按普通出站拨号",
                "proxy/vless/outbound" not in blog_text or "v1.rvs.cool" in plog_text,
            )
            # 官方 `app/reverse/portal.go` 的 `heartbeat`：2 秒一次的周期任务里
            # 5 次才写一条（10 秒一条），走内部域 `reverse:0` 的子流。bridge 侧
            # `handleInternalConn` 解析 Control 并更新状态。
            deadline = time.time() + 13
            while time.time() < deadline:
                if "control state ACTIVE" in read_log(blog):
                    break
                time.sleep(0.2)
            check(
                "bridge 收到 Control 心跳",
                "app/reverse: bridge reverse-in control state ACTIVE" in read_log(blog),
                read_log(blog)[-300:],
            )
        finally:
            bp.terminate()
            try:
                bp.wait(5)
            except subprocess.TimeoutExpired:
                bp.kill()
            os.unlink(bcfg)
    finally:
        pp.terminate()
        try:
            pp.wait(5)
        except subprocess.TimeoutExpired:
            pp.kill()
        os.unlink(pcfg)
        echo.stop = True
        echo.sock.close()

    # ---- 第二个场景：bridge 侧按 routing 分发（文档示例的 freedom redirect 写法）----
    # portal 收到的目标可以是任意不可达地址，bridge 用
    # `inboundTag: ["reverse-in"] → freedom redirect` 把它改写到本地服务。
    echo2 = Echo()
    vless2, socks2, noop2 = free_port(), free_port(), free_port()
    portal2 = json.loads(json.dumps(portal))
    portal2["inbounds"][0]["port"] = vless2
    portal2["inbounds"][1]["port"] = socks2
    bridge2 = {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "noop",
                "listen": "127.0.0.1",
                "port": noop2,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": 1},
            }
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["reverse-in"], "outboundTag": "reverse-direct"}
            ]
        },
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {
                "protocol": "freedom",
                "tag": "reverse-direct",
                "settings": {
                    "redirect": f"127.0.0.1:{echo2.port}",
                    "finalRules": [
                        {
                            "action": "allow",
                            "network": "tcp",
                            "ip": ["127.0.0.1"],
                            "port": str(echo2.port),
                        }
                    ],
                },
            },
            {
                "protocol": "vless",
                "tag": "to-portal",
                "settings": {
                    "address": "127.0.0.1",
                    "port": vless2,
                    "id": UUID,
                    "encryption": "none",
                    "reverse": {"tag": "reverse-in"},
                },
            },
        ],
    }
    pp2, pcfg2, plog2 = launch(portal2, "portal2")
    try:
        check("portal2 起来", wait_port(socks2))
        bp2, bcfg2, blog2 = launch(bridge2, "bridge2")
        try:
            check("bridge2 起来", wait_port(noop2))
            deadline = time.time() + 8
            while time.time() < deadline:
                if "portal worker established" in read_log(plog2):
                    break
                time.sleep(0.1)
            # 目标故意选不可达的 TEST-NET-1：只有 bridge 侧 redirect 生效才会通。
            s2 = socks_connect(socks2, "192.0.2.1", 80)
            check("不可达目标仍建立连接（redirect 生效）", s2 is not None)
            if s2:
                s2.sendall(b"redirected-through-routing")
                s2.settimeout(6)
                got = b""
                while len(got) < 26:
                    chunk = s2.recv(4096)
                    if not chunk:
                        break
                    got += chunk
                check("redirect 后回程数据正确", got == b"redirected-through-routing", repr(got))
                s2.close()
            # 命中 `reverse-in → reverse-direct` 后，freedom 的 redirect 把目标改写成本地 echo，
            # 日志里能看到改写后的拨号目标（原始目标 192.0.2.1 只出现在 received request 行）。
            check(
                "bridge 侧按 routing 改写了目标",
                f"connection opened to tcp:127.0.0.1:{echo2.port}" in read_log(blog2),
                read_log(blog2)[-400:],
            )
        finally:
            bp2.terminate()
            try:
                bp2.wait(5)
            except subprocess.TimeoutExpired:
                bp2.kill()
            os.unlink(bcfg2)
    finally:
        pp2.terminate()
        try:
            pp2.wait(5)
        except subprocess.TimeoutExpired:
            pp2.kill()
        os.unlink(pcfg2)
        echo2.stop = True
        echo2.sock.close()

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())