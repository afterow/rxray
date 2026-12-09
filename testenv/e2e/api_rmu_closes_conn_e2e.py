#!/usr/bin/env python3
"""`rmu` 之后该用户**正在跑**的连接要被断掉（官方 master 的 #7545）。

注意：`v26.11.9` 这个基线**还没有**这条 —— #7545「API: Close connections after removing
user or inbound」是 2026-12-08 才进 master 的，官方 26.11.9 二进制实测 `rmu` 之后老连接照样
能通。rxray 这里跟的是 master 的行为，属于有意前移，所以本用例把两边都钉住：

  official（26.11.9）：`rmu` 之后老连接**仍然通**（基线口径，断言它没变）
  rxray：`rmu` 之后老连接**立刻不通**，新连接也被拒

步骤：socks 进、vless 出穿到本地 echo，先确认能通；`api rmu -tag=v a@x`；再沿老连接发数据
看还能不能拿到回声。不看 FIN：官方客户端在自己的 vless 连接被取消后不一定会立刻关 socks 侧。

# E2E_PORTS: 25301-25319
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
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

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


class Holder:
    """一个只挂着不主动关的 TCP 服务：收到什么回什么，连接一直开着。"""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.conns = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.conns.append(c)

            def handle(c=c):
                while True:
                    try:
                        d = c.recv(4096)
                    except OSError:
                        return
                    if not d:
                        return
                    try:
                        c.sendall(d)
                    except OSError:
                        return

            threading.Thread(target=handle, daemon=True).start()

    def close(self):
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass


def wait_port(port, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def start(binary, cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"rmu-close-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logf = open(f"/tmp/rmu-close-{name}.log", "w")
    proc = subprocess.Popen([binary, "run", "-c", path], stdout=logf, stderr=logf)
    return proc, path, logf


def server_cfg(api_port, vless_port):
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
                "settings": {"clients": [{"id": UUID, "email": "a@x"}], "decryption": "none"},
                "streamSettings": {"network": "tcp"},
            },
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]},
            },
            {"tag": "api", "protocol": "blackhole"},
        ],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]},
    }


def client_cfg(vless_port, socks_port):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": vless_port,
                                        "users": [{"id": UUID, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp"},
            }
        ],
    }


def open_tunnel(socks_port, target_port, payload):
    """建一条 socks 隧道并回显一次；返回 (socket, 是否通)。"""
    s = socket.create_connection(("127.0.0.1", socks_port), 5)
    s.settimeout(5)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        return None, False
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + target_port.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        return None, False
    s.sendall(payload)
    got = b""
    deadline = time.time() + 5
    while len(got) < len(payload) and time.time() < deadline:
        try:
            d = s.recv(4096)
        except (socket.timeout, ConnectionResetError, BrokenPipeError):
            break
        if not d:
            break
        got += d
    return s, got == payload


def tunnel_dead(sock, timeout=4.0):
    """隧道被断之后，沿这条连接再发数据应该拿不到回声（对端断开 / RST / 干等）。

    只看 FIN 不够：官方客户端在自己的 vless 连接被服务端取消后，不一定会立刻把
    socks 那一侧也关掉，但数据一定过不去了。
    """
    sock.settimeout(timeout)
    try:
        sock.sendall(b"AFTER-RMU")
    except (ConnectionResetError, BrokenPipeError):
        return True
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            d = sock.recv(4096)
        except (ConnectionResetError, BrokenPipeError):
            return True
        except socket.timeout:
            return True
        if not d:
            return True
        return False
    return True


def scenario(binary, tag, expect_close):
    holder = Holder()
    api_port, vless_port, socks_port = free_port(), free_port(), free_port()
    sp, spath, slog = start(binary, server_cfg(api_port, vless_port), f"{tag}-srv")
    cp = cpath = clog = None
    try:
        if not wait_port(vless_port) or not wait_port(api_port):
            check(f"{tag}: 服务端起来了", False)
            return
        cp, cpath, clog = start(binary, client_cfg(vless_port, socks_port), f"{tag}-cli")
        if not wait_port(socks_port):
            check(f"{tag}: 客户端起来了", False)
            return

        sock, flowed = open_tunnel(socks_port, holder.port, b"BEFORE")
        check(f"{tag}: 删人之前连接是通的", flowed)
        if not flowed:
            return

        r = subprocess.run(
            [binary, "api", "rmu", f"--server=127.0.0.1:{api_port}", "-tag=v", "a@x"],
            capture_output=True,
            text=True,
        )
        check(f"{tag}: rmu 返回成功", r.returncode == 0, r.stderr.strip() or r.stdout.strip())

        dead = tunnel_dead(sock, 4.0)
        if expect_close:
            check(f"{tag}: rmu 之后已有连接被断开", dead, "再发数据仍能收到回声，连接没被断")
        else:
            check(
                f"{tag}: 26.11.9 基线还没这条 —— 老连接照旧能通",
                not dead,
                "官方 26.11.9 也断了？那基线变了，得重新核对",
            )
        try:
            sock.close()
        except OSError:
            pass

        # 新连接应当直接认证失败（用户已经不在了）。
        again, flowed2 = open_tunnel(socks_port, holder.port, b"AFTER")
        check(f"{tag}: 之后的新连接不通", not flowed2)
        if again is not None:
            try:
                again.close()
            except OSError:
                pass
    finally:
        for p in (cp, sp):
            if p is None:
                continue
            try:
                p.terminate()
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        for f in (cpath, spath):
            if f and os.path.exists(f):
                os.unlink(f)
        for f in (clog, slog):
            if f:
                try:
                    f.close()
                except OSError:
                    pass
        holder.close()


def main():
    if not os.path.exists(RXRAY):
        print(f"缺 rxray 二进制：{RXRAY}")
        return 1
    scenario(OFFICIAL, "official", expect_close=False)
    scenario(RXRAY, "rxray", expect_close=True)
    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())