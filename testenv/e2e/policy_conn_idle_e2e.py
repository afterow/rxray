#!/usr/bin/env python3
"""`policy.levels.<level>.connIdle` 在 TCP 隧道里的**实际**行为（官方对照）。

官方代码看起来是「空闲就断」：`proxy/freedom/freedom.go:408-415` 建连后
`signal.CancelAfterInactivity(ctx, cancel, plcy.Timeouts.ConnectionIdle)`，
两个方向的 `buf.Copy` 都 `buf.UpdateActivity(timer)`。

但取消的只是 context，打断不了阻塞中的 `io.Reader.Read`，所以实测结论是：
**`connIdle: 1` 下静置数秒，连接不会断，随后发数据照样通**。本用例把这个行为
固定下来，防止 rxray「多做一层静置就断的超时」而与官方分叉。

每条用例两侧各跑一遍（官方 26.11.9 / rxray）：
  A. `policy.levels."0".connIdle = 1` → 首包有回显；静置 2.5s 后再发一包，仍有回显；
  B. 不写 `policy`（默认 300s） → 同上。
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
    """TCP echo 桩：回显收到的字节；返回端口。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    port = s.getsockname()[1]

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    def serve(c):
        try:
            while True:
                data = c.recv(4096)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    threading.Thread(target=loop, daemon=True).start()
    return port


def cfg(socks_port, conn_idle):
    c = {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [{"protocol": "freedom", "settings": {}}],
    }
    if conn_idle is not None:
        c["policy"] = {"levels": {"0": {"connIdle": conn_idle}}}
    return c


def start(binary, conf):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(conf, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen([binary, "run", "-c", f.name],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    p._cfg = f.name  # noqa: SLF001
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()
    try:
        os.unlink(p._cfg)  # noqa: SLF001
    except OSError:
        pass


def socks_connect(port, dest_port, timeout=6):
    """经 socks5 CONNECT 打到 127.0.0.1:dest_port。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("socks 握手失败")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", dest_port))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise RuntimeError(f"socks CONNECT 失败 rep={rep!r}")
    s.settimeout(timeout)
    return s


def run_side(binary, label, base_port, echo_port):
    for tag, idle in (("connIdle=1", 1), ("默认 300s", None)):
        p = start(binary, cfg(base_port, idle))
        base_port += 1
        time.sleep(1.3)
        try:
            s = socks_connect(base_port - 1, echo_port)
            s.sendall(b"a")
            first = s.recv(8)
            check(f"{label} {tag} 首包有回显", first == b"a", f"got={first!r}")
            time.sleep(2.5)  # 静置，远超 connIdle=1
            s.sendall(b"b")
            after = s.recv(8)
            check(
                f"{label} {tag} 静置 2.5s 后仍可收发（官方行为）",
                after == b"b",
                f"got={after!r}",
            )
            s.close()
        except Exception as e:  # noqa: BLE001
            check(f"{label} {tag} 场景", False, f"异常 {e}")
        finally:
            stop(p)
        time.sleep(0.3)


def main():
    echo_port = echo_server()
    print(f"TCP echo 桩 {echo_port}")
    print("== 官方 26.11.9 ==")
    run_side(OFFICIAL, "官方", 19921, echo_port)
    print("== rxray ==")
    run_side(RXRAY, "rxray", 19931, echo_port)
    print()
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())