#!/usr/bin/env python3
"""批次 475：VLESS 反向代理（rvs / 命令 0x04）第一层对拍。

wire 上 rvs 与 mux 一样不带 port/地址，官方 `proxy/vless/encoding` 把目标固定成
`v1.rvs.cool:0`；能不能用不取决于命令，而取决于该用户的 `reverse.tag`：
没有就回 `reverse: user <uuid> is not allowed to create reverse proxy` 并关连接
（官方 inbound.go 的 `GetReverse` 失败分支）。

本用例对拍这条错误路径（`received request` 行 + `connection ends` 行逐字比），
并验证 rxray 侧配了 tag 的用户：先落 `received request for tcp:v1.rvs.cool:0`，
再打「数据面尚未实现」并关连接（mux 反向通道在后续批次补齐，届时改成对拍成功路径）。

# E2E_PORTS: 12710-12730
"""
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

USER_ID = "ac04551d-6ebf-4685-86e2-17c12491f7f4"
REVERSE_TAG = "rvs-demo"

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


def make_config(port, reverse_tag=None):
    client = {"id": USER_ID}
    if reverse_tag:
        client["reverse"] = {"tag": reverse_tag}
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "tag": "vless-rvs",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {"clients": [client], "decryption": "none"},
            }
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }


def launch(binary, cfg, name):
    fd, path = tempfile.mkstemp(prefix=f"rvs-{name}-", suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    logpath = f"/tmp/vless_reverse_rvs-{name}.log"
    log = open(logpath, "wb")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "XRAY_LOCATION_ASSET": ASSET},
    )
    port = cfg["inbounds"][0]["port"]
    for _ in range(200):
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return proc, path, logpath
        except OSError:
            time.sleep(0.05)
    return proc, path, logpath


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


def send_rvs(port):
    """发一个只带命令行 0x04 的 VLESS 请求，返回服务端在关闭前的回包。"""
    body = bytes([0]) + uuid.UUID(USER_ID).bytes + bytes([0, 4])
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(body)
    s.settimeout(3.0)
    got = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            got += chunk
    except (socket.timeout, ConnectionResetError, ConnectionAbortedError):
        pass
    s.close()
    return got


def norm(line):
    """去掉时间戳与连接 id 前缀，只留「包名: 内容」。"""
    line = re.sub(r"^\S+ \S+ ", "", line.strip())
    # 官方/ rxray 的前缀是 `[<级别>] [<连接 id>]`，连接 id 每条不同，逐层剥掉。
    line = re.sub(r"^(\[[^\]]+\] )+", "", line)
    return line


def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", errors="replace") as f:
        return [norm(x) for x in f if x.strip()]


def wait_line(path, needle, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for line in read_lines(path):
            if needle in line:
                return line
        time.sleep(0.05)
    return None


def run_case(binary, name, reverse_tag=None):
    port = free_port()
    proc, cfg_path, logpath = launch(binary, make_config(port, reverse_tag), name)
    try:
        if proc.poll() is not None:
            return None, None, None
        got = send_rvs(port)
        req = wait_line(logpath, "received request for tcp:v1.rvs.cool:0")
        end = wait_line(logpath, "connection ends > proxy/vless/inbound")
        return got, req, end
    finally:
        stop(proc)
        for p in (cfg_path,):
            if os.path.exists(p):
                os.unlink(p)


def main():
    print("== 无 reverse.tag 的用户发 rvs：官方与 rxray 逐字对齐")
    o_got, o_req, o_end = run_case(OFFICIAL, "official-none")
    r_got, r_req, r_end = run_case(RXRAY, "rxray-none")
    check("官方落 received request", o_req is not None, str(o_req))
    check("rxray 落 received request", r_req is not None, str(r_req))
    check("received request 行一致", o_req == r_req, f"{o_req!r} vs {r_req!r}")
    check("官方 connection ends", o_end is not None, str(o_end))
    check("rxray connection ends", r_end is not None, str(r_end))
    check("connection ends 行一致", o_end == r_end, f"{o_end!r} vs {r_end!r}")
    check(
        "文案命中官方拒绝语",
        o_end is not None
        and o_end.endswith(f"reverse: user {USER_ID} is not allowed to create reverse proxy"),
        str(o_end),
    )
    check("两侧都不回包", o_got == b"" and r_got == b"", f"official={o_got!r} rxray={r_got!r}")

    print("== 配了 reverse.tag 的用户：连接变成反向通道（portal worker）")
    x_got, x_req, x_end = run_case(RXRAY, "rxray-tag", REVERSE_TAG)
    check("rxray(tag) 落 received request", x_req is not None, str(x_req))
    # 通道建立时 portal 先回 VLESS 响应头 `[0, 0]`，之后连接不再结束。
    # 响应头后面可能紧跟 mux 帧：通道注册后 portal 会起 Control 心跳
    # （官方 `heartbeat` 2 秒一跳、5 跳发 1 条），所以只断言前缀。
    check(
        "rxray(tag) 回 VLESS 响应头",
        x_got is not None and x_got.startswith(b"\x00\x00"),
        repr(x_got),
    )
    check("rxray(tag) 不报连接结束", x_end is None, str(x_end))
    check(
        "rxray(tag) 注册为 portal 通道",
        "app/reverse: portal worker established for tag rvs-demo"
        in "\n".join(read_lines(f"/tmp/vless_reverse_rvs-rxray-tag.log")),
    )

    print(f"\n{ok} passed, {fail} failed")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())