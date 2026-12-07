#!/usr/bin/env python3
"""`finalmask.filter` 在各类 TCP 入站上的生效范围（对齐官方 transport 层）。

官方把 `filter` 包在 `internet.ListenTCP` 的 listener 外面，所以**任何**走 TCP
监听的入站配了都生效；rxray 早先只在 vless/vmess/trojan 的 accept 钩子里接线，
`validate.rs` 对其它协议直接报「not implemented」。

判定方式：连接建立后立刻读一次。
- 被 filter 拦掉：服务端 accept 后马上 close，客户端很快拿到 EOF；
- 没被拦：协议处理还在等握手 / 已经回包，读要么超时，要么拿到数据。

每种协议跑两遍（有 filter / 无 filter），并与官方二进制对照。
用法：python3 testenv/e2e/finalmask_filter_inbound_e2e.py
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
OFFICIAL = os.path.join(TESTENV, "bin", "xray")
ASSET = os.path.join(TESTENV, "bin")

BASE = int(os.environ.get("E2E_PORT_BASE", "27000"))
UUID = str(uuid.uuid4())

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


def free_port(start):
    for p in range(start, start + 200):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
        except OSError:
            s.close()
            continue
        s.close()
        return p
    raise RuntimeError("no free port")


def write_cfg(obj):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(obj, f, indent=2)
    f.close()
    return f.name


def settings_for(protocol, echo_port):
    if protocol == "socks":
        return {}
    if protocol in ("http", "mixed"):
        return {}
    if protocol == "shadowsocks":
        return {"method": "aes-256-gcm", "password": "p"}
    if protocol == "trojan":
        return {"clients": [{"password": "p"}]}
    if protocol == "vless":
        return {"clients": [{"id": UUID}], "decryption": "none"}
    if protocol == "vmess":
        return {"clients": [{"id": UUID}]}
    if protocol == "dokodemo-door":
        return {"address": "127.0.0.1", "port": echo_port, "network": "tcp"}
    raise ValueError(protocol)


def inbound_cfg(protocol, port, echo_port, filtered):
    inb = {
        "tag": f"{protocol}-in",
        "protocol": protocol,
        "listen": "127.0.0.1",
        "port": port,
        "settings": settings_for(protocol, echo_port),
    }
    if filtered:
        inb["streamSettings"] = {
            "network": "tcp",
            "finalmask": {"tcp": [{"type": "filter", "settings": {"blockedSourceIPs": ["127.0.0.0/8"]}}]},
        }
    else:
        inb["streamSettings"] = {"network": "tcp"}
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [inb],
        "outbounds": [{"protocol": "freedom", "settings": {}}],
    }


def echo_server(port):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    c.sendall(d)
            except OSError:
                pass
            finally:
                c.close()

    import threading

    threading.Thread(target=serve, daemon=True).start()
    return srv


def wait_port(port, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
            s.close()
            return True
        except OSError:
            time.sleep(0.15)
    return False


def probe(protocol, port, echo_port):
    """连上后按协议发一小段握手字节，返回 (是否很快 EOF, 收到的字节)。"""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    if protocol == "socks":
        payload = b"\x05\x01\x00"
    elif protocol == "http":
        payload = b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    elif protocol == "mixed":
        payload = b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    elif protocol == "shadowsocks":
        payload = b"\x01\x02\x03\x04"
    elif protocol == "trojan":
        # 正确口令 "p" + CONNECT 到 echo 端口，后面带一段带标记的数据：
        # 没被 filter 拦就能拿到回显，被拦就是立刻 EOF。
        # trojan 首行是 hex(sha224(password))，不是明文口令。
        pw = hashlib.sha224(b"p").hexdigest().encode()
        payload = pw + b"\r\n\x01\x01\x7f\x00\x00\x01" + echo_port.to_bytes(2, "big") + b"trojan-filter\n"
    elif protocol == "vless":
        payload = b"\x00\x01\x02\x03\x04\x05"
    elif protocol == "vmess":
        payload = b"\x00" + b"\x11" * 40
    elif protocol == "dokodemo-door":
        payload = b"probe\n"
    else:
        raise ValueError(protocol)
    t0 = time.time()
    s.sendall(payload)
    s.settimeout(2.5)
    got = b""
    eof_fast = False
    try:
        while True:
            d = s.recv(4096)
            if not d:
                eof_fast = (time.time() - t0) < 1.0
                break
            got += d
            if len(got) > 200:
                break
    except socket.timeout:
        pass
    except OSError:
        eof_fast = (time.time() - t0) < 1.0
    s.close()
    return eof_fast, got


def run_case(binary, label, protocol, filtered, echo_port):
    port = free_port(BASE + 1)
    cfg = write_cfg(inbound_cfg(protocol, port, echo_port, filtered))
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    logs = os.path.join(TESTENV, "logs")
    os.makedirs(logs, exist_ok=True)
    log = open(os.path.join(logs, f"filterinb-{label}-{protocol}-{int(filtered)}.log"), "w")
    proc = subprocess.Popen([binary, "run", "-c", cfg], stdout=log, stderr=log, text=True, env=env)
    try:
        if not wait_port(port):
            check(f"[{label}/{protocol}/{'filter' if filtered else 'plain'}] 已监听", False)
            return None
        time.sleep(0.2)
        return probe(protocol, port, echo_port)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()
        time.sleep(0.15)


def main():
    echo_port = free_port(BASE + 210)
    echo = echo_server(echo_port)
    protocols = ["socks", "http", "mixed", "shadowsocks", "trojan", "vless", "vmess", "dokodemo-door"]
    try:
        print("== 配置校验：所有 TCP 入站都接受 finalmask.filter ==")
        for proto in protocols:
            port = free_port(BASE + 1)
            cfg = write_cfg(inbound_cfg(proto, port, echo_port, True))
            env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
            p = subprocess.run([BIN, "run", "-test", "-c", cfg], capture_output=True, text=True, env=env, timeout=40)
            out = p.stdout + p.stderr
            check(f"[{proto}] -test 通过", "Configuration OK." in out, out.strip().splitlines()[-1] if out.strip() else "")
            if os.path.exists(OFFICIAL):
                q = subprocess.run(
                    [OFFICIAL, "run", "-test", "-c", cfg], capture_output=True, text=True, env=env, timeout=40
                )
                qout = q.stdout + q.stderr
                check(f"[{proto}] 官方同样通过", "Configuration OK." in qout, qout.strip().splitlines()[-1] if qout.strip() else "")

        print("== 运行期：filter 在每种入站上都真的丢连接 ==")
        for proto in protocols:
            plain = run_case(BIN, "rxray", proto, False, echo_port)
            filt = run_case(BIN, "rxray", proto, True, echo_port)
            if plain is None or filt is None:
                continue
            check(f"[{proto}] 无 filter 时不立即 EOF", not plain[0], f"eof={plain[0]} got={plain[1][:40]!r}")
            check(f"[{proto}] 有 filter 时立即 EOF", filt[0], f"eof={filt[0]} got={filt[1][:40]!r}")
            if os.path.exists(OFFICIAL):
                of = run_case(OFFICIAL, "official", proto, True, echo_port)
                if of is not None:
                    check(f"[{proto}] 官方同样立即 EOF", of[0], f"eof={of[0]} got={of[1][:40]!r}")
    finally:
        echo.close()

    print("== tun：官方编译 filter 但 L3 没有 TCP accept 层，配置照旧通过 ==")
    tun_cfg = write_cfg(
        {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "tun-in",
                    "protocol": "tun",
                    "settings": {"address": ["198.18.0.1/30"], "name": "rx0"},
                    "streamSettings": {
                        "finalmask": {
                            "tcp": [{"type": "filter", "settings": {"blockedSourceIPs": ["127.0.0.0/8"]}}]
                        }
                    },
                }
            ],
            "outbounds": [{"protocol": "freedom", "settings": {}}],
        }
    )
    env = dict(os.environ, XRAY_LOCATION_ASSET=ASSET)
    p = subprocess.run([BIN, "run", "-test", "-c", tun_cfg], capture_output=True, text=True, env=env, timeout=40)
    out = p.stdout + p.stderr
    check("[tun] -test 通过（filter 归档不生效）", "Configuration OK." in out, out.strip().splitlines()[-1] if out.strip() else "")
    if os.path.exists(OFFICIAL):
        q = subprocess.run([OFFICIAL, "run", "-test", "-c", tun_cfg], capture_output=True, text=True, env=env, timeout=40)
        qout = q.stdout + q.stderr
        check("[tun] 官方同样通过", "Configuration OK." in qout, qout.strip().splitlines()[-1] if qout.strip() else "")

    print(f"\nSUMMARY: {ok} ok / {fail} err")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())