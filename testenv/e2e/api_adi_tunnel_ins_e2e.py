#!/usr/bin/env python3
"""`xray api adi` 动态加 hysteria / masque 入站后要真的监听。

这两条入站的大段构建逻辑（证书、ALPN、`MasquePool`、QUIC transport）在 `run.rs` 里
和启动期共用同一个 `spawn_inbound_listeners`，所以 `adi` 应当同样生效：新增后端口被
占用，`rmi` 移除后端口释放。此前清单里「adi 加 hysteria/masque 不监听」是旧结论。

# E2E_PORTS: 22961-22989
"""
import json
import os
import socket
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")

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


def free_port(udp=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def port_taken(port, udp=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def certs(d):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", os.path.join(d, "k.pem"), "-out", os.path.join(d, "c.pem"),
         "-days", "1", "-subj", "/CN=localhost"],
        check=True, capture_output=True)
    return os.path.join(d, "c.pem"), os.path.join(d, "k.pem")


def base_cfg(api_port):
    return {
        "log": {"loglevel": "debug"},
        "api": {"tag": "api", "services": ["HandlerService"]},
        "inbounds": [{"tag": "api-in", "listen": "127.0.0.1", "port": api_port,
                      "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}],
        "outbounds": [{"protocol": "freedom"}, {"tag": "api", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"],
                               "outboundTag": "api"}]},
    }


def tls(c, k):
    return {"certificates": [{"certificateFile": c, "keyFile": k}]}


def masque_in(port, c, k):
    return {"inbounds": [{
        "tag": "mq", "listen": "127.0.0.1", "port": port, "protocol": "masque",
        "settings": {"address": ["10.0.0.1/24"], "users": [{"email": "u1", "pass": "p1"}]},
        "streamSettings": {"network": "masque", "security": "tls",
                           "tlsSettings": tls(c, k)}}]}


def hysteria_in(port, c, k):
    return {"inbounds": [{
        "tag": "hy", "listen": "127.0.0.1", "port": port, "protocol": "hysteria",
        "settings": {"version": 2, "users": [{"email": "u1", "auth": "a2V5MQ=="}]},
        "streamSettings": {"network": "hysteria", "security": "tls",
                           "tlsSettings": tls(c, k)}}]}


def api(api_port, sub, path=None, extra=()):
    cmd = [RXRAY, "api", sub, "-s", f"127.0.0.1:{api_port}", *extra]
    if path:
        cmd.append(path)
    return subprocess.run(cmd, capture_output=True, text=True,
                          env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})


def main():
    d = tempfile.mkdtemp(prefix="adi-tunnel-")
    c, k = certs(d)
    api_port = free_port(udp=False)
    json.dump(base_cfg(api_port), open(os.path.join(d, "s.json"), "w"))
    log = open(os.path.join(d, "srv.log"), "wb")
    p = subprocess.Popen([RXRAY, "run", "-c", os.path.join(d, "s.json")],
                         stdout=log, stderr=log,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    time.sleep(1.8)
    try:
        for name, build, tag in (("masque", masque_in, "mq"), ("hysteria", hysteria_in, "hy")):
            port = free_port()
            f = os.path.join(d, f"{name}.json")
            json.dump(build(port, c, k), open(f, "w"))
            r = api(api_port, "adi", f)
            time.sleep(1.8)
            check(f"{name} adi 返回成功", r.returncode == 0, (r.stdout + r.stderr)[-160:])
            check(f"{name} adi 之后端口被占用", port_taken(port), f"port={port}")
            r = api(api_port, "rmi", tag)
            time.sleep(1.2)
            check(f"{name} rmi 返回成功", r.returncode == 0, (r.stdout + r.stderr)[-160:])
            check(f"{name} rmi 之后端口释放", not port_taken(port), f"port={port}")
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
