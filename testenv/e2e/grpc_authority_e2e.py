#!/usr/bin/env python3
"""grpc 出站的 `authority` 与 `user_agent`（`#55`）。

官方 `infra/conf/transport_method.go` 的 `GRPCConfig` 有 `authority` / `user_agent`，
`Build()` 后分别落到 gRPC dial 的 `WithAuthority` 与用户代理头。rxray 原先解析了这两个键
但运行期没用（`:authority` 始终是目标地址），本用例用 python `h2` 假服务端抓 HEADERS，
核对官方与 rxray 发出的 `:authority` 与 `user-agent` 一致。

# E2E_PORTS: 26581-26589
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

import h2.config
import h2.connection
import h2.events

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RX = os.path.join(ROOT, "target", "debug", "rxray")
OFF = os.path.join(ROOT, "testenv", "bin", "xray")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
H2PORT = 26581
SOCKS = 26582
AUTHORITY = "cfg-authority.example"
UA = "rxray-grpc-ua"
SERVICE = "svc"

ok = 0
fail = 0
seen = {}


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def h2_capture(tag):
    """单个连接上抓第一组 HEADERS，记录 :authority / user-agent。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", H2PORT))
    srv.listen(4)

    def loop():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        conn.settimeout(6)
        cfg = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        c = h2.connection.H2Connection(config=cfg)
        try:
            c.initiate_connection()
            conn.sendall(c.data_to_send())
            got = False
            end = time.time() + 6
            while time.time() < end and not got:
                data = conn.recv(65536)
                if not data:
                    break
                events = c.receive_data(data)
                to_send = c.data_to_send()
                if to_send:
                    conn.sendall(to_send)
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        headers = dict(ev.headers)
                        seen[tag] = (headers.get(":authority"), headers.get("user-agent"))
                        got = True
                        break
            to_send = c.data_to_send()
            if to_send:
                conn.sendall(to_send)
        except Exception as e:  # noqa: BLE001
            seen[tag] = ("<err>", str(e))
        finally:
            try:
                conn.close()
            except OSError:
                pass
            srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def wait_port(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def run_case(bin_path, tag):
    srv = h2_capture(tag)
    tmp = tempfile.mkdtemp()
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": H2PORT,
                            "users": [{"id": UUID, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "grpc",
                    "grpcSettings": {
                        "serviceName": SERVICE,
                        "authority": AUTHORITY,
                        "user_agent": UA,
                    },
                },
            }
        ],
    }
    path = os.path.join(tmp, "c.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([bin_path, "run", "-c", path], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    try:
        if not wait_port(SOCKS):
            check(f"{tag}: 起监听", False)
            return
        # 一次 socks 请求触发 grpc 出站拨号
        s = socket.create_connection(("127.0.0.1", SOCKS), 2)
        s.settimeout(3)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + (1).to_bytes(2, "big"))
        time.sleep(2.0)
        s.close()
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
        srv.close()
    seen_tuple = seen.get(tag)
    check(f"{tag}: 抓到 HEADERS", seen_tuple is not None, repr(seen_tuple))
    if seen_tuple:
        check(f"{tag}: :authority 用配置值", seen_tuple[0] == AUTHORITY, repr(seen_tuple[0]))
        check(f"{tag}: user-agent 用配置值", seen_tuple[1] == UA, repr(seen_tuple[1]))


def main():
    print("grpc authority / user_agent（#55）")
    run_case(OFF, "official")
    run_case(RX, "rxray")
    print(f"RESULT ok={ok} fail={fail}")


if __name__ == "__main__":
    main()
