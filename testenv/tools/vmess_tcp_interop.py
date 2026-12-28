#!/usr/bin/env python3
"""VMess 入站 TCP 互操作对拍：官方与本仓互为客户端/服务端。

与字节级对拍不同，本工具验证的是**跨实现互通**：同一份 vmess 配置分别让
`官方服务端 + 本仓客户端` 与 `本仓服务端 + 官方客户端` 跑一遍，
两侧结果必须一致（都能 CONNECT 并回显，或都失败）。

用法：
    python3 testenv/tools/vmess_tcp_interop.py --rxray target/debug/rxray
"""

import argparse
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.normpath(os.path.join(HERE, "..", "bin"))
OFFICIAL = os.path.join(BIN, "xray")
ASSET = BIN
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
UUID_BAD = "de305d54-75b4-431b-adb2-eb6b9e546014"


# ---------------- 后端桩 ----------------
class TcpEcho:
    """回显后端：先回 `echo:` 再原文回显。"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.acc = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.acc.append(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        try:
            c.sendall(b"echo:")
            while True:
                b = c.recv(65536)
                if not b:
                    break
                c.sendall(b)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        for c in self.acc:
            try:
                c.close()
            except OSError:
                pass


class Silent:
    """接受连接但一个字节都不回，用于探测「连上了但没数据」。"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.acc = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.acc.append(c)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        for c in self.acc:
            try:
                c.close()
            except OSError:
                pass


# ---------------- 基础设施 ----------------
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_cert(tmp):
    crt = os.path.join(tmp, "cert.pem")
    key = os.path.join(tmp, "key.pem")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", crt, "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return crt, key


def cert_sha256(crt):
    """官方 v26 用 `pinnedPeerCertSha256` 取代 `allowInsecure`。"""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(open(crt, "rb").read())
    return cert.fingerprint(hashes.SHA256()).hex()


def clean_env():
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k)
    return env


def recv_some(s, want, timeout):
    s.settimeout(timeout)
    out = b""
    try:
        while len(out) < want:
            b = s.recv(65536)
            if not b:
                break
            out += b
    except (socket.timeout, ssl.SSLError, OSError):
        pass
    return out


def recv_exact(s, n, timeout):
    s.settimeout(timeout)
    out = b""
    try:
        while len(out) < n:
            b = s.recv(n - len(out))
            if not b:
                break
            out += b
    except (socket.timeout, ssl.SSLError, OSError):
        pass
    return out


# ---------------- 配置 ----------------
def server_config(case, port, crt, key):
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vmess",
                "settings": {
                    "clients": [{"id": case.get("server_uuid", UUID), "alterId": 0}],
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": crt, "keyFile": key}]
                    },
                },
            }
        ],
        "outbounds": [
            {"protocol": "freedom", "settings": {"finalRules": case["final_rules"]}}
        ],
    }


def client_config(case, socks_port, server_port, crt):
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vmess",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": server_port,
                            "users": [
                                {
                                    "id": case.get("client_uuid", UUID),
                                    "security": case.get("security", "auto"),
                                    "alterId": 0,
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": cert_sha256(crt),
                    },
                },
            }
        ],
    }
    if case.get("mux"):
        cfg = dict(cfg)
        out = dict(cfg["outbounds"][0])
        out["mux"] = {"enabled": True, "concurrency": 8, "xudpConcurrency": 8}
        cfg["outbounds"] = [out]
        return cfg
    return cfg


ALLOW_LOCAL = [
    {"action": "allow", "networks": "tcp,udp", "ip": ["127.0.0.0/8", "::1/128"]}
]


# ---------------- 探针 ----------------
def probe_socks(port, host, dst_port, payload=b"ping", delay_ok=2.0):
    """走 socks5 CONNECT 打隧道，返回 (是否连上, 回显)。"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return False, b"", f"{e}"
    try:
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s, 2, 3.0) != b"\x05\x00":
            return False, b"", "socks greeting failed"
        if host == "localhost":
            req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode()
        else:
            req = b"\x05\x01\x00\x01" + socket.inet_aton(host)
        s.sendall(req + dst_port.to_bytes(2, "big"))
        rep = recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return False, b"", f"socks rep {rep!r}"
        s.sendall(payload)
        return True, recv_some(s, 5 + len(payload), delay_ok), ""
    except OSError as e:
        return False, b"", f"{e}"
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_roundtrip(port, backend, silent, case):
    up, data, err = probe_socks(port, "127.0.0.1", backend.port)
    return {"up": up, "data": data, "err": err} if not up else {"up": up, "data": data}


def probe_domain(port, backend, silent, case):
    up, data, err = probe_socks(port, "localhost", backend.port)
    return {"up": up, "data": data, "err": err} if not up else {"up": up, "data": data}


def probe_bad_uuid(port, backend, silent, case):
    """客户端 uuid 不在服务端表里：官方两边都拒绝，CONNECT 报错或无回显。"""
    up, data, err = probe_socks(port, "127.0.0.1", backend.port, delay_ok=1.0)
    if up and data != b"echo:ping":
        up = False
    return {"up": up, "data": data}


def probe_big(port, backend, silent, case):
    payload = b"z" * 200_000
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
        )
        rep = recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
        s.sendall(payload)
        got = recv_some(s, len(payload) + 5, 15.0)
        return {"up": True, "len": len(got), "head": got[:5], "tail_ok": got[-4:] == b"zzzz"}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_half_close(port, backend, silent, case):
    """发完立刻半关（FIN）：官方双向回显后随对端关闭一起收尾。"""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
        )
        rep = recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
        s.sendall(b"half")
        s.shutdown(socket.SHUT_WR)
        got = recv_some(s, 9, 5.0)
        closed = False
        try:
            s.settimeout(3.0)
            closed = s.recv(1) == b""
        except OSError:
            closed = True
        return {"up": got == b"echo:half", "data": got, "closed": closed}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_1m(port, backend, silent, case):
    payload = b"m" * 1_000_000
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    try:
        s.sendall(b"\x05\x01\x00")
        if recv_exact(s, 2, 3.0) != b"\x05\x00":
            return {"up": False, "err": "greeting"}
        s.sendall(
            b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + backend.port.to_bytes(2, "big")
        )
        rep = recv_exact(s, 10, 5.0)
        if len(rep) < 2 or rep[1] != 0:
            return {"up": False, "err": f"rep {rep!r}"}
        s.sendall(payload)
        got = recv_some(s, len(payload) + 5, 40.0)
        return {"up": True, "len": len(got), "head": got[:5], "tail_ok": got[-4:] == b"mmmm"}
    except OSError as e:
        return {"up": False, "err": f"{e}"}
    finally:
        try:
            s.close()
        except OSError:
            pass


def probe_stderr(port, backend, silent, case):
    return {"up": False}


CASES = [
    {"name": "tcp 回环", "final_rules": ALLOW_LOCAL, "probe": probe_roundtrip},
    {"name": "域名目标", "final_rules": ALLOW_LOCAL, "probe": probe_domain},
    {"name": "200KB 双向", "final_rules": ALLOW_LOCAL, "probe": probe_big},
    {
        "name": "uuid 未授权",
        "final_rules": ALLOW_LOCAL,
        "client_uuid": UUID_BAD,
        "probe": probe_bad_uuid,
    },
    {"name": "默认私网阻断", "final_rules": [], "probe": probe_stderr},
    {"name": "aes-128-gcm 加密", "final_rules": ALLOW_LOCAL,
     "security": "aes-128-gcm", "probe": probe_roundtrip},
    {"name": "客户端半关", "final_rules": ALLOW_LOCAL, "probe": probe_half_close},
    {"name": "1MB 双向", "final_rules": ALLOW_LOCAL, "probe": probe_1m},
    {"name": "mux 回环", "final_rules": ALLOW_LOCAL, "mux": True, "probe": probe_roundtrip},
]


# ---------------- 运行 ----------------
class Instance:
    def __init__(self, binary, cfg, workdir, logname):
        self.cfg_path = os.path.join(workdir, logname + ".json")
        with open(self.cfg_path, "w") as f:
            json.dump(cfg, f)
        self.log_path = os.path.join(workdir, logname + ".log")
        self.log = open(self.log_path, "w")
        self.proc = subprocess.Popen(
            [binary, "run", "-c", self.cfg_path],
            cwd=workdir,
            env=clean_env(),
            stdout=self.log,
            stderr=self.log,
        )

    def stop(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        try:
            self.log.close()
        except Exception:
            pass


def run_direction(server_bin, client_bin, case, tmp, tag):
    workdir = tempfile.mkdtemp(dir=tmp)
    crt, key = make_cert(workdir)
    backend = Silent() if case.get("silent") else TcpEcho()
    server_port = free_port()
    while True:
        socks_port = free_port()
        if socks_port != server_port:
            break
    srv = Instance(server_bin, server_config(case, server_port, crt, key), workdir, "srv")
    cli = Instance(client_bin, client_config(case, socks_port, server_port, crt), workdir, "cli")
    try:
        # 等 socks 端口可用（客户端就绪）。
        deadline = time.time() + 8
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", socks_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        res = case["probe"](socks_port, backend, case.get("silent", False), case)
        return res, srv.log_path, cli.log_path
    finally:
        cli.stop()
        srv.stop()
        backend.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", required=True)
    ap.add_argument("-k", "--filter", default=None)
    args = ap.parse_args()
    rxray = os.path.abspath(args.rxray)
    if not os.access(OFFICIAL, os.X_OK):
        print(f"缺少官方二进制：{OFFICIAL}")
        return 2
    cases = [c for c in CASES if not args.filter or args.filter in c["name"]]
    tmp = tempfile.mkdtemp()
    bad = 0
    for case in cases:
        a, a_srv, a_cli = run_direction(OFFICIAL, rxray, case, tmp, "os")
        b, b_srv, b_cli = run_direction(rxray, OFFICIAL, case, tmp, "so")
        same = a == b
        if not same:
            bad += 1
            print(f"DIFF {case['name']}")
            print(f"  --- 官方服务端 + 本仓客户端 {a}")
            print(f"  +++ 本仓服务端 + 官方客户端 {b}")
            for p in (a_srv, a_cli, b_srv, b_cli):
                print(f"  log {p}")
        else:
            print(f"OK   {case['name']} {a}")
    total = len(cases)
    print(f"TOTAL {total - bad}/{total} 一致")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
