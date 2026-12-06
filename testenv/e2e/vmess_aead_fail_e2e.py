#!/usr/bin/env python3
"""批次 421：vmess 的 `AEAD read failed` 两个分支。

官方 26.11.9 实测（`proxy/vmess/encoding/server.go::DecodeRequestHeader` +
`app/proxyman/inbound`），三种篡改（可篡改 TCP 中继）：
- 长度段 AEAD 失败 → `common/drain: common/drain: unable to drain connection > EOF >
  proxy/vmess/encoding: AEAD read failed > cipher: message authentication failed`
- payload 段 AEAD 失败 → 同上（同一个 `shouldDrain=true` 文案）
- 长度段读不满    → `… > proxy/vmess/encoding: AEAD read failed, drain skipped > unexpected EOF`
`connection ends` 行是 `proxy/vmess/inbound: invalid request from <peer> >` + 同一段文本，
`from <peer> rejected ` 行是纯文本（不带 `invalid request from`）。

rxray 原来：AEAD 失败报 `vmess: open`（aead 库错误），EOF 报 `early eof`，且都不 drain、不写 rejected。

# E2E_PORTS: 22851-22899
"""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
ASSET = os.path.join(ROOT, "bin")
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


def free_port(start):
    if os.environ.get("E2E_PORT_BASE"):
        # 并行跑（`run_e2e.py -j N`）时走分片窗口：`sitecustomize.py` 会把 `bind(..., 0)`
        # 落到本分片独占的端口段里。否则各分片都从同一个固定起点往后扫，扫到同一批端口，
        # 并行阶段就撞车（串行复跑又好了）。
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
        finally:
            s.close()
    for p in range(start, start + 60):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def echo_server(port, stop):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    s.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except (OSError, TimeoutError):
            continue
        try:
            d = c.recv(1024)
            c.sendall(b"ECHO:" + d)
        except OSError:
            pass
        finally:
            c.close()
    s.close()


def srv_cfg(port):
    return {"log": {"loglevel": "debug", "access": "", "error": ""},
            "inbounds": [{"tag": "vm-in", "listen": "127.0.0.1", "port": port, "protocol": "vmess",
                          "settings": {"clients": [{"id": UUID, "email": "v1@example.com"}]}}],
            "outbounds": [{"tag": "f", "protocol": "freedom",
                           "settings": {"finalRules": [{"action": "allow", "network": "tcp",
                                                        "ip": ["127.0.0.0/8"]}]}}]}


def cli_cfg(sport, relay_port):
    return {"log": {"loglevel": "warning", "access": "none", "error": ""},
            "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": sport, "protocol": "socks",
                          "settings": {"udp": False}}],
            "outbounds": [{"tag": "vm", "protocol": "vmess",
                           "settings": {"vnext": [{"address": "127.0.0.1", "port": relay_port,
                                                   "users": [{"id": UUID, "security": "auto"}]}]}}]}


class Relay(threading.Thread):
    def __init__(self, lport, sport, case):
        super().__init__(daemon=True)
        self.lport, self.sport, self.case = lport, sport, case
        self.stop = threading.Event()
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", lport))
        self.srv.listen(16)
        self.srv.settimeout(0.2)

    def run(self):
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except (OSError, TimeoutError):
                continue
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()
        self.srv.close()

    def handle(self, c):
        u = None
        try:
            c.settimeout(5.0)
            buf = b""
            need = 16 + 18 + 8 + 1 if self.case != "eof" else 20
            while len(buf) < need:
                d = c.recv(65536)
                if not d:
                    break
                buf += d
            if len(buf) < 16:
                return
            if self.case == "aead_len":
                buf = buf[:16] + bytes([buf[16] ^ 0xFF]) + buf[17:]
            elif self.case == "aead_payload":
                pos = 16 + 18 + 8
                buf = buf[:pos] + bytes([buf[pos] ^ 0xFF]) + buf[pos + 1:]
            elif self.case == "eof":
                buf = buf[:20]
            u = socket.create_connection(("127.0.0.1", self.sport), timeout=5)
            u.sendall(buf)
            # 首包之后不再转发；随机 drain 长度可能读满或以 EOF 收场。
            time.sleep(0.3)
            u.close()
            c.close()
        except OSError:
            pass
        finally:
            for s in (c, u):
                if s is None:
                    continue
                try:
                    s.close()
                except OSError:
                    pass


def one_client(sport, dst):
    deadline = time.time() + 8
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", sport), timeout=1)
            break
        except OSError:
            if time.time() >= deadline:
                return b""
            time.sleep(0.1)
    try:
        s.settimeout(4)
        s.sendall(b"\x05\x01\x00")
        s.recv(2)
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dst.to_bytes(2, "big"))
        s.recv(10)
        s.sendall(b"PING")
        try:
            return s.recv(64)
        finally:
            s.close()
    except OSError:
        return b""


def run(which, case, echo):
    bp = OFFICIAL if which == "official" else RXRAY
    # 三个范围原本会重叠；先同时占用三个不同端口，再交给各进程绑定。
    ports = []
    probes = []
    for port in range(22851, 22891):
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            probe.close()
            continue
        probes.append(probe)
        ports.append(port)
        if len(ports) == 3:
            break
    for probe in probes:
        probe.close()
    if len(ports) != 3:
        raise RuntimeError("no free port")
    srv, relay, sport = ports
    d = tempfile.mkdtemp()
    json.dump(srv_cfg(srv), open(os.path.join(d, "s.json"), "w"))
    json.dump(cli_cfg(sport, relay), open(os.path.join(d, "c.json"), "w"))
    env = {**os.environ, "XRAY_LOCATION_ASSET": ASSET}
    p1 = subprocess.Popen([bp, "run", "-c", os.path.join(d, "s.json")], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, env=env)
    lines = []

    def pump():
        for ln in p1.stdout:
            lines.append(ln.rstrip("\n"))
    pumping = threading.Thread(target=pump, daemon=True)
    pumping.start()
    time.sleep(1.6)
    rl = Relay(relay, srv, case)
    rl.start()
    time.sleep(0.3)
    p2 = subprocess.Popen([OFFICIAL, "run", "-c", os.path.join(d, "c.json")], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, env=env)
    time.sleep(1.2)
    got = one_client(sport, echo)
    time.sleep(1.2)
    rl.stop.set()
    rl.join(timeout=2)
    p2.terminate()
    try:
        p2.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p2.kill()
        p2.wait(timeout=5)
    p1.terminate()
    try:
        p1.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p1.kill()
        p1.wait(timeout=5)
    # 等服务端 stdout 到 EOF 并读完尾部日志，再执行本轮断言。
    pumping.join(timeout=2)
    return got, lines


def rows(lines, needle):
    return [l for l in lines if needle in l]


def main():
    stop = threading.Event()
    echo = free_port(22891)
    threading.Thread(target=echo_server, args=(echo, stop), daemon=True).start()

    # `BehaviorSeedLimitedDrainer` 的 DrainSize 是按 `behaviorSeed` 随机出来的
    # （`54 + detRoll(3266) + Roll(Roll(64)+1)`）。读满打印 `drained connection`，
    # 对端先关则打印 `unable to drain connection > EOF` —— 取决于双方的时序与这个
    # 随机值，两种都是官方行为，不能只认一种。
    def drain_ok(actual, tail):
        return actual in (
            f"common/drain: common/drain: unable to drain connection > EOF > {tail}",
            f"common/drain: common/drain: drained connection > {tail}",
        )

    tails = {
        "aead_len": "proxy/vmess/encoding: AEAD read failed > cipher: message authentication failed",
        "aead_payload": "proxy/vmess/encoding: AEAD read failed > cipher: message authentication failed",
        "eof": "proxy/vmess/encoding: AEAD read failed, drain skipped > unexpected EOF",
    }
    for which in ("official", "rxray"):
        print(f"== {which}")
        for case, tail in tails.items():
            got, lines = run(which, case, echo)
            rej = rows(lines, " rejected ")
            ends = rows(lines, "connection ends > proxy/vmess/inbound: invalid request from")
            check(f"{which} {case} 客户端无回包", got == b"", repr(got))
            check(f"{which} {case} 有 rejected 行", len(rej) == 1, str(lines))
            if rej:
                check(f"{which} {case} rejected 文本",
                      drain_ok(rej[0].split("rejected  ", 1)[-1], tail),
                      rej[0])
            check(f"{which} {case} 有收尾行", len(ends) == 1, str(lines))
            if ends:
                check(f"{which} {case} 收尾文本",
                      drain_ok(ends[0].split("invalid request from ", 1)[-1].split(" > ", 1)[-1], tail),
                      ends[0])
            check(f"{which} {case} 无 tunneling/accepted",
                  not rows(lines, "tunneling request") and not rows(lines, "accepted "),
                  "unexpected rows")

    print(f"RESULT ok={ok} fail={fail}")
    stop.set()
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
