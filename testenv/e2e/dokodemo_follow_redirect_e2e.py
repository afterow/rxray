#!/usr/bin/env python3
"""`dokodemo-door` 的 `followRedirect`：目标取 iptables REDIRECT 之前的原始目的地址（TCP + UDP）。

官方走传输层：`transport/internet/tcp` 的 `tcpRedirect` 在 accept 后
`getsockopt(SO_ORIGINAL_DST)`，把结果塞进 `session.ContextWithOutbound`，
`proxy/dokodemo/dokodemo.go:113-121` 再从 context 取出当目标；取不到（既没有
outbound target 也没有 TLS SNI）就报 `unable to get destination`。

rxray：
- TCP 在 accept 之后取一次 `SO_ORIGINAL_DST`（`net/origdst.rs`）；
- UDP 在监听 socket 上开 `IP_RECVORIGDSTADDR`，每次 `recvmsg` 从辅助数据里取目的地址，
  会话按「来源 + 原始目的」区分。
没装 NAT 规则时内核不返回原始目的，两个实现都「取不到」，行为对齐。

验证方式：把 `127.0.0.2:<tp>` 的 TCP/UDP 用 `nat OUTPUT REDIRECT` 重定向到 dokodemo 的
监听端口，客户端连/发原地址，看回声能不能回来；rxray 自己拨原地址时要绕开这条规则，
所以按 uid 区分（rxray 用 root 跑，规则只匹配客户端 uid）。

需要 sudo 建 NAT 规则，拿不到就 SKIP（不判失败）。

# E2E_PORTS: 23321-23349
"""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTENV = os.path.join(ROOT, "testenv")
OFFICIAL = os.environ.get("XRAY_OFFICIAL_BIN") or os.path.join(TESTENV, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "target", "debug", "rxray")
ASSET = os.path.join(TESTENV, "bin")

PREFIX = b"ECHO:"
TARGET_IP = "127.0.0.2"
# IPv6 只有 ::1 一个回环地址，没法像 127.0.0.2 那样另起一个「被重定向的原目的」，
# 只能把「原目的」和「回声服务」都放在 ::1 的不同端口上。
TARGET6 = "::1"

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


def free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def can_sudo():
    return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


def nat_ok():
    r = subprocess.run(["sudo", "-n", "iptables", "-t", "nat", "-L", "-n"], capture_output=True)
    return r.returncode == 0


class TcpEcho(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.port = port
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((TARGET_IP, port))
        self.srv.listen(8)
        self.srv.settimeout(20)
        self.start()

    def run(self):
        try:
            while True:
                c, _ = self.srv.accept()
                threading.Thread(target=self.handle, args=(c,), daemon=True).start()
        except OSError:
            pass

    def handle(self, c):
        try:
            c.settimeout(8)
            d = c.recv(4096)
            c.sendall(PREFIX + d)
            c.close()
        except OSError:
            pass


class UdpEcho(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((TARGET_IP, port))
        self.sock.settimeout(20)
        self.start()

    def run(self):
        try:
            while True:
                d, peer = self.sock.recvfrom(4096)
                self.sock.sendto(PREFIX + d, peer)
        except OSError:
            pass


def _rule(args):
    # `-w` 等 xtables 锁：e2e 是并行跑的，两个用例可能同时改 nat 表。
    return subprocess.run(["sudo", "-n", "iptables", "-w", "5", "-t", "nat"] + args,
                          capture_output=True)


def add_rule(proto, tp, lp, client_uid):
    r = _rule(["-A", "OUTPUT", "-p", proto, "-d", TARGET_IP, "--dport", str(tp),
               "-m", "owner", "--uid-owner", str(client_uid),
               "-j", "REDIRECT", "--to-ports", str(lp)])
    return r.returncode == 0, (r.stderr or b"").decode(errors="replace")


def del_rule(proto, tp, lp, client_uid):
    _rule(["-D", "OUTPUT", "-p", proto, "-d", TARGET_IP, "--dport", str(tp),
           "-m", "owner", "--uid-owner", str(client_uid),
           "-j", "REDIRECT", "--to-ports", str(lp)])


CLIENT_SRC = r'''
import socket, sys
proto, ip, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if proto == "tcp":
    s = socket.socket(); s.settimeout(6)
    try:
        s.connect((ip, port)); s.sendall(b"HI")
        sys.stdout.write(repr(s.recv(256)))
    except OSError as e:
        sys.stdout.write(repr(e))
    finally:
        s.close()
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
    try:
        s.sendto(b"HI", (ip, port))
        sys.stdout.write(repr(s.recvfrom(256)[0]))
    except OSError as e:
        sys.stdout.write(repr(e))
    finally:
        s.close()
'''


def client_via(proto, port, as_uid=None):
    if as_uid is None:
        if proto == "tcp":
            s = socket.socket()
            s.settimeout(6)
            try:
                s.connect((TARGET_IP, port))
                s.sendall(b"HI")
                return s.recv(256)
            except OSError as e:
                return repr(e).encode()
            finally:
                s.close()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(6)
        try:
            s.sendto(b"HI", (TARGET_IP, port))
            return s.recvfrom(256)[0]
        except OSError as e:
            return repr(e).encode()
        finally:
            s.close()
    d = tempfile.mkdtemp(prefix="doko-client-")
    p = os.path.join(d, "c.py")
    open(p, "w").write(CLIENT_SRC)
    os.chmod(d, 0o755)
    os.chmod(p, 0o644)
    r = subprocess.run(["sudo", "-n", "setpriv", f"--reuid={as_uid}", f"--regid={as_uid}",
                        "--clear-groups", sys.executable, p, proto, TARGET_IP, str(port)],
                       capture_output=True, text=True, timeout=30)
    return (r.stdout or r.stderr).encode()


def start(binary, cfg, as_root):
    d = tempfile.mkdtemp(prefix="doko-redirect-")
    path = os.path.join(d, "c.json")
    json.dump(cfg, open(path, "w"))
    os.chmod(d, 0o755)
    os.chmod(path, 0o644)
    log_path = os.path.join(d, "log.txt")
    log = open(log_path, "wb")
    # 用 `sh -c exec` 让 sudo 当前台父进程，SIGTERM 会转发给 rxray。
    cmd = ["sudo", "-n", "sh", "-c", f'exec {binary} run -c {path}'] if as_root \
        else [binary, "run", "-c", path]
    p = subprocess.Popen(cmd, stdout=log, stderr=log,
                         env={**os.environ, "XRAY_LOCATION_ASSET": ASSET})
    p._log = log  # 让 trial 里统一关
    return p, path, log_path


def trial(binary, proto, as_root, client_uid):
    tp = free_port(socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    lp = free_port(socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    if proto == "tcp":
        TcpEcho(tp)
    else:
        UdpEcho(tp)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "dk", "listen": "127.0.0.1", "port": lp,
                      "protocol": "dokodemo-door",
                      "settings": {"followRedirect": True, "network": proto}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    good, err = add_rule(proto, tp, lp, client_uid)
    if not good:
        print(f"SKIP: 加 NAT 规则失败：{err.strip()}")
        raise SystemExit(0)
    p, cfg_path, log_path = start(binary, cfg, as_root)
    time.sleep(1.8)
    try:
        return client_via(proto, tp, as_uid=(None if as_root else client_uid)), log_path
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
        subprocess.run(["sudo", "-n", "pkill", "-f", cfg_path], capture_output=True)
        p._log.close()
        del_rule(proto, tp, lp, client_uid)


def probe_udp_redirect(client_uid, as_root):
    """验这台机器到底给不给 UDP 的原始目的辅助数据。

    只看「包有没有被重定向到 lp」是不够的：包到了、`IP_ORIGDSTADDR` 却没填，正是
    GitHub runner 上的情况（官方日志里 `accepted udp:127.0.0.1:<lp>`，拿到的是自己的
    监听地址）。所以这里直接 `recvmsg` 读 cmsg，把 `IP_ORIGDSTADDR` 解出来比对。

    返回 `(原目的, 探针端口)`；取不到或没这个选项时返回 `(None, port)`。
    """
    tp = free_port(socket.SOCK_DGRAM)
    lp = free_port(socket.SOCK_DGRAM)
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        srv.setsockopt(socket.SOL_IP, getattr(socket, "IP_RECVORIGDSTADDR", 20), 1)
    except OSError:
        srv.close()
        return None, tp
    srv.bind(("127.0.0.1", lp))
    srv.settimeout(8)
    good, _ = add_rule("udp", tp, lp, client_uid)
    if not good:
        srv.close()
        return None, tp
    seen = {}

    def once():
        try:
            _d, anc, _fl, _peer = srv.recvmsg(2048, socket.CMSG_SPACE(32))
            for lvl, typ, data in anc:
                if lvl != socket.SOL_IP or typ != 20 or len(data) < 8:
                    continue
                # `struct sockaddr_in`：family/port 各 2 字节，addr 4 字节。
                port = struct.unpack("!H", data[2:4])[0]
                seen["orig"] = (socket.inet_ntoa(data[4:8]), port)
        except OSError:
            pass

    try:
        t = threading.Thread(target=once, daemon=True)
        t.start()
        client_via("udp", tp, as_uid=(None if as_root else client_uid))
        t.join(2)
        return seen.get("orig"), tp
    finally:
        srv.close()
        del_rule("udp", tp, lp, client_uid)


class UdpEcho6(threading.Thread):
    def __init__(self, port):
        super().__init__(daemon=True)
        self.port = port
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.bind((TARGET6, port))
        self.sock.settimeout(20)
        self.start()

    def run(self):
        try:
            while True:
                d, peer = self.sock.recvfrom(4096)
                self.sock.sendto(PREFIX + d, peer)
        except OSError:
            pass


def free_port6():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind((TARGET6, 0))
    p = s.getsockname()[1]
    s.close()
    return p


def nat6_ok():
    r = subprocess.run(["sudo", "-n", "ip6tables", "-t", "nat", "-L", "-n"],
                       capture_output=True)
    return r.returncode == 0


def _rule6(args):
    return subprocess.run(["sudo", "-n", "ip6tables", "-w", "5", "-t", "nat"] + args,
                          capture_output=True)


def add_rule6(tp, lp, client_uid):
    r = _rule6(["-A", "OUTPUT", "-p", "udp", "-d", TARGET6, "--dport", str(tp),
                "-m", "owner", "--uid-owner", str(client_uid),
                "-j", "REDIRECT", "--to-ports", str(lp)])
    return r.returncode == 0, (r.stderr or b"").decode(errors="replace")


def del_rule6(tp, lp, client_uid):
    _rule6(["-D", "OUTPUT", "-p", "udp", "-d", TARGET6, "--dport", str(tp),
            "-m", "owner", "--uid-owner", str(client_uid),
            "-j", "REDIRECT", "--to-ports", str(lp)])


def client_via6(port, as_uid=None):
    if as_uid is None:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.settimeout(6)
        try:
            s.sendto(b"HI", (TARGET6, port))
            return s.recvfrom(256)[0]
        except OSError as e:
            return repr(e).encode()
        finally:
            s.close()
    d = tempfile.mkdtemp(prefix="doko-client6-")
    p = os.path.join(d, "c6.py")
    open(p, "w").write(CLIENT_SRC6)
    os.chmod(d, 0o755)
    os.chmod(p, 0o644)
    r = subprocess.run(["sudo", "-n", "setpriv", f"--reuid={as_uid}", f"--regid={as_uid}",
                        "--clear-groups", sys.executable, p, TARGET6, str(port)],
                       capture_output=True, text=True, timeout=30)
    return (r.stdout or r.stderr).encode()


CLIENT_SRC6 = r'''
import socket, sys
ip, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(6)
try:
    s.sendto(b"HI", (ip, port))
    sys.stdout.write(repr(s.recvfrom(256)[0]))
except OSError as e:
    sys.stdout.write(repr(e))
finally:
    s.close()
'''


def probe_udp_redirect6(client_uid, as_root):
    """IPv6 版探针：这台机器的内核给不给 `IPV6_ORIGDSTADDR`。

    IPv4 和 IPv6 在内核里是两条独立实现，实测经常只填一边（本机就是 IPv4 不填、
    IPv6 填），所以必须分开探，不能拿一段的结论推断另一段。
    """
    tp = free_port6()
    lp = free_port6()
    srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        srv.setsockopt(socket.IPPROTO_IPV6, 74, 1)  # IPV6_RECVORIGDSTADDR
    except OSError:
        srv.close()
        return None, tp
    srv.bind((TARGET6, lp))
    srv.settimeout(8)
    good, _ = add_rule6(tp, lp, client_uid)
    if not good:
        srv.close()
        return None, tp
    seen = {}

    def once():
        try:
            _d, anc, _fl, _peer = srv.recvmsg(2048, socket.CMSG_SPACE(64))
            for lvl, typ, data in anc:
                if lvl != socket.IPPROTO_IPV6 or typ != 74 or len(data) < 24:
                    continue
                port = struct.unpack("!H", data[2:4])[0]
                seen["orig"] = (socket.inet_ntop(socket.AF_INET6, data[8:24]), port)
        except OSError:
            pass

    try:
        t = threading.Thread(target=once, daemon=True)
        t.start()
        client_via6(tp, as_uid=(None if as_root else client_uid))
        t.join(2)
        return seen.get("orig"), tp
    finally:
        srv.close()
        del_rule6(tp, lp, client_uid)


def trial6(binary, as_root, client_uid):
    tp = free_port6()
    lp = free_port6()
    UdpEcho6(tp)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "dk", "listen": TARGET6, "port": lp,
                      "protocol": "dokodemo-door",
                      "settings": {"followRedirect": True, "network": "udp"}}],
        "outbounds": [{"protocol": "freedom"}],
    }
    good, err = add_rule6(tp, lp, client_uid)
    if not good:
        print(f"SKIP: 加 ip6tables NAT 规则失败：{err.strip()}")
        raise SystemExit(0)
    p, cfg_path, log_path = start(binary, cfg, as_root)
    time.sleep(1.8)
    try:
        return client_via6(tp, as_uid=(None if as_root else client_uid)), log_path
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
        subprocess.run(["sudo", "-n", "pkill", "-f", cfg_path], capture_output=True)
        p._log.close()
        del_rule6(tp, lp, client_uid)


def main():
    if not can_sudo():
        print("SKIP: 没有免密 sudo，建不了 NAT 规则")
        raise SystemExit(0)
    if not nat_ok():
        print("SKIP: iptables nat 表不可用（可能在容器里）")
        raise SystemExit(0)

    uid = os.getuid()
    if uid == 0:
        # 自己是 root：把客户端降到 nobody，规则只匹配 nobody，rxray 仍用 root。
        client_uid = 65534
        as_root = False
    else:
        # 普通用户：rxray 用 sudo 起（root），规则匹配自己。
        client_uid = uid
        as_root = True

    for proto in ("tcp", "udp"):
        if proto == "udp":
            orig, probe_tp = probe_udp_redirect(client_uid, as_root)
            if orig != (TARGET_IP, probe_tp):
                print(f"SKIP: udp 原始目的辅助数据拿不到（探针读到 {orig!r}，"
                      f"期望 {(TARGET_IP, probe_tp)!r}），这台机器验不了 UDP 段")
                continue
        ref, ref_log = trial(OFFICIAL, proto, as_root, client_uid)
        mine, _ = trial(RXRAY, proto, as_root, client_uid)
        check(f"{proto}: 官方 followRedirect 取到原始目的并回声",
              ref == PREFIX + b"HI", f"{ref!r}")
        check(f"{proto}: rxray 与官方一致", mine == ref, f"{mine!r} vs {ref!r}")
        if ref != PREFIX + b"HI":
            print(f"  --- 官方日志（{proto}）---")
            print(open(ref_log, errors="replace").read()[-1200:])
            print("  ---")

    # IPv6 一半：`IPV6_RECVORIGDSTADDR` 与 IPv4 是两套内核实现，单独探、单独测。
    if not nat6_ok():
        print("SKIP: ip6tables nat 表不可用，IPv6 段验不了")
    else:
        orig6, probe6 = probe_udp_redirect6(client_uid, as_root)
        if orig6 != (TARGET6, probe6):
            print(f"SKIP: udp6 原始目的辅助数据拿不到（探针读到 {orig6!r}，"
                  f"期望 {(TARGET6, probe6)!r}），这台机器验不了 IPv6 段")
        else:
            ref6, ref6_log = trial6(OFFICIAL, as_root, client_uid)
            mine6, _ = trial6(RXRAY, as_root, client_uid)
            check("udp6: 官方 followRedirect 取到原始目的并回声",
                  ref6 == PREFIX + b"HI", f"{ref6!r}")
            check("udp6: rxray 与官方一致", mine6 == ref6, f"{mine6!r} vs {ref6!r}")
            if ref6 != PREFIX + b"HI":
                print("  --- 官方日志（udp6）---")
                print(open(ref6_log, errors="replace").read()[-1200:])
                print("  ---")
    print(f"RESULT ok={ok} fail={fail}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
