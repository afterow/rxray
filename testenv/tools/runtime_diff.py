#!/usr/bin/env python3
"""运行期非正常路径对拍（官方 vs rxray）：入站异常请求 + 出站失败。

只覆盖「进程已经起来之后」的非正常交互，启动期差异见 `runfail_diff.py`、
正常请求的日志差异见 `logdiff_diff.py`。每个用例：
1. 用同一份配置各起一次官方 / rxray（同一端口）；
2. 按 `action` 发一段畸形或注定失败的请求；
3. 比较 stdout+stderr 合并后的行（归一化时间戳 / session id / 端口），
   并比较 `action` 拿到的协议层回包字节。

用法：
  python3 testenv/tools/runtime_diff.py [--rxray target/debug/rxray] [-k 过滤] [--verbose]
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
OFFICIAL = os.path.join(ROOT, "bin", "xray")
ASSET = os.path.join(ROOT, "bin")

TS_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} ")
LEVEL_RE = re.compile(r"^<TS> \[(Debug|Info|Warning|Error)\] ")
SID_RE = re.compile(r"\[\d+\]")
PORT_RE = re.compile(r"(?<=:)\d{1,5}\b")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


NS_RE = re.compile(r" on \d{1,3}(?:\.\d{1,3}){3}:\d+")
RETRY_RE = re.compile(r"common/retry: \[(.*?)\]")


def norm_retry_list(line):
    """`common/retry: [e1 e2]` 里官方会把「同一句错误但换了 resolver」各列一条（用空格分隔）；
    归一化 resolver 之后它们变成完全相同的重复项，这里把整体周期性的重复折叠掉
    （rxray 只保留一条，官方条数取决于 /etc/resolv.conf 的 nameserver 数量，属环境噪声）。"""

    def collapse(raw):
        probe = raw[:40]
        idx = raw.find(probe, 1)
        if idx > 0:
            unit = raw[:idx].rstrip(" ")
            if raw.replace(unit, "").strip() == "":
                return unit
        return raw

    def repl(m):
        return "common/retry: [" + collapse(m.group(1)) + "]"

    return RETRY_RE.sub(repl, line)


def norm_line(line, port, tmp=""):
    line = TS_RE.sub("<TS> ", line.rstrip("\n"))
    if tmp:
        line = line.replace(tmp, "<TMP>")
    line = SID_RE.sub("[SID]", line)
    # Go 的 DNS 错误带 `on <resolver>:53`，具体用哪台 nameserver 每次可能不同（RoundRobin），
    # 必须在端口归一化之前替换，否则 `:53` 会先被吃成 `<PORT>`。
    line = NS_RE.sub(" on <NS>:53", line)
    line = norm_retry_list(line)
    line = line.replace(str(port), "<PORT>")
    line = PORT_RE.sub("<PORT>", line)
    line = UUID_RE.sub("<UUID>", line)
    return line


def drop_banner(lines):
    out = list(lines)
    while out and (out[0].startswith("Xray ") or out[0].startswith("A unified platform")):
        out.pop(0)
    return out


def free_port(start=25000, span=900):
    for p in range(start, start + span):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", p))
            return p
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free port")


def recv_some(s, n=64, timeout=3.0):
    s.settimeout(timeout)
    try:
        return s.recv(n)
    except OSError as e:
        return ("<ERR %s>" % type(e).__name__).encode()


def recv_all(s, timeout=3.0):
    """一直读到对端关连接（或超时），避免只拿到半截回包。"""
    s.settimeout(timeout)
    buf = b""
    while True:
        try:
            b = s.recv(4096)
        except OSError:
            break
        if not b:
            break
        buf += b
    return buf


def socks_raw(port, greet, payload, dest=None, timeout=3.0):
    """按字节序列直接发：greet 发完读 2 字节应答，再发 payload，读回包。

    dest=(host, port) 时按 SOCKS5 CONNECT 规则拼请求；dest 为 None 时 payload 原样发。
    """
    s = socket.create_connection(("127.0.0.1", port), timeout)
    out = []
    s.sendall(greet)
    out.append(recv_some(s, 2))
    if dest is not None:
        host = dest[0].encode()
        req = b"\x05\x01\x00"
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", dest[0]):
            req += b"\x01" + socket.inet_aton(dest[0])
        else:
            req += b"\x03" + bytes([len(host)]) + host
        req += dest[1].to_bytes(2, "big")
        payload = req
    s.sendall(payload)
    out.append(recv_some(s, 64))
    if out[-1][:1] == b"\x05" and len(out[-1]) >= 2 and out[-1][1] == 0:
        # CONNECT 成功：再读一次，看上游数据/关闭
        out.append(recv_some(s, 64, 1.0))
    s.close()
    return out


def http_raw(port, request, timeout=3.0):
    s = socket.create_connection(("127.0.0.1", port), timeout)
    s.sendall(request)
    out = [recv_all(s, 1.5)]
    s.close()
    return out


def run_case(binary, cfg, action, port):
    tmp = tempfile.mkdtemp(prefix="rtdiff.")
    cfg = json.loads(json.dumps(cfg).replace("$PORT", str(port)))
    cfg_path = os.path.join(tmp, "cfg.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = ASSET
    for k in list(env):
        if k.lower().endswith("_proxy"):
            env.pop(k, None)
    p = subprocess.Popen(
        [binary, "run", "-c", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    # 等端口就绪（关闭立刻重连会被当成健康检查，日志里会出现干扰行，这里只等一下连接成功一次）
    ready = False
    end = time.time() + 5
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.2)
            s.close()
            ready = True
            break
        except OSError:
            time.sleep(0.02)
    if not ready:
        p.kill()
        so, se = p.communicate()
        return so, se, ["<NOT READY>"], tmp
    time.sleep(0.25)
    acted = action(port)
    time.sleep(1.2)
    p.terminate()
    try:
        so, se = p.communicate(timeout=6)
    except subprocess.TimeoutExpired:
        p.kill()
        so, se = p.communicate()
    return so, se, acted, tmp


def combined(so, se, port, tmp):
    lines = []
    for chunk in (so, se):
        for line in chunk.splitlines():
            if line.startswith("Xray ") or line.startswith("A unified platform"):
                continue
            lines.append(norm_line(line, port, tmp))
    # 健康检查探测产生的关闭行、以及官方自身抖动的 closing 行都剔除
    noisy = (
        "Connection closed immediately, likely health check connection",
        "app/log: Logger closing",
        # 端口就绪探测（连上立刻关）在 http 入站留下的 EOF 行，属工具噪声
        "proxy/http: failed to read http request > EOF",
    )
    return [l for l in lines if not any(n in l for n in noisy)]


def split_levels(lines):
    """日志行带 `<TS> [Level] ` 前缀；access 行没有，二者出自不同 logger，
    相互之间的交错顺序不稳定，所以分开比：带级别的按原序，access 行按多重集。"""
    leveled = [l for l in lines if LEVEL_RE.match(l)]
    access = sorted(l for l in lines if not LEVEL_RE.match(l))
    return leveled, access


def emit(cfg):
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [cfg],
        "outbounds": [{"protocol": "freedom"}],
    }


def cases():
    out = []
    # 1. socks 需要口令，客户端匿名
    out.append(
        (
            "socks 需要口令但客户端匿名",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"accounts": [{"user": "u", "pass": "p"}]},
                }
            ),
            lambda p: socks_raw(p, b"\x05\x01\x00", b"", dest=("127.0.0.1", 9)),
        )
    )
    # 2. socks 口令错
    out.append(
        (
            "socks 口令错",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"accounts": [{"user": "u", "pass": "p"}]},
                }
            ),
            lambda p: socks_raw(p, b"\x05\x01\x02", b"\x01\x01u\x01x", dest=("127.0.0.1", 9)),
        )
    )
    # 3. socks 版本号非 5
    out.append(
        (
            "socks 版本号非 5",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(p, b"\x04\x01\x00\x50\x7f\x00\x00\x01\x00", b""),
        )
    )
    # 4. socks 不支持的命令（BIND 0x02）
    out.append(
        (
            "socks 请求 BIND 命令",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(
                p,
                b"\x05\x01\x00",
                b"\x05\x02\x00\x01" + socket.inet_aton("127.0.0.1") + (9).to_bytes(2, "big"),
            ),
        )
    )
    # 5. freedom 拨号到关闭端口
    out.append(
        (
            "freedom 拨号被拒",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(p, b"\x05\x01\x00", b"", dest=("127.0.0.1", 9)),
        )
    )
    # 6. 目标域名解析失败
    out.append(
        (
            "目标域名解析失败",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(p, b"\x05\x01\x00", b"", dest=("no-such-host.invalid", 80)),
        )
    )
    # 7. http 入站收到绝对路径请求（正常代理请求，作为成功路径基线）
    out.append(
        (
            "http 入站绝对路径请求",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "http",
                    "settings": {},
                }
            ),
            lambda p: http_raw(
                p,
                b"GET http://no-such-host.invalid/ HTTP/1.0\r\nHost: no-such-host.invalid\r\n\r\n",
            ),
        )
    )
    # 8. http 入站收到垃圾字节
    out.append(
        (
            "http 入站收到垃圾字节",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "http",
                    "settings": {},
                }
            ),
            lambda p: http_raw(p, b"\x16\x03\x01\x00\x50\xff\xff hello\r\n\r\n"),
        )
    )
    # 10. socks UDP ASSOCIATE 但入站没开 udp
    out.append(
        (
            "socks UDP 未启用",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(
                p,
                b"\x05\x01\x00",
                b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + (0).to_bytes(2, "big"),
            ),
        )
    )
    # 11. socks 未知命令（0x09）
    out.append(
        (
            "socks 未知命令",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(
                p,
                b"\x05\x01\x00",
                b"\x05\x09\x00\x01" + socket.inet_aton("127.0.0.1") + (9).to_bytes(2, "big"),
            ),
        )
    )
    # 12. socks 非法地址类型（ATYP=0x09）
    out.append(
        (
            "socks 非法地址类型",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }
            ),
            lambda p: socks_raw(
                p,
                b"\x05\x01\x00",
                b"\x05\x01\x00\x09\x7f\x00\x00\x01\x00\x09",
            ),
        )
    )
    # 13. http 入站配了账号但请求不带 Proxy-Authorization
    out.append(
        (
            "http 入站要口令但未提供",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "http",
                    "settings": {"accounts": [{"user": "u", "pass": "p"}]},
                }
            ),
            lambda p: http_raw(
                p,
                b"GET http://no-such-host.invalid/ HTTP/1.1\r\nHost: no-such-host.invalid\r\n\r\n",
            ),
        )
    )
    # 14. trojan 入站收到垃圾字节（非 56 字节哈希）
    out.append(
        (
            "trojan 握手垃圾字节",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "trojan",
                    "settings": {"password": "pw"},
                }
            ),
            lambda p: http_raw(p, b"GET / HTTP/1.0\r\n\r\n"),
        )
    )
    # 15. shadowsocks 入站收到乱码（AEAD 校验必失败）
    out.append(
        (
            "shadowsocks 乱码",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "shadowsocks",
                    "settings": {"method": "aes-128-gcm", "password": "pw"},
                }
            ),
            lambda p: http_raw(p, b"\x00\x11\x22\x33\x44\x55\x66\x77" * 6),
        )
    )
    # 16. vless 入站收到乱码（版本号/长度都不对）
    out.append(
        (
            "vless 乱码",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "vless",
                    "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                }
            ),
            lambda p: http_raw(p, b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09"),
        )
    )
    # 17. vmess 入站收到乱码（请求头长度异常）
    out.append(
        (
            "vmess 乱码",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "vmess",
                    "settings": {"clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"}]},
                }
            ),
            lambda p: http_raw(p, b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8"),
        )
    )
    # 18. http 入站缺 Host 的绝对路径请求
    out.append(
        (
            "http 缺 Host",
            emit(
                {
                    "listen": "127.0.0.1",
                    "port": "$PORT",
                    "protocol": "http",
                    "settings": {},
                }
            ),
            lambda p: http_raw(p, b"GET / HTTP/1.1\r\n\r\n"),
        )
    )
    # 9. routing 把流量丢给 blackhole
    cfg = emit(
        {
            "listen": "127.0.0.1",
            "port": "$PORT",
            "protocol": "socks",
            "settings": {"auth": "noauth"},
        }
    )
    cfg["outbounds"] = [{"protocol": "blackhole", "tag": "blocked"}]
    out.append(
        (
            "blackhole 出站",
            cfg,
            lambda p: socks_raw(p, b"\x05\x01\x00", b"", dest=("127.0.0.1", 9)),
        )
    )
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rxray", default=os.path.join(os.path.dirname(ROOT), "target/debug/rxray"))
    ap.add_argument("-k", default=None)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    ok = 0
    total = 0
    for name, cfg, action in cases():
        if args.k and args.k not in name:
            continue
        total += 1
        port = free_port()
        so1, se1, a1, t1 = run_case(OFFICIAL, cfg, action, port)
        so2, se2, a2, t2 = run_case(args.rxray, cfg, action, port)
        l1 = combined(so1, se1, port, t1)
        l2 = combined(so2, se2, port, t2)
        rb1 = [bytes(x) if isinstance(x, bytes) else str(x).encode() for x in a1]
        rb2 = [bytes(x) if isinstance(x, bytes) else str(x).encode() for x in a2]
        # 带级别日志按原序比较，access 行按多重集比较（两个异步 logger 交错顺序不稳定）
        same = split_levels(l1) == split_levels(l2) and rb1 == rb2
        if same:
            ok += 1
            print("OK   %s" % name)
        else:
            print("DIFF %s" % name)
            if split_levels(l1) != split_levels(l2):
                import difflib

                lv1, ac1 = split_levels(l1)
                lv2, ac2 = split_levels(l2)
                l1, l2 = lv1 + ["<access>"] + ac1, lv2 + ["<access>"] + ac2
                for line in difflib.unified_diff(l1, l2, "official", "rxray", lineterm="", n=1):
                    if line.startswith(("---", "+++", "@@")) or args.verbose:
                        print("  " + line)
                    elif line.startswith(("+", "-")):
                        print("  " + line)
            if rb1 != rb2:
                print("  [回包] official=%r" % rb1)
                print("  [回包] rxray   =%r" % rb2)
    print("TOTAL %d/%d 一致" % (ok, total))
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
