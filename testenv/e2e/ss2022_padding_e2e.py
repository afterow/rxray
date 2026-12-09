#!/usr/bin/env python3
"""ss-2022 首包随机填充：官方 26.11.9 与 rxray 的上行字节分布对拍。

官方 `proxy/shadowsocks_2022/stream.go` 的 `WriteTCPRequest`：

    if payloadLen < MaxPaddingLength {        // MaxPaddingLength = 900
        paddingLen = mrand.IntN(MaxPaddingLength) + 1
    }
    varHeader = addrPort + u16(paddingLen) + zeroPadding[paddingLen:paddingLen] + payload

即首包可变头里塞 1～900 字节**全零**填充（载荷不足 900 时）。规范 SIP022 §3.1.4
只要求此时非零，官方取的是这个具体分布，它决定了抗审查场景下首包长度的指纹。

rxray 早先填的是 `16 + rand % 48`（16～63）且内容是随机字节，长度分布和内容
都与官方不一致，出站上行也一直停在 138 字节左右（官方同一场景 200～970 浮动）。

判据（一次 5 字节回环，单用户，无 EIH 链）：

    uplink = salt 16 + fixed chunk(11+16) + var chunk(addrPort 7 + padLen 2 + pad + 5 + tag 16)
           = 73 + padLen，padLen ∈ [1, 900] → uplink ∈ [74, 973]

因此断言：每次采样都落在该区间、多次采样的取值足够分散（随机性）、且出站
写出的字节与服务端入站读到的字节守恒。
"""
import base64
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

PAYLOAD = b"hello"
SS_METHOD = "2022-blake3-aes-128-gcm"
SS_KEY = base64.b64encode(b"0123456789abcdef").decode()

# padLen ∈ [1,900] 均匀 → 单条 uplink 的 sd ≈ 260，均值 sd ≈ 260/√SAMPLES。
# 12 个样本时 sd≈75，「350..700」只有 ±2.3σ，几百条用例反复跑必然偶发越界
# （`run 48278893628` 上出现过 avg=703）。24 个样本把 sd 压到 53，区间放宽到
# 「330..720」（≈±3.7σ），仍能挡住早先「16..63」那个错误分布（均值 112）。
SAMPLES = 24
UP_MIN = 74   # 73 + padLen(1)
UP_MAX = 973  # 73 + padLen(900)
# 首批载荷（socks 侧读到的 0~15 字节）会并进可变头，两侧都会偶发越界几字节，
# 所以上界留一个 socks 请求长度的余量：多出来的部分只可能是载荷，不可能是填充。
UP_SLACK = 64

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
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(16)
    port = s.getsockname()[1]

    def handle(c):
        try:
            while True:
                data = c.recv(4096)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return port


def stat_block():
    return {
        "api": {"tag": "api", "services": ["StatsService"]},
        "stats": {},
        "policy": {
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
                "statsOutboundUplink": True,
                "statsOutboundDownlink": True,
            }
        },
    }


def server_cfg(tport, aport):
    c = stat_block()
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
        {
            "tag": "api",
            "listen": "127.0.0.1",
            "port": aport,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        },
        {
            "tag": "p-in",
            "listen": "127.0.0.1",
            "port": tport,
            "protocol": "shadowsocks",
            "settings": {"method": SS_METHOD, "password": SS_KEY, "network": "tcp"},
        },
    ]
    c["outbounds"] = [
        {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
        {"tag": "api", "protocol": "blackhole"},
    ]
    c["routing"] = {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    return c


def client_cfg(sport, tport, aport):
    c = stat_block()
    c["log"] = {"loglevel": "warning", "access": "none"}
    c["inbounds"] = [
        {
            "tag": "api",
            "listen": "127.0.0.1",
            "port": aport,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        },
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": sport,
            "protocol": "socks",
            "settings": {"auth": "noauth"},
        },
    ]
    c["outbounds"] = [
        {
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": "127.0.0.1",
                        "port": tport,
                        "method": SS_METHOD,
                        "password": SS_KEY,
                    }
                ]
            },
        },
        {"tag": "api", "protocol": "blackhole"},
    ]
    c["routing"] = {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    return c


def start(binary, conf):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(conf, f)
    f.close()
    env = {**os.environ, "XRAY_LOCATION_ASSET": os.path.join(TESTENV, "bin")}
    p = subprocess.Popen(
        [binary, "run", "-c", f.name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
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


def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.3)
            s.close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def statsquery(binary, api_port, pattern=""):
    argv = [
        binary,
        "api",
        "statsquery",
        f"--server=127.0.0.1:{api_port}",
        f"-pattern={pattern}",
    ]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=25)
    text = out.stdout.strip()
    if not text:
        return None, out.stderr.strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None, text[:200]
    return {r["name"]: r.get("value", 0) for r in data.get("stat") or []}, ""


def socks_roundtrip(sport, dest_port):
    s = socket.create_connection(("127.0.0.1", sport), timeout=8)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(
        b"\x05\x01\x00\x01"
        + socket.inet_aton("127.0.0.1")
        + struct.pack("!H", dest_port)
    )
    rep = s.recv(10)
    assert len(rep) >= 2 and rep[1] == 0, rep
    s.sendall(PAYLOAD)
    buf = b""
    deadline = time.time() + 8
    while len(buf) < len(PAYLOAD) and time.time() < deadline:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()
    return buf


def sample(proto_label, client_bin, ports, echo_port, strict):
    """连续建 SAMPLES 条独立连接，收集每条连接在出站/入站两侧的 uplink 增量。"""
    tport, saport, sport, caport = ports
    sp = start(OFFICIAL, server_cfg(tport, saport))
    cp = start(client_bin, client_cfg(sport, tport, caport))
    outs, ins = [], []
    try:
        check(f"{proto_label} 服务端已监听", wait_port(tport), "端口未就绪")
        check(f"{proto_label} 客户端 socks 已监听", wait_port(sport), "端口未就绪")
        prev_out = prev_in = 0
        for i in range(SAMPLES):
            got = socks_roundtrip(sport, echo_port)
            check(f"{proto_label} 第 {i + 1} 次回显正确", got.endswith(PAYLOAD), f"got={got[:16]!r}")
            time.sleep(0.15)
            rows, err = statsquery(client_bin, caport, "outbound>>>proxy")
            srows, serr = statsquery(OFFICIAL, saport, "inbound>>>p-in")
            if rows is None or srows is None:
                check(f"{proto_label} statsquery 成功", False, err or serr)
                return outs, ins
            cur_out = rows.get("outbound>>>proxy>>>traffic>>>uplink", 0)
            cur_in = srows.get("inbound>>>p-in>>>traffic>>>uplink", 0)
            outs.append(cur_out - prev_out)
            ins.append(cur_in - prev_in)
            prev_out, prev_in = cur_out, cur_in
        print(f"    {proto_label} 出站 uplink 采样: {outs}")
        print(f"    {proto_label} 服务端入站 uplink: {ins}")
        check(
            f"{proto_label} 每条连接上行都在 [74, {UP_MAX + UP_SLACK}]（73 + padLen 1..900 + 首批载荷）",
            all(UP_MIN <= v <= UP_MAX + UP_SLACK for v in outs),
            f"got={outs}",
        )
        check(
            f"{proto_label} 出站上行与服务端入站逐条守恒",
            outs == ins,
            f"out={outs} in={ins}",
        )
        if strict:
            distinct = len(set(outs))
            check(
                f"{proto_label} 填充长度随机（{SAMPLES} 次至少 {SAMPLES - 4} 个不同值）",
                distinct >= SAMPLES - 4,
                f"distinct={distinct} got={outs}",
            )
            avg = sum(outs) / len(outs)
            check(
                f"{proto_label} 平均上行接近均匀分布期望（约 523）",
                330 <= avg <= 720,
                f"avg={avg:.0f}",
            )
        return outs, ins
    finally:
        stop(cp)
        stop(sp)


def main():
    echo_port = echo_server()
    print("ss-2022 首包随机填充（服务端统一官方 26.11.9）")
    sample("官方", OFFICIAL, (12356, 12357, 12358, 12359), echo_port, strict=False)
    sample("rxray", RXRAY, (12360, 12361, 12362, 12363), echo_port, strict=True)
    print(f"{ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())