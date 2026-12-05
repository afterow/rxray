#!/usr/bin/env python3
"""批次 467：socks UDP ASSOCIATE 命中不存在的出站 tag 时的官方日志对齐。

官方（实测取证，见 artifacts/logs/b466-fore-socks-udp-warn.log）在首包到达后输出 6 行，
同一个 ctx id：

  [Info]    [sid] proxy/socks: client UDP connection from udp:<client_ip>:<client_port>
  [Debug]   [sid] proxy/socks: send packet to udp:<dest_host>:<dest_port> with <N> bytes
  [Debug]   [sid] transport/internet/udp: dispatch request to: udp:<dest_host>:<dest_port>
  [Info]    [sid] transport/internet/udp: establishing new connection for udp:<dest_host>:<dest_port>
  [Warning] [sid] app/dispatcher: non existing outTag: nope
  [Info]    [sid] app/proxyman/inbound: connection ends > read udp <relay_ip>:<relay_port>: use of
            closed network connection

本仓批次 467 之前只有第 5 行，且该行由 `resolve_inner` 在首包之前打出（顺序错、缺 4 行与收尾行）。
脚本对官方与本仓各跑一遍，归一化时间戳/端口后逐行比对，并断言整段 6 行 sid 相同。

用法：XRAY_BIN_RXRAY=/home/user/rxray/target/debug/rxray python3 testenv/socks_udp_missing_tag_b467_e2e.py
"""
import os, json

# 仓库根，兼容非本机路径（原来硬编码 /home/user/rxray）
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OFFICIAL = os.path.join(os.path.dirname(HERE), "bin", "xray")  # testenv/bin/xray
RXRAY = os.environ.get("XRAY_BIN_RXRAY") or os.path.join(ROOT, "..", "target", "debug", "rxray")
LOGDIR = os.path.join(os.path.dirname(HERE), "artifacts", "logs")
os.makedirs(LOGDIR, exist_ok=True)

ok = 0
fail = 0
asserts = 0


def check(name, cond, detail=""):
    global ok, fail, asserts
    asserts += 1
    if cond:
        ok += 1
        print(f"  PASS {name}")
    else:
        fail += 1
        print(f"  FAIL {name} {detail}")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_tcp(port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


TS = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s*")
SID = re.compile(r"\[\d+\]")
PORT = re.compile(r":\d{5}(?![.\d])")


def norm(line):
    line = TS.sub("", line)
    line = SID.sub("[sid]", line)
    line = PORT.sub(":P", line)
    return line.strip()


def run(which, binpath):
    """起一个 socks 入站，规则指向不存在的出站 nope；客户端做一个 UDP ASSOCIATE 并发 2 字节。"""
    d = tempfile.mkdtemp(prefix=f"b467-socksudp-{which}-")
    socks_p = free_port()
    cfg = {
        "log": {"loglevel": "debug", "access": "acc.log", "error": ""},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": socks_p,
                "protocol": "socks",
                "settings": {"udp": True},
            }
        ],
        "outbounds": [{"tag": "f", "protocol": "freedom"}],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["socks-in"], "outboundTag": "nope", "ruleTag": "rn"}
            ],
        },
    }
    cpath = os.path.join(d, "c.json")
    with open(cpath, "w") as fh:
        json.dump(cfg, fh)
    out = open(os.path.join(d, "c.json.stdout.log"), "w")
    p = subprocess.Popen([binpath, "run", "-c", cpath], stdout=out, stderr=subprocess.STDOUT, cwd=d)
    try:
        assert wait_tcp(socks_p), f"{which} socks inbound not ready"
        time.sleep(0.5)
        ctrl = socket.create_connection(("127.0.0.1", socks_p), 4)
        ctrl.sendall(b"\x05\x01\x00")
        assert ctrl.recv(2) == b"\x05\x00", "socks greeting failed"
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = ctrl.recv(10)
        assert rep[0] == 0x05 and rep[1] == 0x00, rep.hex()
        relay = int.from_bytes(rep[8:10], "big")
        # 目标端口 24101（与官方取证一致，无人监听）；载荷 2 字节，与官方 `with 2 bytes` 对齐。
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(1.5)
        hdr = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + (24101).to_bytes(2, "big")
        u.sendto(hdr + b"hi", ("127.0.0.1", relay))
        time.sleep(1.2)
        u.close()
        ctrl.close()
        time.sleep(1.5)
    finally:
        try:
            p.send_signal(15)
            p.wait(5)
        except Exception:
            p.kill()
        out.close()
    logpath = os.path.join(d, "c.json.stdout.log")
    text = open(logpath).read() if os.path.exists(logpath) else ""
    with open(os.path.join(LOGDIR, f"b467-e2e-socksudp-missingtag-{which}.log"), "w") as fh:
        fh.write(f"# which={which} dir={d}\n\n{text}")
    return text


def interesting(text):
    """抽出与本场景相关的行（保留原序）。"""
    keys = (
        "proxy/socks: client UDP connection from",
        "proxy/socks: send packet to",
        "transport/internet/udp: dispatch request to",
        "transport/internet/udp: establishing new connection",
        "app/dispatcher: non existing outTag",
        "app/proxyman/inbound: connection ends > read udp",
    )
    return [l for l in text.splitlines() if any(k in l for k in keys)]


def sids(lines):
    out = []
    for l in lines:
        m = SID.search(l)
        if m:
            out.append(m.group(0))
    return out


def main():
    print("== 官方 oracle ==")
    off_lines = interesting(run("official", OFFICIAL))
    print("\n".join(f"  OFF| {norm(l)}" for l in off_lines))
    check("official 六行齐全", len(off_lines) == 6, f"{len(off_lines)}: {[norm(l) for l in off_lines]}")
    if len(off_lines) == 6:
        check("official 行序", [
            "client UDP connection" in off_lines[0],
            "send packet to" in off_lines[1],
            "dispatch request to" in off_lines[2],
            "establishing new connection" in off_lines[3],
            "non existing outTag" in off_lines[4],
            "connection ends" in off_lines[5],
        ] == [True] * 6, str([norm(l) for l in off_lines]))
        check("official 六行同 sid", len(set(sids(off_lines))) == 1, str(sids(off_lines)))
        check("official 载荷字节数 2", "with 2 bytes" in off_lines[1], norm(off_lines[1]))
        check("official outTag 文案", norm(off_lines[4]).endswith("app/dispatcher: non existing outTag: nope"),
              norm(off_lines[4]))

    print("== rxray ==")
    rx_lines = interesting(run("rxray", RXRAY))
    print("\n".join(f"  RX | {norm(l)}" for l in rx_lines))
    check("rxray 六行齐全", len(rx_lines) == 6, f"{len(rx_lines)}: {[norm(l) for l in rx_lines]}")
    if len(rx_lines) == 6:
        check("rxray 与官方逐行一致（归一化后）",
              [norm(l) for l in rx_lines] == [norm(l) for l in off_lines],
              f"\n rx={[norm(l) for l in rx_lines]}\n off={[norm(l) for l in off_lines]}")
        check("rxray 六行同 sid", len(set(sids(rx_lines))) == 1, str(sids(rx_lines)))

    print(f"RESULT ok={ok} fail={fail} asserts={asserts}")
    raise SystemExit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
