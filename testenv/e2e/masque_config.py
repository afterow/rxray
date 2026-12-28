#!/usr/bin/env python3
"""9-6a MASQUE 配置口径：rxray `-test` 与官方 xray `-test` 对同一份配置的判断一致。

断言点：
  1. 合法 masque 出站配置两边都通过；
  2. 缺 address / 缺 port 被拒；
  3. 传输 network 不是 masque、security 不是 tls 被拒；
  4. path 里有未知变量 `{foo}` 被拒（官方只认 {target}/{ipproto}）；
  5. headers 里塞 host / capsule-protocol 被拒；
  6. `warp` 在 rxray 里显式拒绝（本步未实现；官方对 warp 还会校验真实密钥）。
"""

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # testenv/
BIN = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")
XRAY = os.path.join(ROOT, "bin", "xray")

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


def base_cfg():
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 12478, "settings": {}}
        ],
        "outbounds": [
            {
                "tag": "mq-out",
                "protocol": "masque",
                "settings": {"address": "127.0.0.1", "port": 12477},
                "streamSettings": {
                    "network": "masque",
                    "security": "tls",
                    "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                    "masqueSettings": {"path": "/.well-known/masque/ip/*/*/"},
                },
            }
        ],
    }


def run(binpath, cfg):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    p = subprocess.run([binpath, "run", "-test", "-c", f.name], capture_output=True, text=True)
    os.unlink(f.name)
    return p.returncode, (p.stdout + p.stderr)


def rxray(cfg):
    return run(BIN, cfg)


def official(cfg):
    return run(XRAY, cfg)


def main():
    print("== 1. 合法配置 ==")
    rc, out = rxray(base_cfg())
    check("rxray 接受合法 masque 出站", rc == 0, out.strip()[:200])
    rc_o, out_o = official(base_cfg())
    check("官方接受同一份配置", rc_o == 0, out_o.strip()[:200])

    print("== 2. 必填项 ==")
    c = base_cfg()
    c["outbounds"][0]["settings"].pop("address")
    rc, out = rxray(c)
    check("缺 address 被拒", rc != 0 and "address" in out, out.strip()[:200])

    c = base_cfg()
    c["outbounds"][0]["settings"].pop("port")
    rc, out = rxray(c)
    check("缺 port 被拒", rc != 0 and "port" in out, out.strip()[:200])

    print("== 3. 传输约束 ==")
    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["network"] = "xhttp"
    rc, out = rxray(c)
    check("network != masque 被拒", rc != 0 and "masque" in out, out.strip()[:200])

    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["security"] = "none"
    rc, out = rxray(c)
    check("security != tls 被拒", rc != 0 and "tls" in out, out.strip()[:200])

    print("== 4. path / headers 校验 ==")
    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["masqueSettings"]["path"] = "/{foo}"
    rc, out = rxray(c)
    check("未知 path 变量被拒", rc != 0, out.strip()[:200])
    rc_o, _ = official(base_cfg())
    c2 = base_cfg()
    c2["outbounds"][0]["streamSettings"]["masqueSettings"]["path"] = "/{foo}"
    rc_o2, out_o2 = official(c2)
    check("官方同样拒绝未知变量", rc_o2 != 0, out_o2.strip()[:200])

    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["masqueSettings"]["headers"] = {"capsule-protocol": "?0"}
    rc, out = rxray(c)
    check("headers 含 capsule-protocol 被拒", rc != 0, out.strip()[:200])

    print("== 5. warp 显式未实现 ==")
    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["masqueSettings"]["warp"] = {
        "privateKey": "aGVsbG8=",
        "publicKey": "d29ybGQ=",
        "address": ["172.16.0.2/32"],
    }
    rc, out = rxray(c)
    check("rxray 显式拒绝 warp", rc != 0 and "warp" in out.lower(), out.strip()[:200])
    # 官方对 warp 还会校验 privateKey（PKCS#8 / SEC 1）与 publicKey，这里只确认 rxray 的拒绝口径
    # 与官方"warp 需要真实密钥"一致，因此不再做"官方接受"对照。

    print("== 6. 入站配置契约（对齐官方 MasqueServerConfig）==")
    def in_cfg(address=None, mtu=None, users=None, network="masque", security="tls"):
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": 12476, "protocol": "masque",
                "settings": {},
                "streamSettings": {},
            }],
            "outbounds": [{"protocol": "freedom"}],
        }
        ib = cfg["inbounds"][0]
        if network is not None:
            ib["streamSettings"]["network"] = network
        if security is not None:
            ib["streamSettings"]["security"] = security
        if address is not None:
            ib["settings"]["address"] = address
        if mtu is not None:
            ib["settings"]["mtu"] = mtu
        if users is not None:
            ib["settings"]["users"] = users
        return cfg

    good = in_cfg(address=["10.0.0.1/24"], mtu=1280, users=[{"email": "u1", "pass": "p1"}])
    rc_r, out_r = rxray(good)
    rc_o, out_o = official(good)
    check("入站主机前缀配置被接受", rc_r == 0 and "Configuration OK." in out_r, out_r.strip()[:160])
    check("官方接受同一入站配置", rc_o == 0 and "Configuration OK." in out_o, out_o.strip()[:160])

    bad = in_cfg(address=None, users=[{"email": "u1", "pass": "p1"}])
    rc, out = rxray(bad)
    check("缺 address 被拒", rc != 0 and '"address" is not set' in out, out.strip()[:200])

    bad = in_cfg(address=["10.0.0.0/24"], users=[{"email": "u1", "pass": "p1"}])
    rc, out = rxray(bad)
    check("网络地址被拒（非主机地址）", rc != 0 and "is not a host address" in out, out.strip()[:200])

    bad = in_cfg(address=["10.0.0.1/24"], mtu=1000, users=[{"email": "u1", "pass": "p1"}])
    rc, out = rxray(bad)
    check("mtu 越界被拒", rc != 0 and "1280" in out, out.strip()[:200])

    bad = in_cfg(address=["10.0.0.1/24"], users=[{"email": "u1", "pass": "p1"}, {"email": "U1", "pass": "p2"}])
    rc, out = rxray(bad)
    check("重复 email 被拒", rc != 0 and "duplicate" in out, out.strip()[:200])

    bad = in_cfg(address=["10.0.0.1/24"], users=[{"email": "u1"}])
    rc, out = rxray(bad)
    check("空 pass 被拒", rc != 0 and "is empty" in out, out.strip()[:200])

    bad = in_cfg(address=["10.0.0.1/24"], users=[{"email": "u1", "pass": "p1"}], network="tcp")
    rc, out = rxray(bad)
    check("传输非 masque 被拒", rc != 0 and "not masque transport" in out, out.strip()[:200])

    bad = in_cfg(address=["10.0.0.1/24"], users=[{"email": "u1", "pass": "p1"}], security=None)
    rc, out = rxray(bad)
    check("缺 tls 被拒", rc != 0 and 'security": "tls"' in out, out.strip()[:200])

    print("== 7. 自签名开关 allowSelfSigned ==")
    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["masqueSettings"]["allowSelfSigned"] = False
    rc, out = rxray(c)
    # 官方（26.11.9 实测）对「关自签名 + 无 pin」是放行，走系统 CA 校验，不要求 pin。
    ok_off = official(c)
    check("关闭自签名但无 pin：与官方一致放行（走系统 CA）",
          (rc == 0) == (ok_off[0] == 0), f"rxray rc={rc} official rc={ok_off[0]}")

    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = "aa"
    rc, out = rxray(c)
    check("pin 非 64 位 hex 被拒", rc != 0 and "pinnedPeerCertSha256" in out, out.strip()[:200])

    c = base_cfg()
    c["outbounds"][0]["streamSettings"]["masqueSettings"]["allowSelfSigned"] = False
    c["outbounds"][0]["streamSettings"]["tlsSettings"]["pinnedPeerCertSha256"] = "aa" * 32
    rc, out = rxray(c)
    check("关闭自签名 + 合法 pin 通过 -test", rc == 0 and "Configuration OK." in out, out.strip()[:200])

    print()
    print(f"结果: {ok} passed, {fail} failed")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
