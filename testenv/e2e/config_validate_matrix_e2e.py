#!/usr/bin/env python3
"""配置校验矩阵：同一份配置喂官方 26.11.9 与 rxray 的 `-test`，退出码与报错文案必须一致。

覆盖的是「配置写错了会怎样」这一层：未知协议、缺 port、端口越界、重复 tag、类型写错
（`mux.enabled` 写字符串、`policy.connIdle` 写非 duration）、互斥（`routing.script` 配 `rules`）、
以及一批「看着错其实官方放行」的项（端口写成字符串、`-test` 不建 tun 设备、未知顶层键）。

两侧都只看两件事：退出码是否成功、失败时最后一行 stderr 去掉日志前缀后的正文。
新增协议或改校验逻辑时先加一条进来，改完再跑，能挡住「只在一边加了校验」。

# E2E_PORTS: 无（`-test` 不监听）
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = os.path.join(ROOT, "bin", "xray")
RXRAY = os.environ.get("RXRAY_BIN") or os.path.join(ROOT, "..", "target", "debug", "rxray")

CASES = json.loads(
    r"""{
    "empty": "{}",
    "unknown_top": {
        "log": {
            "loglevel": "warning"
        },
        "whatever": 1
    },
    "unknown_proto": {
        "inbounds": [
            {
                "protocol": "nope",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "socks_no_port": {
        "inbounds": [
            {
                "protocol": "socks"
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "port_70000": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 70000
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "vless_no_clients": {
        "inbounds": [
            {
                "protocol": "vless",
                "port": 1080,
                "settings": {}
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "vless_bad_id": {
        "inbounds": [
            {
                "protocol": "vless",
                "port": 1080,
                "settings": {
                    "clients": [
                        {
                            "id": "zzz"
                        }
                    ],
                    "decryption": "none"
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "out_unknown": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "nope"
            }
        ]
    },
    "rule_no_out": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "d"
            }
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "domain": [
                        "a.com"
                    ]
                }
            ]
        }
    },
    "dup_tag": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080,
                "tag": "x"
            },
            {
                "protocol": "http",
                "port": 1081,
                "tag": "x"
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "bad_loglevel": {
        "log": {
            "loglevel": "wat"
        },
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "bad_network": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080,
                "streamSettings": {
                    "network": "nope"
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "policy_unknown": {
        "policy": {
            "levels": {
                "0": {
                    "nope": 1
                }
            }
        },
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "dns_empty": {
        "dns": {},
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "script_and_rules": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "d"
            }
        ],
        "routing": {
            "script": "a.lua",
            "rules": [
                {
                    "type": "field",
                    "outboundTag": "d"
                }
            ]
        }
    },
    "ss_bad_method": {
        "inbounds": [
            {
                "protocol": "shadowsocks",
                "port": 1080,
                "settings": {
                    "method": "aes-1",
                    "password": "x"
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "mux_bad_enabled": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "mux": {
                    "enabled": "yes"
                }
            }
        ]
    },
    "sniff_bad_override": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080,
                "sniffing": {
                    "enabled": true,
                    "destOverride": [
                        "nope"
                    ]
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "balancer_no_selector": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "d"
            }
        ],
        "routing": {
            "balancers": [
                {
                    "tag": "b"
                }
            ]
        }
    },
    "duration_bad": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ],
        "policy": {
            "levels": {
                "0": {
                    "connIdle": "abc"
                }
            }
        }
    },
    "fallback_xver3": {
        "inbounds": [
            {
                "protocol": "vless",
                "port": 443,
                "settings": {
                    "clients": [
                        {
                            "id": "b831381d-6324-4d53-ad4f-8cda48b30811"
                        }
                    ],
                    "decryption": "none",
                    "fallbacks": [
                        {
                            "dest": 80,
                            "xver": 3
                        }
                    ]
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "tun_cfg": {
        "inbounds": [
            {
                "protocol": "tun",
                "settings": {
                    "name": "xray0",
                    "gateway": [
                        "10.0.0.1/24"
                    ]
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "wg_no_peer": {
        "inbounds": [
            {
                "protocol": "wireguard",
                "settings": {
                    "peers": []
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "dns_bad_server": {
        "dns": {
            "servers": [
                "nope://x"
            ]
        },
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "http_obfs_bad": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "streamSettings": {
                    "network": "tcp",
                    "tcpSettings": {
                        "header": {
                            "type": "nope"
                        }
                    }
                }
            }
        ]
    },
    "port_str": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": "1080"
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "listen_bad": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080,
                "listen": "999.1.1.1"
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "vless_flow_bad": {
        "inbounds": [
            {
                "protocol": "vless",
                "port": 1080,
                "settings": {
                    "clients": [
                        {
                            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                            "flow": "nope"
                        }
                    ],
                    "decryption": "none"
                }
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    },
    "dialer_proxy_bad": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "streamSettings": {
                    "sockopt": {
                        "dialerProxy": "nope"
                    }
                }
            }
        ]
    },
    "domain_bad": {
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "d"
            }
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "domain": [
                        "geosite:"
                    ],
                    "outboundTag": "d"
                }
            ]
        }
    },
    "reverse_bad": {
        "reverse": {
            "bridges": [
                {
                    "tag": "b"
                }
            ]
        },
        "inbounds": [
            {
                "protocol": "socks",
                "port": 1080
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom"
            }
        ]
    }
}
"""
)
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


def run(binary, text):
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    f.write(text)
    f.close()
    try:
        p = subprocess.run(
            [binary, "-test", "-c", f.name], capture_output=True, text=True, timeout=30
        )
        err = [l for l in (p.stderr or "").splitlines() if l.strip()]
        return p.returncode, (err[-1] if err else "")
    finally:
        os.unlink(f.name)


def body(line):
    """去掉 `2026/12/10 00:00:00 [Warning] core: ` 这类日志前缀，只比正文。"""
    parts = line.split(": ", 1)
    return parts[-1].strip()


def main():
    missing = [n for n, p in (("official", OFFICIAL), ("rxray", RXRAY)) if not os.path.exists(p)]
    if missing:
        print(f"缺二进制：{', '.join(missing)}")
        return 1
    for name, cfg in CASES.items():
        text = cfg if isinstance(cfg, str) else json.dumps(cfg)
        o_code, o_err = run(OFFICIAL, text)
        r_code, r_err = run(RXRAY, text)
        check(
            f"{name}: 放行/拒绝一致",
            (o_code == 0) == (r_code == 0),
            f"official={o_code} rxray={r_code}",
        )
        if o_code != 0 or r_code != 0:
            check(
                f"{name}: 报错文案一致",
                body(o_err) == body(r_err),
                f"official={body(o_err)[:80]!r} rxray={body(r_err)[:80]!r}",
            )
    print(f"\n{ok} passed / {fail} failed / {ok + fail} total")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
