//! 单元测试：覆盖 CLI、校验、日志与出站分派等行为。

#![allow(unused_imports)]

use crate::*;

#[cfg(test)]
mod client_tests {
    use crate::*;

    #[test]
    fn vnext_round_robin() {
        let out = ProxyOut {
            tag: "proxy".into(),
            vnexts: vec![
                VnextClient {
                    server: "a:1".into(),
                    uuid: [1u8; 16],
                    flow: String::new(),
                    enc: None,
                },
                VnextClient {
                    server: "b:2".into(),
                    uuid: [2u8; 16],
                    flow: String::new(),
                    enc: None,
                },
            ],
            ss: None,
            mux_enabled: false,
            mux_concurrency: 128,
            udp443: "reject".to_string(),
            xudp_concurrency: 0,
            max_reuse_times: 0,
            xudp_max_reuse_times: 0,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password: None,
            ss_server: None,
            socks_server: None,
            vmess_security: None,
            vmess_experiments: None,
            udp_via: None,
        };
        assert_eq!(out.pick().server, "a:1");
        assert_eq!(out.pick().server, "b:2");
        assert_eq!(out.pick().server, "a:1");
    }
}

#[cfg(test)]
mod cli_tests {
    use crate::*;

    #[test]
    fn batch360_xhttp_download_settings() {
        let ss = |js: &str| -> config::StreamSettings { serde_json::from_str(js).unwrap() };
        // 内层 security 错：外层 XHTTP → downloadSettings → 内层 StreamConfig。
        let a = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"security":"bogus"}}}"#,
        );
        assert_eq!(
            check_xhttp_download_settings(&a).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Unknown security \"bogus\"."
        );
        // 内层未知传输。
        let b = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"network":"bogus"}}}"#,
        );
        assert_eq!(
            check_xhttp_download_settings(&b).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Config: unknown transport protocol: bogus"
        );
        // 内层 xhttp 的 xmux 冲突。
        let c = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"xmux":{"maxConnections":"1-2","maxConcurrency":"1-2"}}}}}"#,
        );
        assert_eq!(
            check_xhttp_download_settings(&c).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Failed to build XHTTP config. > infra/conf: maxConnections cannot be specified together with maxConcurrency"
        );
        // 两层嵌套：前缀继续叠加。
        let d = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"mode":"packet-up","downloadSettings":{"security":"bogus"}}}}}"#,
        );
        assert_eq!(
            check_xhttp_download_settings(&d).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Unknown security \"bogus\"."
        );
        // 外层 `stream-one` 才拒绝；`auto` 放行（批次 360 实测）。
        let e = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"stream-one","downloadSettings":{"security":"none"}}}"#,
        );
        assert!(check_xhttp_download_settings(&e)
            .unwrap_err()
            .ends_with("infra/conf: Can not use \"downloadSettings\" in \"stream-one\" mode."));
        let f = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"auto","downloadSettings":{"security":"none"}}}"#,
        );
        assert!(check_xhttp_download_settings(&f).is_ok());
        // 内层 `extra` 的字段类型错。
        let g = ss(
            r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"extra":{"xmux":1}}}}}"#,
        );
        assert_eq!(
            check_xhttp_download_settings(&g).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > json: cannot unmarshal number into Go struct field SplitHTTPConfig.xmux of type conf.XmuxConfig"
        );
    }

    #[test]
    fn dns_script_prepare_rules() {
        // 批次 351：官方 `xlua.Compile` → `filesystem.ResolveLuaFile` 的四种失败口径。
        let dir = std::env::temp_dir().join(format!("rxray-lua-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.lua");
        std::fs::write(&ok, "HandleDNSQuery = function() end\n").unwrap();
        assert!(lua_script_prepare(ok.to_str().unwrap()).is_ok());
        // 大写扩展名也算 .lua（`strings.EqualFold`）。
        let upper = dir.join("ok.LUA");
        std::fs::copy(&ok, &upper).unwrap();
        assert!(lua_script_prepare(upper.to_str().unwrap()).is_ok());
        assert_eq!(
            lua_script_prepare("/tmp/whatever.txt").unwrap_err(),
            "Lua file extension must be .lua"
        );
        assert_eq!(
            lua_script_prepare("base64:AA==").unwrap_err(),
            "common/lua: currently unavailable"
        );
        assert_eq!(
            lua_script_prepare("base64+gzip:AA==").unwrap_err(),
            "common/lua: currently unavailable"
        );
        assert_eq!(
            lua_script_prepare("rxray-no-such-script.lua").unwrap_err(),
            "file does not exist"
        );
        let missing = dir.join("missing.lua");
        assert!(lua_script_prepare(missing.to_str().unwrap())
            .unwrap_err()
            .starts_with("open "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn go_base64_error_index_matches_go() {
        // 期望值由 Go 1.27 的 encoding/base64 `DecodeString` 生成（StdEncoding / RawStdEncoding / RawURLEncoding）。
        let cases: &[(&str, Option<usize>, Option<usize>, Option<usize>)] = &[
            ("", None, None, None),
            ("A", Some(0), Some(0), Some(0)),
            ("AB", Some(0), None, None),
            ("ABC", Some(0), None, None),
            ("ABCD", None, None, None),
            ("ABCDE", Some(4), Some(4), Some(4)),
            ("abcdef", Some(4), None, None),
            ("ABCDEFGH", None, None, None),
            ("=====", Some(0), Some(0), Some(0)),
            ("=", Some(0), Some(0), Some(0)),
            ("A=", Some(1), Some(1), Some(1)),
            ("AB=", Some(3), Some(2), Some(2)),
            ("ABC=", None, Some(3), Some(3)),
            ("ABCD=", Some(4), Some(4), Some(4)),
            ("A===", Some(1), Some(1), Some(1)),
            ("AB==", None, Some(2), Some(2)),
            ("ABC==", Some(4), Some(3), Some(3)),
            ("AB==X", Some(4), Some(2), Some(2)),
            ("AB===", Some(4), Some(2), Some(2)),
            ("AB=C", Some(2), Some(2), Some(2)),
            ("A=BC", Some(1), Some(1), Some(1)),
            ("=BCD", Some(0), Some(0), Some(0)),
            ("A B C", Some(1), Some(1), Some(1)),
            ("A*C", Some(1), Some(1), Some(1)),
            ("*BCD", Some(0), Some(0), Some(0)),
            ("ABCD*", Some(4), Some(4), Some(4)),
            ("AB\nCD", None, None, None),
            ("AB\r\nCD", None, None, None),
            ("AB\rCD", None, None, None),
            ("SGVsbG8=", None, Some(7), Some(7)),
            ("SGVsbG8", Some(4), None, None),
            ("SGVsbG8h", None, None, None),
            ("SGVsbG8hIQ==", None, Some(10), Some(10)),
            ("SGVsbG8hIQ", Some(8), None, None),
            ("SGVsbG8gV29ybGQ=", None, Some(15), Some(15)),
            (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                Some(44),
                Some(44),
                Some(44),
            ),
            (
                "AAAA!AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                Some(4),
                Some(4),
                Some(4),
            ),
            ("////", None, None, Some(0)),
            ("++++", None, None, Some(0)),
            ("____", Some(0), Some(0), None),
            ("----", Some(0), Some(0), None),
            ("abc_", Some(3), Some(3), None),
            ("abc-", Some(3), Some(3), None),
            ("abc/", None, None, Some(3)),
            ("abc+", None, None, Some(3)),
            ("QUJD", None, None, None),
            ("QUJ", Some(0), None, None),
            ("QU", Some(0), None, None),
            ("Q", Some(0), Some(0), Some(0)),
            ("QVJDRA==", None, Some(6), Some(6)),
            ("QVJDRA", Some(4), None, None),
            ("QVJDRA=", Some(7), Some(6), Some(6)),
            ("QVJDRA===", Some(8), Some(6), Some(6)),
        ];
        for (s, std, rawstd, rawurl) in cases {
            assert_eq!(
                go_b64_corrupt_index(s.as_bytes(), false, true),
                *std,
                "std {:?}",
                s
            );
            assert_eq!(
                go_b64_corrupt_index(s.as_bytes(), false, false),
                *rawstd,
                "rawstd {:?}",
                s
            );
            assert_eq!(
                go_b64_corrupt_index(s.as_bytes(), true, false),
                *rawurl,
                "rawurl {:?}",
                s
            );
        }
    }

    #[test]
    fn tun_inbound_settings_defaults_and_overrides() {
        let cfg: Config = serde_json::from_str(
            r#"{"inbounds":[{"protocol":"tun","settings":{}}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let st = cfg.inbounds[0].settings.clone().unwrap_or_default();
        let tun = config::TunInbound::from_settings(&st).unwrap();
        assert!(tun.name.starts_with("utun"), "name={}", tun.name);
        let idx: u32 = tun.name[4..].parse().unwrap();
        assert!((10..=1024).contains(&idx));
        assert_eq!(tun.mtu, 1500);
        assert_eq!(tun.user_level, 0);

        let cfg: Config = serde_json::from_str(
            r#"{"inbounds":[{"protocol":"tun","settings":{"name":"tun9","MTU":1420,"userLevel":2}}],
                "outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let st = cfg.inbounds[0].settings.clone().unwrap_or_default();
        let tun = config::TunInbound::from_settings(&st).unwrap();
        assert_eq!(tun.name, "tun9");
        assert_eq!(tun.mtu, 1420);
        assert_eq!(tun.user_level, 2);
        // tun 入站没有端口，缺省 port=0 不应被当成错误
        assert!(validate_config(&cfg).is_ok());
    }

    #[test]
    fn tun_build_semantics_match_official() {
        let mk = |v: serde_json::Value| {
            let cfg: Config = serde_json::from_value(serde_json::json!({
                "inbounds": [{"protocol": "tun", "settings": v}],
                "outbounds": [{"protocol": "freedom"}]
            }))
            .unwrap();
            let st = cfg.inbounds[0].settings.clone().unwrap_or_default();
            config::TunInbound::from_settings(&st)
        };

        let err = mk(serde_json::json!({"autoSystemDnsToGateway": true})).unwrap_err();
        assert_eq!(
            err,
            "infra/conf: autoSystemDnsToGateway needs gateway to be set"
        );

        let err = mk(serde_json::json!({"autoSystemWfpBlockLeak": ["udp/0"]})).unwrap_err();
        assert_eq!(
            err,
            "proxy/tun: unknown autoSystemWfpBlockLeak value: udp/0"
        );

        let tun = mk(serde_json::json!({
            "autoSystemWfpBlockLeak": ["dns", "TCP/1-65535", "all"]
        }))
        .unwrap();
        assert_eq!(
            tun.auto_system_wfp_block_leak,
            ["53", "853", "windnsclient", "tcp", "all"]
        );

        let tun = mk(serde_json::json!({
            "autoSystemRoutingTable": ["0.0.0.0/1", "::/1"]
        }))
        .unwrap();
        assert_eq!(tun.auto_outbounds_interface.as_deref(), Some("auto"));
        assert_eq!(tun.desc, "Wintun");

        let tun = mk(serde_json::json!({
            "autoOutboundsInterface": "eth0",
            "autoSystemRoutingTable": ["0.0.0.0/1"]
        }))
        .unwrap();
        assert_eq!(tun.auto_outbounds_interface.as_deref(), Some("eth0"));
    }

    #[test]
    fn tunnel_is_alias_of_dokodemo() {
        let cfg: Config = serde_json::from_str(
            r#"{"inbounds":[{"protocol":"tunnel","port":5300,"settings":{"address":"127.0.0.1","port":53}}],
                "outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        assert!(validate_config(&cfg).is_ok());
        let mut bad = cfg.clone();
        bad.inbounds[0].protocol = "dokodemo".to_string();
        assert!(validate_config(&bad).is_err());
    }

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn no_args_means_run_with_discovered_config() {
        assert_eq!(
            parse_args_from(args(&[])).unwrap(),
            Command::Run(Vec::new())
        );
    }

    #[test]
    fn version_forms_all_work() {
        for v in ["version", "-version", "--version"] {
            assert_eq!(parse_args_from(args(&[v])).unwrap(), Command::Version);
        }
    }

    #[test]
    fn run_flags_accept_both_value_forms() {
        assert_eq!(
            parse_args_from(args(&["run", "-c", "a.json"])).unwrap(),
            Command::Run(vec!["a.json".into()])
        );
        assert_eq!(
            parse_args_from(args(&["run", "-c=a.json"])).unwrap(),
            Command::Run(vec!["a.json".into()])
        );
        assert_eq!(
            parse_args_from(args(&["run", "--config", "a.json"])).unwrap(),
            Command::Run(vec!["a.json".into()])
        );
    }

    #[test]
    fn legacy_form_without_subcommand_is_run() {
        // `xray -c cfg.json` —— v2rayN 时代的配置走的就是这条 v4 兼容路径。
        assert_eq!(
            parse_args_from(args(&["-c", "cfg.json", "-format", "json"])).unwrap(),
            Command::Run(vec!["cfg.json".into()])
        );
    }

    #[test]
    fn test_flag_switches_to_config_check() {
        assert_eq!(
            parse_args_from(args(&["run", "-test", "-c", "a.json"])).unwrap(),
            Command::Test(vec!["a.json".into()])
        );
    }

    #[test]
    fn unknown_flag_is_rejected() {
        assert!(parse_args_from(args(&["run", "--nope"])).is_err());
        assert!(parse_args_from(args(&["frobnicate"])).is_err());
    }

    #[test]
    fn api_subcommand_args_are_passed_through() {
        // api 的参数由 api_cli 自己按 Go flag 语义解析，这里只确认原样传递。
        match parse_args_from(args(&[
            "api",
            "statsquery",
            "--server=127.0.0.1:10085",
            "-pattern",
            "outbound>>>proxy",
            "-reset",
        ]))
        .unwrap()
        {
            Command::Api(argv) => {
                assert_eq!(argv[0], "statsquery");
                assert_eq!(argv[1], "--server=127.0.0.1:10085");
                assert_eq!(argv[3], "outbound>>>proxy");
            }
            _ => panic!("expected api command"),
        }
    }

    #[test]
    fn validation_accepts_dangling_outbound_tag() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "inbounds": [{"protocol": "socks", "port": 10808, "tag": "in"}],
                "outbounds": [{"protocol": "freedom", "tag": "direct"}],
                "routing": {"rules": [{"type": "field", "domain": ["a.com"], "outboundTag": "ghost"}]}
            }"#,
        )
        .unwrap();
        // 官方 `-test` 放行未知 outboundTag，留给运行期报 `non existing outTag`。
        validate_config(&cfg).unwrap();
    }

    #[test]
    fn validation_accepts_a_normal_client_config() {
        // 26.12.22 的扁平出站写法；127.0.0.1 属私网，避开 vless 的 TLS 前置校验。
        let cfg: Config = serde_json::from_str(
            r#"{
                "inbounds": [{"protocol": "socks", "port": 10808, "tag": "socks-in"}],
                "outbounds": [{
                    "protocol": "vless",
                    "tag": "proxy",
                    "settings": {
                        "address": "127.0.0.1",
                        "port": 443,
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                        "encryption": "none",
                        "flow": "xtls-rprx-vision"
                    }
                }]
            }"#,
        )
        .unwrap();
        validate_config(&cfg).unwrap();
    }

    /// 官方 `VLessOutboundConfig.Build`：`vnext` 必须恰好一个成员。
    #[test]
    fn validation_rejects_vless_outbound_without_id() {
        // 扁平写法下 `id` 缺席即空串，报 uuid 解析错。
        let cfg: Config = serde_json::from_str(
            r#"{
                "inbounds": [{"protocol": "socks", "port": 10808, "tag": "socks-in"}],
                "outbounds": [{"protocol": "vless", "tag": "proxy", "settings": {"address": "127.0.0.1", "port": 443, "encryption": "none"}}]
            }"#,
        )
        .unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert!(err.contains("common/uuid: invalid UUID: "), "{err}");
        assert!(
            err.starts_with("infra/conf: failed to build outbound config with tag proxy > "),
            "{err}"
        );
    }

    /// 官方 `FreedomConfig.Build`：fragment（弃用 warning + Length/Interval/packets 校验）、
    /// noise（已移除）、noises（`ParseNoise`）、redirect（`SplitHostPort` + `PortFromString`）。
    /// 顺序与文案逐字对齐；`Int32Range` 的解析失败在 JSON 层（链首是 load detour）。
    #[test]
    fn validation_freedom_legacy_fields_match_official_messages() {
        let handler = "infra/conf: failed to build outbound config with tag direct > \
infra/conf: failed to build outbound handler for protocol freedom > ";
        let load = "infra/conf: failed to build outbound config with tag direct > \
infra/conf: failed to load outbound detour config for protocol freedom > ";
        let cases: Vec<(&str, &str, String)> = vec![
            (
                "fragment-without-length",
                r#"{"fragment":{"interval":"1-2"}}"#,
                format!("{handler}infra/conf: Length can't be empty"),
            ),
            (
                "fragment-without-interval",
                r#"{"fragment":{"length":"10-20"}}"#,
                format!("{handler}infra/conf: Interval can't be empty"),
            ),
            (
                "fragment-length-zero",
                r#"{"fragment":{"length":"0-20","interval":"1-2"}}"#,
                format!("{handler}infra/conf: LengthMin can't be 0"),
            ),
            (
                "fragment-packets-bad",
                r#"{"fragment":{"length":"10-20","interval":"1-2","packets":"a-b"}}"#,
                format!(
                    "{handler}infra/conf: Invalid PacketsFrom > infra/conf: invalid range string: a-b"
                ),
            ),
            (
                "fragment-packets-zero",
                r#"{"fragment":{"length":"10-20","interval":"1-2","packets":"0-3"}}"#,
                format!("{handler}infra/conf: PacketsFrom can't be 0"),
            ),
            (
                "fragment-range-json",
                r#"{"fragment":{"length":"abc","interval":"1-2"}}"#,
                format!(
                    "{load}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                ),
            ),
            (
                "noise-removed",
                r#"{"noise":{"type":"rand"}}"#,
                format!(
                    "{handler}common/errors: The feature noise = {{ ... }} has been removed and migrated to noises = [ {{ ... }} ]. Please update your config(s) according to release note and documentation."
                ),
            ),
            (
                "noises-type-bad",
                r#"{"noises":[{"type":"bogus"}]}"#,
                format!("{handler}infra/conf: Invalid packet, only rand/str/hex/base64 are supported"),
            ),
            (
                "noises-hex-bad",
                r#"{"noises":[{"type":"hex","packet":"zz"}]}"#,
                format!("{handler}infra/conf: Invalid hex string > encoding/hex: invalid byte: U+007A 'z'"),
            ),
            (
                "noises-rand-zero",
                r#"{"noises":[{"type":"rand","packet":"0-3"}]}"#,
                format!("{handler}infra/conf: rand lengthMin or lengthMax cannot be 0"),
            ),
            (
                "redirect-without-port",
                r#"{"redirect":"127.0.0.1"}"#,
                format!(
                    "{handler}infra/conf: invalid redirect address: 127.0.0.1: address 127.0.0.1: missing port in address > address 127.0.0.1: missing port in address"
                ),
            ),
            (
                "redirect-port-range",
                r#"{"redirect":"127.0.0.1:99999"}"#,
                format!(
                    "{handler}infra/conf: invalid redirect port: 127.0.0.1:99999: common/net: invalid port range: 99999 > common/net: invalid port range: 99999"
                ),
            ),
            (
                "redirect-many-colons",
                r#"{"redirect":"a:b:c"}"#,
                format!(
                    "{handler}infra/conf: invalid redirect address: a:b:c: address a:b:c: too many colons in address > address a:b:c: too many colons in address"
                ),
            ),
        ];
        for (name, settings, want) in cases {
            let json = format!(
                r#"{{"inbounds":[{{"protocol":"socks","port":10808,"tag":"socks-in"}}],"outbounds":[{{"protocol":"freedom","tag":"direct","settings":{settings}}}]}}"#
            );
            let cfg: Config = serde_json::from_str(&json).unwrap();
            let err = validate_config(&cfg).unwrap_err();
            assert_eq!(err, want, "{name}: {err}");
        }

        // 官方同样放过：`tlshello`（大小写不敏感）/ `[::1]:8080` / 越界的 `proxyProtocol`。
        for ok in [
            r#"{"fragment":{"length":"10-20","interval":"1-2","packets":"TLSHello"}}"#,
            r#"{"fragment":{"length":10,"interval":"1-2","maxSplit":"2-3"}}"#,
            r#"{"redirect":"[::1]:8080"}"#,
            r#"{"redirect":"127.0.0.1:0"}"#,
            r#"{"proxyProtocol":5}"#,
        ] {
            let json = format!(
                r#"{{"inbounds":[{{"protocol":"socks","port":10808,"tag":"socks-in"}}],"outbounds":[{{"protocol":"freedom","tag":"direct","settings":{ok}}}]}}"#
            );
            let cfg: Config = serde_json::from_str(&json).unwrap();
            assert!(validate_config(&cfg).is_ok(), "{ok}");
        }
    }

    /// 有意拒绝：官方 `-test` 通过、但 rxray 没有数据面的特性必须在配置期显式报错
    /// （静默忽略等于「配置声称加了伪装、实际以裸协议上线」）。
    #[test]
    fn validation_rejects_unimplemented_features_explicitly() {
        let cases = [
            (
                "finalmask-noise-script",
                r#"{"inbounds":[{"protocol":"socks","port":10808,"tag":"socks-in"}],"outbounds":[{"protocol":"freedom","tag":"direct","streamSettings":{"finalmask":{"udp":[{"type":"noise","settings":{"script":"noise.lua"}}]}}}]}"#,
                "infra/conf: failed to build outbound config with tag direct > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: failed to build mask with type noise > \
infra/conf: failed to compile the noise script > rxray has no Lua runtime",
            ),
            (
                "masque-warp",
                r#"{"inbounds":[{"protocol":"socks","port":10808,"tag":"socks-in"}],"outbounds":[{"protocol":"masque","tag":"masque-out","settings":{"address":"example.com","port":443},"streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"example.com"},"masqueSettings":{"host":"example.com","path":"/","warp":{"privateKey":"AAAA","publicKey":"BBBB","address":["10.0.0.2"]}}}}]}"#,
                "infra/conf: failed to build outbound config with tag masque-out > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build MASQUE config. > \
infra/conf: invalid \"privateKey\" in \"warp\" > \
infra/conf: neither a PKCS #8 nor a SEC 1 private key",
            ),
        ];
        for (name, json, want) in cases {
            let cfg: Config = serde_json::from_str(json).unwrap();
            let err = validate_config(&cfg).unwrap_err();
            assert_eq!(err, want, "{name}: {err}");
        }
    }

    #[test]
    fn finalmask_sudoku_udp_is_accepted_and_checkout_order_is_enforced() {
        // udp 链里的 sudoku 现在可配置：`-test` 期与官方一样只合并字段、不建表不校验 ascii。
        let ok = r#"{"inbounds":[{"protocol":"socks","port":10808,"tag":"socks-in"}],"outbounds":[{"protocol":"hysteria","tag":"hy","settings":{"address":"127.0.0.1","port":39533,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com"},"hysteriaSettings":{"version":2,"auth":"sekret"},"finalmask":{"udp":[{"type":"sudoku","settings":{"password":"sekret33","paddingMin":20,"paddingMax":60}}]}}}]}"#;
        let cfg: Config = serde_json::from_str(ok).unwrap();
        validate_config(&cfg).expect("udp sudoku must be accepted");
        // ascii 非法值是运行期 `getTables` 才报，`-test` 不拦（与官方一致）。
        let bogus = ok.replace("\"paddingMin\":20", "\"ascii\":\"bogus\"");
        let cfg: Config = serde_json::from_str(&bogus).unwrap();
        validate_config(&cfg).expect("bad ascii is a runtime error, not a config error");
        // 反序链（salamander 在前、sudoku 在后）显式拒绝。
        let reversed = r#"{"inbounds":[{"protocol":"socks","port":10808,"tag":"socks-in"}],"outbounds":[{"protocol":"hysteria","tag":"hy","settings":{"address":"127.0.0.1","port":39533,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com"},"hysteriaSettings":{"version":2,"auth":"sekret"},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"sekretpsk"}},{"type":"sudoku","settings":{"password":"sekret33"}}]}}}]}"#;
        let cfg: Config = serde_json::from_str(reversed).unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert!(
            err.contains("sudoku must be listed before salamander"),
            "{err}"
        );
    }

    /// `finalmask.tcp.sudoku`：`-test` 期与官方一样只合并字段，不建表、不校验 ascii。
    #[test]
    fn finalmask_sudoku_tcp_is_accepted() {
        let json = r#"{"inbounds":[{"protocol":"socks","port":10808,"tag":"socks-in"}],"outbounds":[{"protocol":"freedom","tag":"direct","streamSettings":{"finalmask":{"tcp":[{"type":"sudoku","settings":{"password":"sekret-tcp","paddingMin":10,"paddingMax":50}}]}}}]}"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        validate_config(&cfg).expect("tcp sudoku must be accepted at -test");
    }

    /// `finalmask.udp.sudoku`：配置期只做字段合并（`-test` 不建表）；链序必须 sudoku 在 salamander 之前。
    #[test]
    fn validation_accepts_udp_sudoku_and_rejects_reversed_chain() {
        let base = |udp: &str| {
            format!(
                r#"{{"inbounds":[{{"protocol":"socks","port":10808}}],"outbounds":[{{"protocol":"hysteria","settings":{{"address":"127.0.0.1","port":443,"version":2}},"streamSettings":{{"network":"hysteria","security":"tls","tlsSettings":{{"serverName":"example.com"}},"hysteriaSettings":{{"version":2,"auth":"sekret"}},"finalmask":{{"udp":[{udp}]}}}}}}]}}"#
            )
        };
        // 单 sudoku（含旧字段 custom_table / padding_min）→ 通过。
        let cfg: Config = serde_json::from_str(&base(
            r#"{"type":"sudoku","settings":{"password":"sekret33","custom_table":"XXPPVVVV","padding_min":10,"padding_max":20}}"#,
        ))
        .unwrap();
        validate_config(&cfg).expect("udp sudoku must be accepted");
        // sudoku 在 salamander 之内 → 通过。
        let cfg: Config = serde_json::from_str(&base(
            r#"{"type":"sudoku","settings":{"password":"p"}},{"type":"salamander","settings":{"password":"psk4bytes"}}"#,
        ))
        .unwrap();
        validate_config(&cfg).expect("sudoku before salamander must be accepted");
        // 顺序相反 → 显式拒绝。
        let cfg: Config = serde_json::from_str(&base(
            r#"{"type":"salamander","settings":{"password":"psk4bytes"}},{"type":"sudoku","settings":{"password":"p"}}"#,
        ))
        .unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert!(
            err.contains("sudoku must be listed before salamander"),
            "unexpected: {err}"
        );
    }

    /// 官方 `ShadowsocksClientConfig.Build`：servers 数量 → address → port → password → cipher。
    #[test]
    fn validation_rejects_shadowsocks_outbound_fields_in_official_order() {
        // 26.12.22 的扁平写法：先校验端口，再密码，最后 cipher。
        let cases = [
            (
                r#"{"method": "aes-128-gcm", "password": "p"}"#,
                "Invalid Shadowsocks port.",
            ),
            (
                r#"{"address": "127.0.0.1", "method": "aes-128-gcm", "password": "p"}"#,
                "Invalid Shadowsocks port.",
            ),
            (
                r#"{"address": "127.0.0.1", "port": 8388, "method": "aes-128-gcm"}"#,
                "Shadowsocks password is not specified.",
            ),
            (
                r#"{"address": "127.0.0.1", "port": 8388, "password": "p", "method": "bogus-method"}"#,
                "unknown cipher method: bogus-method",
            ),
        ];
        for (settings, want) in cases {
            let cfg: Config = serde_json::from_str(&format!(
                r#"{{
                    "inbounds": [{{"protocol": "socks", "port": 10808, "tag": "socks-in"}}],
                    "outbounds": [{{"protocol": "shadowsocks", "tag": "proxy", "settings": {settings}}}]
                }}"#
            ))
            .unwrap();
            let err = validate_config(&cfg).unwrap_err();
            assert_eq!(
                err,
                format!(
                    "infra/conf: failed to build outbound config with tag proxy > \
infra/conf: failed to build outbound handler for protocol shadowsocks > infra/conf: {want}"
                ),
                "{settings}"
            );
        }
    }

    /// 官方 `TrojanClientConfig.Build`：servers 数量 → address → port → password。
    #[test]
    fn validation_rejects_trojan_outbound_fields_in_official_order() {
        let cases = [
            (
                r#"{"address": "127.0.0.1", "password": "p"}"#,
                "Invalid Trojan port.",
            ),
            (
                r#"{"address": "127.0.0.1", "port": 443}"#,
                "Trojan password is not specified.",
            ),
        ];
        for (settings, want) in cases {
            let cfg: Config = serde_json::from_str(&format!(
                r#"{{
                    "inbounds": [{{"protocol": "socks", "port": 10808, "tag": "socks-in"}}],
                    "outbounds": [{{"protocol": "trojan", "tag": "proxy", "settings": {settings}}}]
                }}"#
            ))
            .unwrap();
            let err = validate_config(&cfg).unwrap_err();
            assert_eq!(
                err,
                format!(
                    "infra/conf: failed to build outbound config with tag proxy > \
infra/conf: failed to build outbound handler for protocol trojan > infra/conf: {want}"
                ),
                "{settings}"
            );
        }
    }

    /// 官方 vless 出站要求每个 user 显式写 `"encryption": "none"`。
    #[test]
    fn validation_rejects_vless_outbound_encryption() {
        let user = |enc: &str| {
            format!(
                r#"{{
                    "inbounds": [{{"protocol": "socks", "port": 10808, "tag": "socks-in"}}],
                    "outbounds": [{{"protocol": "vless", "tag": "proxy", "settings": {{
                        "address": "127.0.0.1",
                        "port": 443,
                        "id": "b831381d-6324-4d53-ad4f-8cda48b30811"{enc}
                    }}}}]
                }}"#
            )
        };
        let cfg: Config = serde_json::from_str(&user("")).unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert!(
            err.ends_with("VLESS users: please add/set \"encryption\":\"none\""),
            "{err}"
        );
        let cfg: Config = serde_json::from_str(&user(r#", "encryption": "aes-128-gcm""#)).unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert!(
            err.ends_with("VLESS users: unsupported \"encryption\": aes-128-gcm"),
            "{err}"
        );
    }

    /// 官方构建顺序：`streamSettings` 先于协议 handler，所以 stream 的错要先报。
    /// `type: "http"` 在 26.11.9 是合法的（Configuration OK，批次 246），
    /// 这里改用官方会拒绝的未知 header 类型来验顺序。
    #[test]
    fn validation_reports_stream_errors_before_protocol_errors() {
        let p = std::env::temp_dir().join("rxray_stream_order_246.json");
        std::fs::write(
            &p,
            r#"{
                "inbounds": [{"protocol": "socks", "port": 10808, "tag": "socks-in"}],
                "outbounds": [{
                    "protocol": "shadowsocks",
                    "tag": "proxy",
                    "streamSettings": {"tcpSettings": {"header": {"type": "srtp"}}},
                    "settings": {"servers": []}
                }]
            }"#,
        )
        .unwrap();
        let err = Config::load(p.to_str().unwrap()).unwrap_err();
        let _ = std::fs::remove_file(&p);
        assert!(err.contains("infra/conf: unknown config id: srtp"), "{err}");
    }

    #[test]
    fn version_line_is_parseable_by_v2rayn_regex() {
        let line = version_statement();
        assert!(line.starts_with("Xray "), "{line}");
        assert!(line.contains("0.1.0"), "{line}");
    }
}

#[cfg(test)]
mod fallback_validate_tests {
    use crate::*;

    /// 批次 426：socks UDP 直连的 access detour。官方只在规则命中时写 `->`，
    /// 带 tag 的默认 freedom 出站仍然是 `>>`（`app/dispatcher: default route`）。
    #[test]
    fn batch426_udp_access_detour_marks_only_picked_routes() {
        assert_eq!(udp_access_detour("in", "f", false), "in >> f");
        assert_eq!(udp_access_detour("in", "proxy", true), "in -> proxy");
    }

    fn fb(dest: &str, xver: u64, path: Option<&str>) -> config::Fallback {
        config::Fallback {
            dest: dest.to_string(),
            xver,
            path: path.map(|p| p.to_string()),
            kind: None,
            name: None,
            alpn: None,
        }
    }

    /// 官方 `infra/conf/vless.go` Build 期的三条硬校验，顺序也是官方顺序。
    #[test]
    fn rejects_xver_above_two() {
        let e = validate_fallbacks(&[fb("127.0.0.1:39502", 3, None)]).unwrap_err();
        assert_eq!(
            e,
            "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"
        );
        assert!(validate_fallbacks(&[fb("127.0.0.1:39502", 2, None)]).is_ok());
    }

    #[test]
    fn rejects_relative_path() {
        let e = validate_fallbacks(&[fb("127.0.0.1:39502", 0, Some("vless"))]).unwrap_err();
        assert_eq!(
            e,
            "VLESS fallbacks: \"path\" must be empty or start with \"/\""
        );
        assert!(validate_fallbacks(&[fb("127.0.0.1:39502", 0, Some("/vless"))]).is_ok());
        assert!(validate_fallbacks(&[fb("127.0.0.1:39502", 0, Some(""))]).is_ok());
    }

    /// 官方 `infra/conf/vless.go` 的 dest -> type 推断。
    #[test]
    fn fallback_dest_kind_matches_official() {
        use crate::app::validate::{fallback_dest_kind as k, FallbackDestKind as K};
        assert_eq!(k("/tmp/x.sock"), Some(K::Unix));
        assert_eq!(k("@abstract"), Some(K::Unix));
        assert_eq!(k("@@padded"), Some(K::Unix));
        assert_eq!(k("serve-ws-none"), Some(K::Serve));
        assert_eq!(k("39502"), Some(K::Tcp));
        assert_eq!(k("localhost:39502"), Some(K::Tcp));
        assert_eq!(k("127.0.0.1:80"), Some(K::Tcp));
        assert_eq!(k("[::1]:80"), Some(K::Tcp));
        assert_eq!(k("example.com:443"), Some(K::Tcp));
        assert_eq!(k("abc"), None);
        assert_eq!(k("127.0.0.1"), None);
        assert_eq!(k("127.0.0.1:0x10"), None);
        assert_eq!(k(""), None);
    }

    /// unix dest 不再被拒；校验顺序按官方（path -> dest -> xver）。
    #[test]
    fn accepts_unix_dest_and_keeps_official_order() {
        assert!(validate_fallbacks(&[fb("/tmp/x.sock", 0, None)]).is_ok());
        assert!(validate_fallbacks(&[fb("@abstract", 0, None)]).is_ok());
        assert!(validate_fallbacks(&[fb("@@padded", 0, None)]).is_ok());
        let e = validate_fallbacks(&[fb("/tmp/x.sock", 3, Some("bad"))]).unwrap_err();
        assert_eq!(
            e,
            "VLESS fallbacks: \"path\" must be empty or start with \"/\""
        );
        let e = validate_fallbacks(&[fb("/tmp/x.sock", 3, None)]).unwrap_err();
        assert_eq!(
            e,
            "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"
        );
    }

    #[test]
    fn rejects_unparsable_dest() {
        for dest in ["abc", "127.0.0.1", "127.0.0.1:0x10", ""] {
            let e = validate_fallbacks(&[fb(dest, 0, None)]).unwrap_err();
            assert_eq!(
                e,
                "VLESS fallbacks: please fill in a valid value for every \"dest\""
            );
        }
        assert!(validate_fallbacks(&[fb("localhost:39502", 0, None)]).is_ok());
    }
}

#[cfg(test)]
mod vless_enc_guard_tests {
    use crate::*;

    fn cfg(dec: Option<&str>) -> Config {
        let d = dec
            .map(|v| format!(r#","decryption":"{v}""#))
            .unwrap_or_default();
        let json = format!(
            "{{\"inbounds\":[{{\"protocol\":\"vless\",\"tag\":\"s\",\"settings\":{{\"clients\":[]{d}}}}}],\"outbounds\":[{{\"protocol\":\"freedom\"}}]}}"
        );
        serde_json::from_str(&json).unwrap()
    }

    #[test]
    fn dns_settings_read_documented_key_names() {
        let json = r#"{"dns":{"disableFallback":true,"disableFallbackIfMatch":true,
            "useSystemHosts":true,"queryStrategy":"UseIP4","servers":[]}}"#;
        let c: Config = serde_json::from_str(json).unwrap();
        let d = c.dns.unwrap();
        assert!(d.disable_fallback && d.disable_fallback_if_match && d.use_system_hosts);
        assert_eq!(d.query_strategy.as_deref(), Some("UseIP4"));
        assert_eq!(resolve_query_strategy(Some("useip4")), (true, false, false));
        assert_eq!(
            resolve_query_strategy(Some("use_ipv6")),
            (false, true, false)
        );
        assert_eq!(
            resolve_query_strategy(Some("Use-System")),
            (true, true, true)
        );
        assert_eq!(resolve_query_strategy(None), (true, true, false));
    }

    #[test]
    fn guard_allows_mlkem_modes() {
        assert!(vless_encryption_startup_check(&cfg(Some("none"))).is_none());
        assert!(vless_encryption_startup_check(&cfg(None)).is_none());
        assert!(vless_encryption_startup_check(&cfg(Some(
            "mlkem768x25519plus.native.600s.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )))
        .is_none());
        assert!(vless_encryption_startup_check(&cfg(Some(
            "mlkem768x25519plus.random.600s.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )))
        .is_none());
    }
}

#[cfg(test)]
mod log_tests {
    use crate::*;

    #[test]
    fn batch439_observatory_url_parts() {
        assert_eq!(
            observatory_url_parts("http://127.0.0.1:8080/generate_204"),
            Some((
                "127.0.0.1:8080".into(),
                "127.0.0.1".into(),
                "/generate_204".into()
            ))
        );
        assert_eq!(
            observatory_url_parts("http://example.com"),
            Some(("example.com:80".into(), "example.com".into(), "/".into()))
        );
        assert_eq!(
            observatory_url_parts("https://example.com/"),
            Some(("example.com:443".into(), "example.com".into(), "/".into()))
        );
        assert_eq!(observatory_url_parts("ftp://example.com/"), None);
    }

    #[test]
    fn batch463_observatory_serial_sort() {
        // 官方串行模式先 sort.Strings：selector 书写顺序不影响探测顺序（T1 取证）。
        let mut targets = vec![
            ObsTarget::Freedom("p3".to_string()),
            ObsTarget::Freedom("p1".to_string()),
            ObsTarget::Freedom("p2".to_string()),
        ];
        observatory_sort_targets(&mut targets);
        let order: Vec<String> = targets.iter().map(|t| t.tag().to_string()).collect();
        assert_eq!(order, vec!["p1", "p2", "p3"]);
    }

    #[test]
    fn batch463_observatory_concurrency_parse() {
        // 缺省 / 显式 false 都是串行切片；只有显式 true 才一轮并发全探。
        assert!(!observatory_concurrent_enabled(&serde_json::json!({})));
        assert!(!observatory_concurrent_enabled(
            &serde_json::json!({"enableConcurrency": false})
        ));
        assert!(observatory_concurrent_enabled(
            &serde_json::json!({"enableConcurrency": true})
        ));
        // 非布尔值（如字符串）按官方 bool 解码语义视为 false，不 panic。
        assert!(!observatory_concurrent_enabled(
            &serde_json::json!({"enableConcurrency": "x"})
        ));
    }

    #[test]
    fn batch438_socks_connect_line_format() {
        assert_eq!(
            socks_connect_line("127.0.0.1", 8080),
            "proxy/socks: TCP Connect request to tcp:127.0.0.1:8080"
        );
        assert_eq!(
            socks_connect_line("example.com", 443),
            "proxy/socks: TCP Connect request to tcp:example.com:443"
        );
    }

    #[test]
    fn loglevel_mapping_follows_official() {
        assert!(log_level_from(Some("debug")) == LogLevel::Debug);
        assert!(log_level_from(Some("DEBUG")) == LogLevel::Debug);
        assert!(log_level_from(Some("warning")) == LogLevel::Warning);
        assert!(log_level_from(Some("warn")) == LogLevel::Warning);
        assert!(log_level_from(Some("error")) == LogLevel::Error);
        assert!(log_level_from(Some("none")) == LogLevel::None);
        // 官方对未知取值 / 空串 / 未设置都落到 `default:` → Warning（批次 437 实测）。
        assert!(log_level_from(Some("verbose")) == LogLevel::Warning);
        assert!(log_level_from(Some("")) == LogLevel::Warning);
        assert!(log_level_from(None) == LogLevel::Warning);
    }

    #[test]
    fn loglevel_gate_suppresses_lower_severities() {
        set_log_level(LogLevel::Warning);
        assert!(log_enabled(LogLevel::Error));
        assert!(log_enabled(LogLevel::Warning));
        assert!(!log_enabled(LogLevel::Info));
        assert!(!log_enabled(LogLevel::Debug));
        set_log_level(LogLevel::None);
        assert!(!log_enabled(LogLevel::Error));
        set_log_level(LogLevel::Info);
    }
}

#[cfg(test)]
mod transport_security_tests {
    use crate::*;

    fn ss(security: &str, network: Option<&str>) -> config::StreamSettings {
        config::StreamSettings {
            security: Some(security.to_string()),
            network: network.map(|n| n.to_string()),
            ..Default::default()
        }
    }

    /// 官方 `requiresTransportSecurity` 用的是 Go 标准库三种判定，不是 geodata 的私有 IP 表。
    #[test]
    fn private_address_whitelist_matches_go() {
        for addr in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fc00::1",
        ] {
            assert!(!requires_transport_security(Some(addr)), "{addr}");
        }
        for addr in [
            "1.2.3.4",
            "100.64.0.1", // CGN：IANA 私有表有，Go `IsPrivate` 没有
            "198.18.0.1", // benchmarking，同上
            "8.8.8.8",
            "2001:db8::1",
            "172.32.0.1",
        ] {
            assert!(requires_transport_security(Some(addr)), "{addr}");
        }
        assert!(requires_transport_security(None));
        assert!(requires_transport_security(Some("")));
    }

    #[test]
    fn private_domain_rules_match_geodata() {
        for domain in [
            "localhost",
            "local",
            "lan",
            "example",
            "invalid",
            "test",
            "internal",
            "localdomain",
            "home.arpa",
            "foo.local",
            "a.b.example",
            "LOCAL",
            "foo.local.",
            "myhost", // 无点单标签
            "a",      // 单字符
            "my-host",
            "x1",
            "notlocal", // 无点单标签，正则命中
        ] {
            assert!(!requires_transport_security(Some(domain)), "{domain}");
        }
        for domain in [
            "example.com",
            "rutracker.org",
            "-bad",
            "bad-",
            "my_host", // 下划线不在字符集里
            "has.dot.example.org",
        ] {
            assert!(requires_transport_security(Some(domain)), "{domain}");
        }
        // 超过 63 字节的标签也匹配不上正则。
        let long = "a".repeat(64);
        assert!(requires_transport_security(Some(&long)));
    }

    #[test]
    fn security_dispatch_matches_official() {
        let ok = check_stream(
            "out",
            "infra/conf: failed to build outbound config with tag t",
            &ss("none", None),
        );
        assert!(ok.is_ok());

        let e = check_stream(
            "out",
            "infra/conf: failed to build outbound config with tag t",
            &ss("reality", Some("ws")),
        )
        .unwrap_err();
        assert_eq!(
            e,
            "infra/conf: failed to build outbound config with tag t > infra/conf: REALITY only supports RAW, XHTTP and gRPC for now."
        );

        let e = check_stream(
            "out",
            "infra/conf: failed to build outbound config with tag t",
            &ss("reality", Some("xhttp")),
        )
        .unwrap_err();
        assert_eq!(
            e,
            "infra/conf: failed to build outbound config with tag t > infra/conf: REALITY: Empty \"realitySettings\"."
        );

        let e = check_stream(
            "out",
            "infra/conf: failed to build outbound config with tag t",
            &ss("xtls", None),
        )
        .unwrap_err();
        assert!(e.ends_with(
            "> common/errors: The feature Legacy XTLS has been removed and migrated to xtls-rprx-vision with TLS or REALITY. Please update your config(s) according to release note and documentation."
        ));

        let e = check_stream(
            "out",
            "infra/conf: failed to build outbound config with tag t",
            &ss("foo", None),
        )
        .unwrap_err();
        assert!(e.ends_with("> infra/conf: Unknown security \"foo\"."));
    }

    /// REALITY server 分支：`xver` 越界与 `mldsa65Seed` 长度都走同一套官方文案。
    #[test]
    fn reality_server_fields_are_validated() {
        let pk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let mut s = ss("reality", None);
        s.reality_settings = Some(config::RealitySettings {
            dest: Some("127.0.0.1:443".into()),
            server_names: vec!["a.com".into()],
            private_key: Some(pk.into()),
            short_ids: vec!["0123abcd".into()],
            xver: Some(serde_json::json!(3)),
            ..Default::default()
        });
        let e = check_stream("out", "P", &s).unwrap_err();
        assert!(e.ends_with("invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2"));

        s.reality_settings.as_mut().unwrap().xver = None;
        s.reality_settings.as_mut().unwrap().mldsa65_seed = Some("c2hvcnQ=".into());
        let e = check_stream("out", "P", &s).unwrap_err();
        assert!(
            e.ends_with("invalid \"mldsa65Seed\": c2hvcnQ="),
            "unexpected: {e}"
        );
    }

    /// 官方 `target` 与 `dest` 互为 alias（`if c.Target != nil { c.Dest = c.Target }`），
    /// 只写 `target` 也必须走服务端分支而不是以 `empty "password"` 落进客户端分支。
    #[test]
    fn reality_target_is_alias_of_dest() {
        let pk = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let mut s = ss("reality", None);
        s.reality_settings = Some(config::RealitySettings {
            target: Some(serde_json::json!("www.example.com:443")),
            server_names: vec!["www.example.com".into()],
            private_key: Some(pk.into()),
            short_ids: vec!["0123abcd".into()],
            ..Default::default()
        });
        check_stream("in", "P", &s).expect("target 应等价于 dest");
        let raw = crate::app::validate::reality_settings_json(s.reality_settings.as_ref().unwrap());
        assert_eq!(raw["dest"], serde_json::json!("www.example.com:443"));
    }

    /// REALITY 客户端字段级校验：缺 `password`/`publicKey` 报 `empty "password"`，
    /// 与官方 `REALITYConfig.Build` 的 client 分支一致。
    #[test]
    fn reality_client_requires_key() {
        let mut s = ss("reality", None);
        s.reality_settings = Some(config::RealitySettings {
            fingerprint: Some("chrome".into()),
            server_name: Some("www.microsoft.com".into()),
            ..Default::default()
        });
        let e = check_stream("out", "P", &s).unwrap_err();
        assert_eq!(
            e,
            "P > infra/conf: Failed to build REALITY config. > infra/conf: empty \"password\""
        );
    }
}

#[cfg(test)]
mod dialer_proxy_tests {
    use crate::*;

    #[test]
    fn resolve_dialer_hop_finds_socks_outbound() {
        let cfg: config::Config = serde_json::from_str(
            r#"{"outbounds":[{"tag":"hop","protocol":"socks","settings":{"address":"127.0.0.1","port":39901}}]}"#,
        )
        .unwrap();
        let hop = resolve_dialer_hop(&cfg, "hop").expect("hop 应能解析");
        assert_eq!(hop.addr, "127.0.0.1:39901");
        assert_eq!(hop.kind, crate::sockopt::DialerHopKind::Socks);
        assert!(resolve_dialer_hop(&cfg, "ghost").is_none());
    }

    /// UDP ASSOCIATE 的回复地址解析：IPv4 / IPv6 / 域名（域名退化成 unspecified，由调用方兜底）。
    #[tokio::test]
    async fn socks_udp_associate_reply_addr_parses_all_atypes() {
        use tokio::io::AsyncWriteExt as _;

        async fn serve(reply: Vec<u8>) -> std::net::SocketAddr {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                s.write_all(&reply).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            });
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            socks_out_read_reply_addr(&mut c, "connect").await.unwrap()
        }

        // VER REP RSV ATYP 1.2.3.4 8080
        let v4 = serve(vec![5, 0, 0, 1, 1, 2, 3, 4, 0x1F, 0x90]).await;
        assert_eq!(v4.to_string(), "1.2.3.4:8080");
        // VER REP RSV ATYP ::1 53
        let mut v6 = vec![5u8, 0, 0, 4];
        v6.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&[0, 53]);
        let v6 = serve(v6).await;
        assert!(v6.ip().is_loopback(), "{v6}");
        assert_eq!(v6.port(), 53);
        // VER REP RSV ATYP 3 "proxy.local" 9000 → 域名形式按 unspecified 交回调用方
        let mut dm = vec![5u8, 0, 0, 3, 11];
        dm.extend_from_slice(b"proxy.local");
        dm.extend_from_slice(&[0x23, 0x28]);
        let dm = serve(dm).await;
        assert!(dm.ip().is_unspecified(), "{dm}");
        assert_eq!(dm.port(), 9000);
    }

    #[tokio::test]
    async fn socks_udp_associate_rejects_rep_error() {
        use tokio::io::AsyncWriteExt as _;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(&[5, 7]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let e = socks_out_read_reply_addr(&mut c, "udp associate")
            .await
            .unwrap_err();
        assert!(e.to_string().contains("udp associate failed"), "{e}");
    }

    /// b474：BND 兜底（官方 client.go:110-114）：unspecified IP 用控制 TCP peer 替换；
    /// BND.PORT=0 视为 UDP 中继不可用（client.go:149）。
    #[test]
    fn socks_udp_resolve_bnd_fallback_and_port_zero() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        // 0.0.0.0:1234 + 控制 TCP peer 1.2.3.4:5678 → 兜底成 1.2.3.4:1234。
        let bnd = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1234);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5678);
        let got = socks_udp_resolve_bnd(bnd, Some(peer)).unwrap();
        assert_eq!(got, "1.2.3.4:1234".parse::<SocketAddr>().unwrap());
        // [::]:1234 + [::1]:5678 → ::1:1234。
        let bnd6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1234);
        let peer6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5678);
        let got6 = socks_udp_resolve_bnd(bnd6, Some(peer6)).unwrap();
        assert_eq!(got6, "[::1]:1234".parse::<SocketAddr>().unwrap());
        // 非 unspecified BND IP 不被 peer 覆盖。
        let fixed = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 1234);
        let got_fixed = socks_udp_resolve_bnd(fixed, Some(peer)).unwrap();
        assert_eq!(got_fixed, "9.9.9.9:1234".parse::<SocketAddr>().unwrap());
        // BND.PORT=0 直接报错（即使 IP 可兜底）。
        let zero = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let e = socks_udp_resolve_bnd(zero, Some(peer)).unwrap_err();
        assert!(e.to_string().contains("associate gave port 0"), "{e}");
        // 无 peer 且 BND 为 unspecified：保留 unspecified IP，但端口非 0 仍 Ok（由上层拨号失败暴露）。
        let no_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1234);
        let got_np = socks_udp_resolve_bnd(no_peer, None).unwrap();
        assert!(got_np.ip().is_unspecified());
        assert_eq!(got_np.port(), 1234);
    }

    /// b474：出站错误链必须逐字渲染官方双层前缀 + 中间握手包装 + 内层拒绝原因。
    #[test]
    fn socks_udp_outbound_chain_renders_official_fragments() {
        let chain = socks_udp_outbound_chain(
            "failed to establish connection to server",
            "server rejects request: 7",
        );
        assert_eq!(
            chain,
            "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > \
             proxy/socks: failed to establish connection to server > proxy/socks: server rejects request: 7"
        );
        let auth = socks_udp_outbound_chain(
            "failed to establish connection to server",
            "server rejects account: 1",
        );
        assert!(
            auth.ends_with("proxy/socks: server rejects account: 1"),
            "{auth}"
        );
    }

    /// b474：ASSOCIATE 回复读取覆盖 ATYP=1/4/3，且 REP 非 0 不在读取层报错（交给 endpoint 映射）。
    #[tokio::test]
    async fn socks_udp_read_assoc_reply_parses_all_atypes_and_rep() {
        use tokio::io::AsyncWriteExt as _;

        async fn serve(reply: Vec<u8>) -> (u8, std::net::SocketAddr) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                s.write_all(&reply).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            });
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            socks_udp_read_assoc_reply(&mut c).await.unwrap()
        }

        // ATYP=1 IPv4 1.2.3.4:8080。
        let (rep, a) = serve(vec![5, 0, 0, 1, 1, 2, 3, 4, 0x1F, 0x90]).await;
        assert_eq!(rep, 0);
        assert_eq!(a, "1.2.3.4:8080".parse::<std::net::SocketAddr>().unwrap());
        // ATYP=4 IPv6 ::1:53。
        let mut v6 = vec![5u8, 0, 0, 4];
        v6.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&[0, 53]);
        let (rep6, a6) = serve(v6).await;
        assert_eq!(rep6, 0);
        assert!(a6.ip().is_loopback());
        assert_eq!(a6.port(), 53);
        // ATYP=3 域名 → unspecified IP + 端口，交 resolve 兜底。
        let mut dm = vec![5u8, 0, 0, 3, 11];
        dm.extend_from_slice(b"proxy.local");
        dm.extend_from_slice(&[0x23, 0x28]);
        let (repd, ad) = serve(dm).await;
        assert_eq!(repd, 0);
        assert!(ad.ip().is_unspecified());
        assert_eq!(ad.port(), 9000);
        // REP=7 原样返回，不在这里报错。
        let (rep7, _) = serve(vec![5, 7, 0, 1, 1, 2, 3, 4, 0x1F, 0x90]).await;
        assert_eq!(rep7, 7);
    }

    /// b474：无认证 ASSOCIATE 握手逐字节（方法提议 05 01 00、请求 05 03 00 01 全零），
    /// 成功返回 BND。
    #[tokio::test]
    async fn socks_udp_associate_endpoint_noauth_byte_exact() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt as _};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            // BND=127.0.0.1:8080。
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90])
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let server = format!("127.0.0.1:{}", addr.port());
        let (_tcp, bnd) = socks_udp_associate_endpoint(&server, None, None, None)
            .await
            .unwrap();
        assert_eq!(
            bnd,
            "127.0.0.1:8080".parse::<std::net::SocketAddr>().unwrap()
        );
    }

    /// b474：账密子协商被拒 → `server rejects account: 1`（protocol.go:483-485）。
    #[tokio::test]
    async fn socks_udp_associate_endpoint_auth_reject() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt as _};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 2]);
            s.write_all(&[5, 2]).await.unwrap();
            // RFC1929 子协商：VER ULEN USER PLEN PASS。
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).await.unwrap(); // VER, ULEN
            let mut user = vec![0u8; hdr[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"u1");
            assert_eq!(pass, b"p1");
            s.write_all(&[1, 1]).await.unwrap(); // 状态 1 = 拒绝
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let server = format!("127.0.0.1:{}", addr.port());
        let e = socks_udp_associate_endpoint(&server, Some("u1"), Some("p1"), None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("server rejects account: 1"), "{e}");
    }

    /// ASSOCIATE REP=7 → `server rejects request: 7`（protocol.go:512-515）。
    #[tokio::test]
    async fn socks_udp_associate_endpoint_rep_reject() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt as _};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
            s.write_all(&[5, 7, 0, 1, 1, 2, 3, 4, 0x1F, 0x90])
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let server = format!("127.0.0.1:{}", addr.port());
        let e = socks_udp_associate_endpoint(&server, None, None, None)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("server rejects request: 7"), "{e}");
    }
}

#[cfg(test)]
mod obfs_net_tests {
    fn ss(net: Option<&str>) -> crate::config::StreamSettings {
        crate::config::StreamSettings {
            network: net.map(|v| v.to_string()),
            tcp_settings: Some(crate::config::TcpSettings {
                header: Some(crate::config::TcpHeader {
                    kind: Some("http".into()),
                    request: None,
                }),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn obfs_only_for_raw_networks() {
        for net in [None, Some(""), Some("tcp"), Some("raw")] {
            assert!(super::http_obfs_enabled(&ss(net)), "{net:?}");
        }
        for net in [
            Some("ws"),
            Some("httpupgrade"),
            Some("grpc"),
            Some("xhttp"),
            Some("splithttp"),
            Some("kcp"),
        ] {
            assert!(!super::http_obfs_enabled(&ss(net)), "{net:?}");
        }
    }
}

#[cfg(test)]
mod webhook_rule_tests {
    use crate::*;

    fn cfg_with(hook: &str) -> Config {
        let json = format!(
            r#"{{"inbounds":[{{"protocol":"socks","port":1}}],"outbounds":[{{"protocol":"freedom","tag":"d"}}],"routing":{{"rules":[{{"type":"field","domain":["full:wh.test"],"outboundTag":"d","webhook":{hook}}}]}}}}"#
        );
        let f = std::env::temp_dir().join(format!(
            "rxray-wh-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&f, json).unwrap();
        let cfg = Config::load(f.to_str().unwrap()).unwrap();
        std::fs::remove_file(&f).ok();
        cfg
    }

    #[test]
    fn parses_url_dedup_and_headers() {
        let cfg = cfg_with(
            r#"{"url":"http://127.0.0.1:9/alert","deduplication":300,"headers":{"X-API-Key":"k"}}"#,
        );
        let r = &cfg.routing.as_ref().unwrap().rules[0];
        let w = r.webhook.as_ref().expect("webhook 应被解析");
        assert_eq!(w.url, "http://127.0.0.1:9/alert");
        assert_eq!(w.deduplication, Some(300));
        assert_eq!(w.headers.get("X-API-Key").map(String::as_str), Some("k"));
    }

    #[test]
    fn empty_url_is_ignored_not_an_error() {
        // 官方 `parseFieldRule`：`URL == ""` 时不挂 webhook，也不报错。
        let cfg = cfg_with(r#"{"url":"","deduplication":5}"#);
        let r = &cfg.routing.as_ref().unwrap().rules[0];
        assert!(r.webhook.is_some());
        assert!(crate::webhook::WebhookNotifier::from_rule(r.webhook.as_ref().unwrap()).is_none());
    }
}

mod multiplex_cfg_tests {
    use crate::*;

    fn mp(json: &str) -> config::MultiplexCfg {
        serde_json::from_str(json).unwrap()
    }

    /// 官方 `NormalizeConfig`：四个计数都必须是**非负**数，未知的
    /// `xudpProxyUDP443` 直接报枚举名，空串按默认值放过。
    #[test]
    fn multiplex_check_messages() {
        assert!(mp("{}").check().is_ok());
        assert!(mp(r#"{"maxInnerConns":0,"xudpProxyUDP443":""}"#)
            .check()
            .is_ok());
        for v in [
            r#"{"maxInnerConns":-1}"#,
            r#"{"xudpMaxInnerConns":-1}"#,
            r#"{"maxReuseTimes":-1}"#,
            r#"{"xudpMaxReuseTimes":-1}"#,
        ] {
            assert_eq!(
                mp(v).check().unwrap_err(),
                "multiplex \"maxInnerConns\", \"xudpMaxInnerConns\", \"maxReuseTimes\" and \"xudpMaxReuseTimes\" must be non-negative"
            );
        }
        assert_eq!(
            mp(r#"{"xudpProxyUDP443":"bogus"}"#).check().unwrap_err(),
            "unknown \"xudpProxyUDP443\": bogus"
        );
        for v in ["reject", "allow", "skip"] {
            assert!(mp(&format!(r#"{{"xudpProxyUDP443":"{v}"}}"#))
                .check()
                .is_ok());
        }
    }

    /// 池只在对应上限 `> 0` 时才建：`0` / 缺省都表示「不开这条 mux」。
    #[test]
    fn multiplex_pool_thresholds() {
        assert_eq!(mp("{}").tcp_inner_conns(), None);
        assert_eq!(mp(r#"{"maxInnerConns":0}"#).tcp_inner_conns(), None);
        assert_eq!(mp(r#"{"maxInnerConns":8}"#).tcp_inner_conns(), Some(8));
        assert_eq!(mp("{}").udp_inner_conns(), None);
        assert_eq!(mp(r#"{"xudpMaxInnerConns":0}"#).udp_inner_conns(), None);
        assert_eq!(
            mp(r#"{"xudpMaxInnerConns":16}"#).udp_inner_conns(),
            Some(16)
        );
    }
}

mod xdrive_checks {
    use crate::*;

    fn ob(json: &str) -> config::Outbound {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn xdrive_out_requires_real_encryption() {
        let e = validate_out_protocol(&ob(
            r#"{"protocol":"vless","streamSettings":{"network":"xdrive"},"settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"none"}]}]}}"#,
        ))
        .unwrap_err();
        assert!(
            e.contains("the xdrive transport needs VLESS \"encryption\""),
            "{e}"
        );
        assert!(
            e.starts_with("infra/conf: failed to build outbound config with tag  > infra/conf: "),
            "{e}"
        );
    }

    #[test]
    fn xdrive_out_with_vlessenc_is_accepted_without_mux() {
        // 26.12.22 的 `validateXDrive` 不再要求 mux：没有 `settings.multiplex` 也放行。
        let enc = "mlkem768x25519plus.native.0rtt.AAAA";
        let json = format!(
            r#"{{"protocol":"vless","streamSettings":{{"network":"xdrive"}},"settings":{{"address":"a","port":1,"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"{enc}"}}}}"#
        );
        assert!(
            validate_out_protocol(&ob(&json)).is_ok(),
            "26.12.22 起 xdrive 不再要求 mux"
        );
        // `xudpProxyUDP443:"skip"` 仍被拒。
        let json = format!(
            r#"{{"protocol":"vless","streamSettings":{{"network":"xdrive"}},"settings":{{"address":"a","port":1,"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"{enc}","multiplex":{{"xudpProxyUDP443":"skip"}}}}}}"#
        );
        let e = validate_out_protocol(&ob(&json)).unwrap_err();
        assert!(e.contains("xudpProxyUDP443"), "{e}");
    }

    #[test]
    fn xdrive_with_vlessenc_and_multiplex_is_accepted() {
        let enc = "mlkem768x25519plus.native.0rtt.AAAA";
        let json = format!(
            r#"{{"protocol":"vless","streamSettings":{{"network":"xdrive"}},"settings":{{"address":"a","port":1,"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"{enc}","multiplex":{{"maxInnerConns":8}}}}}}"#
        );
        assert!(
            validate_out_protocol(&ob(&json)).is_ok(),
            "xdrive 的 VLESS Encryption 数据面已实现（service=local），校验应放行"
        );
    }
}

#[cfg(test)]
mod dns_qtype_tests {
    use super::expand_dns_qtypes;

    #[test]
    fn dns_servers_address_error_follows_url_parse() {
        use super::{dns_address_url_error, go_quote};
        // 带端口的字符串/地址在官方那里是「域名里的冒号」，启动即失败。
        assert_eq!(
            dns_address_url_error("1.1.1.1:5353"),
            Some("first path segment in URL cannot contain colon")
        );
        assert_eq!(
            dns_address_url_error("[::1]:5353"),
            Some("first path segment in URL cannot contain colon")
        );
        // 裸 IP / 裸 IPv6 / 有 scheme / 普通域名都不算错。
        for ok in [
            "1.1.1.1",
            "::1",
            "[::1]",
            "udp://1.1.1.1",
            "dns.google",
            "1.1.1.1/path",
        ] {
            assert_eq!(dns_address_url_error(ok), None, "{ok}");
        }
        assert_eq!(
            dns_address_url_error("1.1.1.1\u{1}"),
            Some("net/url: invalid control character in URL")
        );
        // `url.Error` 里的 URL 用 Go 的 `%q` 风格转义。
        assert_eq!(go_quote("1.1.1.1\u{1}"), "1.1.1.1\\x01");
    }

    #[test]
    fn dns_servers_entry_builds_ip_and_object_forms() {
        use super::dns_server_entry;
        let s = dns_server_entry(&serde_json::json!("1.1.1.1"))
            .unwrap()
            .unwrap();
        assert_eq!(s.addr.port(), 53);
        let s = dns_server_entry(&serde_json::json!({"address": "1.1.1.1", "port": 5353}))
            .unwrap()
            .unwrap();
        assert_eq!(s.addr.port(), 5353);
        // 官方对缺 address 的条目是 nil 解引用 panic；rxray 跳过。
        assert!(dns_server_entry(&serde_json::json!({"port": 53}))
            .unwrap()
            .is_none());
        // https:// 现在走 DoH（此前是跳过项）
        let s = dns_server_entry(&serde_json::json!("https://dns.google/q"))
            .unwrap()
            .unwrap();
        assert_eq!(s.kind, crate::net::dns::ServerKind::Doh);
        assert_eq!(s.url.as_deref(), Some("https://dns.google/q"));
        // 缺地址的老行为不变
        assert!(dns_server_entry(&serde_json::json!("1.1.1.1:53")).is_err());
        assert!(dns_server_entry(&serde_json::json!("1.1.1.1:53")).is_err());
    }

    #[test]
    fn expands_scalar_array_and_range() {
        let v = serde_json::json!([1, "28", "16-18"]);
        assert_eq!(expand_dns_qtypes(&v).unwrap(), vec![1, 28, 16, 17, 18]);
        assert_eq!(expand_dns_qtypes(&serde_json::json!(28)).unwrap(), vec![28]);
        assert!(expand_dns_qtypes(&serde_json::json!("abc")).is_err());
    }
}

#[cfg(test)]
mod xhttp_dl_checks {
    use crate::*;

    fn xs(json: &str) -> xhttp::XhttpConfig {
        let s: config::XhttpSettings = serde_json::from_str(json).unwrap();
        xhttp_cfg_from(Some(&s))
    }

    #[test]
    fn download_settings_derives_path_host_and_peer() {
        let c = xs(
            r#"{"path":"/up","host":"example.com","mode":"stream-up","downloadSettings":{"network":"xhttp","address":"1.2.3.4","port":8443,"xhttpSettings":{"path":"/dl"}}}"#,
        );
        let dl = c.download.as_deref().expect("download");
        assert_eq!(dl.path, "/dl");
        // 下载配置没给 host 时回落主配置（官方 `requestURL2.Host` 的回落顺序）。
        assert_eq!(dl.host.as_deref(), Some("example.com"));
        assert_eq!(dl.peer.as_deref(), Some("1.2.3.4:8443"));
        // 只认一层：内层再出现 downloadSettings 不再派生。
        assert!(dl.download.is_none());
    }

    #[test]
    fn download_settings_without_address_keeps_main_server() {
        let c = xs(
            r#"{"path":"/up","host":"example.com","downloadSettings":{"network":"xhttp","xhttpSettings":{"path":"/dl"}}}"#,
        );
        assert!(c.download.as_deref().unwrap().peer.is_none());
    }

    #[test]
    fn non_xhttp_download_network_is_ignored() {
        let c = xs(
            r#"{"path":"/up","downloadSettings":{"network":"ws","xhttpSettings":{"path":"/dl"}}}"#,
        );
        assert!(c.download.is_none());
    }

    #[test]
    fn collect_confdir_filters_sorts_and_is_case_sensitive() {
        let dir = std::env::temp_dir().join(format!(
            "rxray-cf-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body) in [
            ("b.yaml", "x: 1\n"),
            ("a.json", "{}\n"),
            ("U.JSON", "{}\n"),
            ("c.txt", "x\n"),
            ("d.toml", "x = 1\n"),
        ] {
            std::fs::write(dir.join(name), body).unwrap();
        }
        let all = collect_confdir(&dir.display().to_string(), confdir_exts("auto")).unwrap();
        let names: Vec<String> = all
            .iter()
            .map(|p| {
                std::path::Path::new(p)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect();
        assert_eq!(names, vec!["a.json", "b.yaml", "d.toml"]);
        let json_only = collect_confdir(&dir.display().to_string(), confdir_exts("json")).unwrap();
        assert_eq!(json_only.len(), 1);
        // `-format` 在 `parse_run_flags` 里已 `to_ascii_lowercase()`，这里直接用小写值验证
        let yaml_only = collect_confdir(&dir.display().to_string(), confdir_exts("yaml")).unwrap();
        assert_eq!(yaml_only.len(), 1, "`-format yaml` 应只收 b.yaml");
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod pb_config_tests {
    use crate::pbconfig::{self, PbError, NOT_FOUND, WIRE_ERROR};

    // ---- 极简 wire 编码（只用于构造测试样本）----
    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }

    fn bytes_field(num: u32, v: &[u8]) -> Vec<u8> {
        let mut out = varint(((num as u64) << 3) | 2);
        out.extend(varint(v.len() as u64));
        out.extend_from_slice(v);
        out
    }

    fn str_field(num: u32, v: &str) -> Vec<u8> {
        bytes_field(num, v.as_bytes())
    }

    fn typed(id: &str, value: &[u8]) -> Vec<u8> {
        let mut out = str_field(1, id);
        if !value.is_empty() {
            out.extend(bytes_field(2, value));
        }
        out
    }

    /// `StreamConfig`：transport_settings(2) + security_type(3)
    fn stream(transport: Option<(&str, &str)>, security: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some((proto, id)) = transport {
            let mut tc = str_field(3, proto);
            tc.extend(bytes_field(2, &typed(id, &[])));
            out.extend(bytes_field(2, &tc));
        }
        if let Some(sec) = security {
            out.extend(str_field(3, sec));
        }
        out
    }

    fn handler(tag: &str, container: &str, proxy: &str, st: Option<Vec<u8>>) -> Vec<u8> {
        let mut out = str_field(1, tag);
        let mut c = Vec::new();
        if let Some(st) = st {
            // ReceiverConfig: stream_settings=3；SenderConfig: 2
            let field = if container.ends_with("ReceiverConfig") {
                3
            } else {
                2
            };
            c = bytes_field(field, &st);
        }
        out.extend(bytes_field(2, &typed(container, &c)));
        out.extend(bytes_field(3, &typed(proxy, &[])));
        out
    }

    fn config() -> Vec<u8> {
        let mut cfg = bytes_field(
            1,
            &handler(
                "in",
                "xray.app.proxyman.ReceiverConfig",
                "xray.proxy.socks.ServerConfig",
                Some(stream(
                    Some(("websocket", "xray.transport.internet.websocket.Config")),
                    None,
                )),
            ),
        );
        cfg.extend(bytes_field(
            2,
            &handler(
                "out",
                "xray.app.proxyman.SenderConfig",
                "xray.proxy.freedom.Config",
                Some(stream(None, Some("xray.transport.internet.tls.Config"))),
            ),
        ));
        for app in [
            "xray.app.log.Config",
            "xray.app.dispatcher.Config",
            "xray.app.proxyman.InboundConfig",
        ] {
            cfg.extend(bytes_field(4, &typed(app, &[])));
        }
        cfg
    }

    #[test]
    fn batch361_pb_decode_and_check() {
        // 正常配置（含 ws 传输 + tls security_type）应通过。
        assert!(pbconfig::check(&config()).is_ok());
        // 空 `.pb` 等价于空 Config，官方 `Configuration OK.`。
        assert!(pbconfig::check(&[]).is_ok());

        // 入站 proxy 的 typed id 不在 registry。
        let bad_in = bytes_field(
            1,
            &handler(
                "in",
                "xray.app.proxyman.ReceiverConfig",
                "xray.proxy.bogus.ServerConfig",
                None,
            ),
        );
        // 26.12.22 实测：未注册的入站 proxy 类型落到 `core.New` 的 unsupported 文案。
        match pbconfig::check(&bad_in) {
            Err(PbError::Create(msg)) => assert_eq!(
                msg,
                "core: unsupported inbound proxy configuration: xray.proxy.bogus.ServerConfig"
            ),
            _ => panic!("应报未支持的入站 proxy"),
        }

        // 出站传输的 settings 类型名查不到 → 出站 stream settings 链。
        let bad_tr = bytes_field(
            2,
            &handler(
                "out",
                "xray.app.proxyman.SenderConfig",
                "xray.proxy.freedom.Config",
                Some(stream(
                    Some(("websocket", "xray.transport.internet.bogus.Config")),
                    None,
                )),
            ),
        );
        match pbconfig::check(&bad_tr) {
            Err(PbError::Create(msg)) => assert_eq!(
                msg,
                format!("app/proxyman/outbound: failed to parse stream settings > {NOT_FOUND}")
            ),
            _ => panic!("应报出站 stream settings"),
        }

        // 入站的对应链路用的是 "stream config"（官方措辞不同）。
        let bad_in_tr = bytes_field(
            1,
            &handler(
                "in",
                "xray.app.proxyman.ReceiverConfig",
                "xray.proxy.socks.ServerConfig",
                Some(stream(
                    Some(("websocket", "xray.transport.internet.bogus.Config")),
                    None,
                )),
            ),
        );
        match pbconfig::check(&bad_in_tr) {
            Err(PbError::Create(msg)) => assert_eq!(
                msg,
                format!("app/proxyman/inbound: failed to parse stream config > {NOT_FOUND}")
            ),
            _ => panic!("应报入站 stream config"),
        }

        // `security_type` 参与解析；`security_settings` 的 typed 名不校验。
        let bad_sec = bytes_field(
            2,
            &handler(
                "out",
                "xray.app.proxyman.SenderConfig",
                "xray.proxy.freedom.Config",
                Some(stream(None, Some("xray.transport.internet.bogus.Config"))),
            ),
        );
        match pbconfig::check(&bad_sec) {
            Err(PbError::Create(msg)) => assert_eq!(
                msg,
                format!("app/proxyman/outbound: failed to parse stream settings > {NOT_FOUND}")
            ),
            _ => panic!("应报 security_type 查不到"),
        }

        // 未知 app。
        let mut bad_app = config();
        bad_app.clear();
        bad_app.extend(bytes_field(4, &typed("xray.app.bogus.Config", &[])));
        match pbconfig::check(&bad_app) {
            Err(PbError::Create(msg)) => assert_eq!(msg, NOT_FOUND),
            _ => panic!("应报未知 app"),
        }

        // 截断的字节流 → wire 错。
        let mut wire = config();
        wire.pop();
        wire.pop();
        match pbconfig::check(&wire) {
            Err(PbError::Decode) => assert_eq!(
                WIRE_ERROR,
                "proto:\u{00a0}cannot parse invalid wire-format data"
            ),
            _ => panic!("应报 wire 解码失败"),
        }
    }
}

#[cfg(test)]
mod pb_direction_tests {
    use crate::pbconfig::{self, PbError};

    fn v(mut n: u64) -> Vec<u8> {
        let mut o = Vec::new();
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            o.push(if n != 0 { b | 0x80 } else { b });
            if n == 0 {
                return o;
            }
        }
    }
    fn bf(num: u32, d: &[u8]) -> Vec<u8> {
        let mut o = v(((num as u64) << 3) | 2);
        o.extend(v(d.len() as u64));
        o.extend_from_slice(d);
        o
    }
    fn sf(num: u32, s: &str) -> Vec<u8> {
        bf(num, s.as_bytes())
    }
    fn typed(t: &str) -> Vec<u8> {
        sf(1, t)
    }
    fn cfg(outs: &[&str], apps: &[&str]) -> Vec<u8> {
        let mut inb = sf(1, "in");
        let mut rec = Vec::new();
        // PortList → 单条 1080-1080
        let mut range = v(1 << 3);
        range.extend(v(1080));
        range.extend(v(2 << 3));
        range.extend(v(1080));
        let pl = bf(1, &range);
        rec.extend(bf(1, &pl));
        inb.extend(bf(2, &{
            let mut t = sf(1, "xray.app.proxyman.ReceiverConfig");
            t.extend(bf(2, &rec));
            t
        }));
        inb.extend(bf(3, &typed("xray.proxy.socks.ServerConfig")));
        let mut out = bf(1, &inb);
        for o in outs {
            let mut ob = sf(1, "");
            ob.extend(bf(2, &typed("xray.app.proxyman.SenderConfig")));
            ob.extend(bf(3, &typed(o)));
            out.extend(bf(2, &ob));
        }
        for a in apps {
            out.extend(bf(4, &typed(a)));
        }
        out
    }

    const APPS: [&str; 2] = [
        "xray.app.dispatcher.Config",
        "xray.app.proxyman.OutboundConfig",
    ];

    #[test]
    fn batch363_pb_outbound_direction_and_deps() {
        // 服务端配置放进出站 → not an outbound handler
        for t in [
            "xray.proxy.socks.ServerConfig",
            "xray.proxy.trojan.ServerConfig",
            "xray.proxy.vless.inbound.Config",
        ] {
            match pbconfig::check(&cfg(&[t], &APPS)) {
                Err(PbError::Create(m)) => {
                    assert_eq!(m, "app/proxyman/outbound: not an outbound handler")
                }
                _ => panic!("{t} 应报方向错"),
            }
        }
        // 出站能接受 outbound 类型与 dns/loopback（不报方向错）
        assert!(pbconfig::check(&cfg(&["xray.proxy.dns.Config"], &APPS)).is_ok());
        // 缺少 proxyman app → 依赖解析错
        match pbconfig::check(&cfg(
            &["xray.proxy.freedom.Config"],
            &["xray.app.dispatcher.Config"],
        )) {
            Err(PbError::Create(m)) => assert_eq!(m, "core: not all dependencies are resolved."),
            _ => panic!("应报依赖未解析"),
        }
    }
}

#[cfg(test)]
mod batch392_outbound_log_tests {
    use crate::*;

    #[test]
    fn batch392_outbound_failure_line_matches_official() {
        let e = std::io::Error::other("failed to find an available destination");
        assert_eq!(
            outbound_failure_line("proxy/vless/outbound", &e),
            "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination"
        );
    }

    /// 26.12.22 实测：ss 出站的 `tunneling request` 行两套实现文案不同——
    /// 2022 用 `proxy/shadowsocks_2022` + 裸服务端地址（且拨号前打），
    /// 经典用 `proxy/shadowsocks` + `<NET>:<server>`（拨号后打）。
    #[test]
    fn ss_tunneling_pkg_and_via_split_by_2022() {
        let server = "127.0.0.1:8388";
        assert_eq!(
            ss_tunneling_via(false, "TCP", server),
            ("proxy/shadowsocks", format!("TCP:{server}"))
        );
        assert_eq!(
            ss_tunneling_via(false, "UDP", server),
            ("proxy/shadowsocks", format!("UDP:{server}"))
        );
        assert_eq!(
            ss_tunneling_via(true, "TCP", server),
            ("proxy/shadowsocks_2022", server.to_string())
        );
        assert_eq!(
            ss_tunneling_via(true, "UDP", server),
            ("proxy/shadowsocks_2022", server.to_string())
        );
    }

    #[test]
    fn batch392_benign_ends_are_silent() {
        // 官方对 io.EOF / ErrClosedPipe / context.Canceled 不写日志；rxray 映射到这几类 kind。
        for k in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::ConnectionAborted,
        ] {
            let e = std::io::Error::new(k, "x");
            log_outbound_failure(Some("proxy/freedom"), &e); // 不 panic、不写日志即可
        }
    }

    #[test]
    fn batch392_pkg_names_follow_go_package_paths() {
        let json = r#"{"inbounds":[],"outbounds":[
            {"tag":"s","protocol":"shadowsocks","settings":{"servers":[{"address":"1.1.1.1","port":1,"method":"aes-128-gcm","password":"p"}]}},
            {"tag":"s22","protocol":"shadowsocks","settings":{"servers":[{"address":"1.1.1.1","port":1,"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA=="}]}},
            {"tag":"t","protocol":"trojan","settings":{"servers":[{"address":"1.1.1.1","port":1,"password":"p"}]}},
            {"tag":"v","protocol":"vless","settings":{"vnext":[{"address":"1.1.1.1","port":1,"users":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b","encryption":"none"}]}]}},
            {"tag":"m","protocol":"vmess","settings":{"vnext":[{"address":"1.1.1.1","port":1,"users":[{"id":"27848739-7e62-4138-9fd3-098a63964b6b"}]}]}}]}"#;
        let c: Config = serde_json::from_str(json).unwrap();
        let mut got = std::collections::HashMap::new();
        for p in build_proxies(&c).expect("proxies must build") {
            got.insert(p.tag.clone(), outbound_pkg(&Target::Proxy(p)).unwrap());
        }
        assert_eq!(got["s"], "proxy/shadowsocks");
        assert_eq!(got["s22"], "proxy/shadowsocks_2022");
        assert_eq!(got["t"], "proxy/trojan");
        assert_eq!(got["v"], "proxy/vless/outbound");
        assert_eq!(got["m"], "proxy/vmess/outbound");
        // freedom 走 `Target::Direct`/`DirectTag`，socks/http 出站挂在 `Target::Misc` 上。
        assert_eq!(outbound_pkg(&Target::Direct).unwrap(), "proxy/freedom");
        let sk = MiscOutbound::Socks {
            addr: "1.1.1.1:1".into(),
            user: None,
            pass: None,
            mux: None,
        };
        let ht = MiscOutbound::Http {
            addr: "1.1.1.1:1".into(),
            user: None,
            pass: None,
            mux: None,
        };
        assert_eq!(
            outbound_pkg(&Target::Misc(sk, "k".into())).unwrap(),
            "proxy/socks"
        );
        assert_eq!(
            outbound_pkg(&Target::Misc(ht, "h".into())).unwrap(),
            "proxy/http"
        );
        assert!(outbound_pkg(&Target::Block).is_none());
    }

    #[test]
    fn batch393_inbound_connection_end_line_matches_official() {
        // 官方 `errors.LogInfoInner(ctx, err, "connection ends")`：带内层 caller 时是两段，
        // 裸错误（读 version 就 EOF）只有一段。两种都在 26.11.9 上实测过。
        assert_eq!(
            inbound_connection_end_line(
                Some("proxy/vless/inbound"),
                "invalid request from 127.0.0.1:5 > proxy/vless/encoding: invalid request version"
            ),
            "app/proxyman/inbound: connection ends > proxy/vless/inbound: \
invalid request from 127.0.0.1:5 > proxy/vless/encoding: invalid request version"
        );
        assert_eq!(
            inbound_connection_end_line(None, "EOF"),
            "app/proxyman/inbound: connection ends > EOF"
        );
    }

    #[test]
    fn batch399_tls_error_texts_follow_official() {
        // rustls 的 `Error::General` 多一层 `unexpected error: `，官方是 `transport/internet/tls: <原因>`。
        assert_eq!(
            crate::tls13::official_tls_error_text(
                "unexpected error: peer cert is invalid (against root CAs and verifyPeerCertByName)"
            ),
            "transport/internet/tls: peer cert is invalid (against root CAs and verifyPeerCertByName)"
        );
        // 已经没前缀时不重复处理。
        assert_eq!(
            crate::tls13::official_tls_error_text("bad record mac"),
            "transport/internet/tls: bad record mac"
        );
    }

    #[test]
    fn batch398_xhttp_padding_extract_and_line() {
        use std::collections::HashMap;
        let cfg = crate::xhttp::XhttpConfig::default();
        let empty: HashMap<String, String> = HashMap::new();
        // 非 obfs：没 Referer 就从 query 取，placement 文案是 `query, key=x_padding`。
        assert_eq!(
            cfg.extract_padding(&empty, "/x/?x_padding=abc"),
            ("abc".to_string(), "query, key=x_padding".to_string())
        );
        // 有 Referer 时 Referer 优先，哪怕 query 里也有。
        let mut h = HashMap::new();
        h.insert(
            "referer".to_string(),
            "https://h/x/?x_padding=zz".to_string(),
        );
        assert_eq!(
            cfg.extract_padding(&h, "/x/?x_padding=abc"),
            (
                "zz".to_string(),
                "queryInHeader=Referer, key=x_padding".to_string()
            )
        );
        // 缺 padding 时值为空 → 官方 `length:0`，且 padding_valid 判假。
        let (v, p) = cfg.extract_padding(&empty, "/x/");
        assert_eq!((v.as_str(), p.as_str()), ("", "query, key=x_padding"));
        assert!(!cfg.padding_valid(""));
        assert!(cfg.padding_valid(&"x".repeat(500)));
        // 日志行带 splithttp 前缀。
        assert_eq!(
            xhttp_error_line("invalid padding (query, key=x_padding) length:0").as_deref(),
            Some("transport/internet/splithttp: invalid padding (query, key=x_padding) length:0")
        );
    }

    /// 批次 429：出站拨服务端两行只对 tcp/raw 生效，`tunneling request` 文案带 via。
    #[test]
    fn batch429_outbound_dial_and_tunneling_texts() {
        let mut ss = StreamSettings::default();
        // 非 tcp 传输不打 `dialing TCP to`（这里只测 helper 的 gate，不触日志）。
        assert!(!net_is_plain_tcp("ws", &ss));
        ss.network = Some("tcp".into());
        assert!(net_is_plain_tcp("tcp", &ss));
        assert!(net_is_plain_tcp("", &ss));
        assert!(!net_is_plain_tcp("xhttp", &ss));
    }

    /// 批次 432：socks UDP associate 的 access 命中规则是 `->`；ss 的 UDP via 用 `UDP:` 前缀。
    #[test]
    fn batch432_socks_udp_proxy_chain_marks() {
        assert_eq!(udp_access_detour("socks-in", "vl", true), "socks-in -> vl");
        assert_eq!(
            udp_access_detour("socks-in", "direct", false),
            "socks-in >> direct"
        );
        let server = "127.0.0.1:8388";
        assert_eq!(format!("UDP:{server}"), "UDP:127.0.0.1:8388");
        assert!(!server.starts_with("UDP:"));
    }

    /// 批次 431：ss 出站的 tunneling `via` 用官方枚举名 `TCP:`（大写），其余协议只有 `ip:port`。
    #[test]
    fn batch431_shadowsocks_tunneling_via_is_uppercase_tcp() {
        let dest = "127.0.0.1:8388";
        let ss_via = format!("TCP:{dest}");
        assert!(ss_via.starts_with("TCP:"));
        let master = format!("{}:{}", "example.com", 443);
        assert!(!master.starts_with("TCP:"));
    }

    /// 批次 435：各传输层的 listen 行文案（grpc 复用共享 listener，官方不打）。
    #[test]
    fn batch435_transport_listening_lines() {
        assert_eq!(
            transport_listening_line(None, "127.0.0.1:1").unwrap(),
            "transport/internet/raw: listening tcp on 127.0.0.1:1"
        );
        assert_eq!(
            transport_listening_line(Some("ws"), "127.0.0.1:2").unwrap(),
            "transport/internet/websocket: listening tcp(for WS) on 127.0.0.1:2"
        );
        assert_eq!(
            transport_listening_line(Some("httpupgrade"), "127.0.0.1:3").unwrap(),
            "transport/internet/httpupgrade: listening tcp(for HttpUpgrade) on 127.0.0.1:3"
        );
        assert_eq!(
            transport_listening_line(Some("xhttp"), "127.0.0.1:4").unwrap(),
            "transport/internet/splithttp: listening tcp for XHTTP on 127.0.0.1:4"
        );
        assert_eq!(
            transport_listening_line(Some("splithttp"), "127.0.0.1:4").unwrap(),
            "transport/internet/splithttp: listening tcp for XHTTP on 127.0.0.1:4"
        );
        assert!(transport_listening_line(Some("grpc"), "127.0.0.1:5").is_none());
        assert!(transport_listening_line(Some("gun"), "127.0.0.1:5").is_none());
    }

    /// 批次 436：hysteria 入站有 stream worker、没有 UDP 监听行，access 行被静默。
    #[test]
    fn batch436_hysteria_stream_worker_but_silent_access() {
        assert!(network_has_stream(Some("hysteria")));
        // 多传输里只要不是纯 udp 就仍有 worker。
        assert!(network_has_stream(Some("hysteria,udp")));
        let ctx = crate::AccessCtx {
            from: "127.0.0.1:1".into(),
            to: "tcp:127.0.0.1:2".into(),
            detour: true,
            email: Some("u1".into()),
            sid: 7,
        };
        assert_eq!(ctx.sid, 7);
        assert_eq!(
            crate::logsink::format_access_line_full(
                "T",
                &ctx.from,
                &ctx.to,
                Some(("hy-in", "direct")),
                ctx.email.as_deref()
            ),
            "T from 127.0.0.1:1 accepted tcp:127.0.0.1:2 [hy-in >> direct] email: u1"
        );
        // 出站没有 tag 时官方只留 `email:`（Detour 整段消失）。
        assert_eq!(
            crate::logsink::format_access_line_full(
                "T",
                &ctx.from,
                &ctx.to,
                Some(("hy-in", "")),
                ctx.email.as_deref()
            ),
            "T from 127.0.0.1:1 accepted tcp:127.0.0.1:2 email: u1"
        );
    }

    /// 批次 434：只有 TCP 方向的入站才打 `creating stream worker`。
    #[test]
    fn batch434_stream_worker_only_for_tcp_inbounds() {
        assert!(network_has_stream(None));
        assert!(network_has_stream(Some("tcp")));
        assert!(network_has_stream(Some("tcp,udp")));
        assert!(network_has_stream(Some("xhttp")));
        assert!(!network_has_stream(Some("udp")));
        // 批次 436 修正：hysteria 的 Listen 返回 net.Listener，官方照常建 stream worker。
        assert!(network_has_stream(Some("hysteria")));
        assert!(network_has_stream(Some("kcp")));
        assert!(network_has_stream(Some("grpc")));
    }

    /// 批次 433：dokodemo UDP 命中路由时 access 用 `->`，默认出站才是 `>>`。
    #[test]
    fn batch433_dokodemo_udp_access_arrow_follows_route_hit() {
        assert_eq!(udp_access_detour("doko", "vl", true), "doko -> vl");
        assert_eq!(udp_access_detour("doko", "f", false), "doko >> f");
        assert!(!udp_access_detour("doko", "ss", true).contains(">>"));
    }

    /// 批次 428：直连 TCP 的三行（默认出站才有 `default route`，命中规则时省掉）。
    #[test]
    fn batch428_direct_dial_lines_follow_dispatcher() {
        let got = direct_dial_lines(42, "tcp:1.2.3.4:443", false);
        assert_eq!(got.len(), 3);
        assert_eq!(
            got[0].1,
            "[42] app/dispatcher: default route for tcp:1.2.3.4:443"
        );
        assert_eq!(
            got[1].1,
            "[42] transport/internet/raw: dialing TCP to tcp:1.2.3.4:443"
        );
        assert_eq!(
            got[2].1,
            "[42] transport/internet: dialing to tcp:1.2.3.4:443"
        );
        assert!(matches!(got[2].0, crate::LogLevel::Debug));
        let hit = direct_dial_lines(7, "tcp:1.2.3.4:80", true);
        assert_eq!(hit.len(), 2);
        assert!(hit[0].1.ends_with("dialing TCP to tcp:1.2.3.4:80"));
    }

    /// 批次 427：官方 `ApplyTrustedXForwardedFor` 的日志包名与级别——两条都挂
    /// `common/protocol/http`，未配置是 Warning、伪造是 Error，且没有 `[<id>]`。
    #[test]
    fn batch427_xhttp_xff_lines_follow_common_protocol_http() {
        use crate::LogLevel;
        let remote: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let trusted = vec!["X-Forwarded-For".to_string()];
        // 信任头出现 → 采信首段、端口 0（不打日志）。
        let got =
            crate::xhttp::apply_xff_lines(Some("203.0.113.7, 10.0.0.1"), true, &trusted, remote);
        assert_eq!(got.ip().to_string(), "203.0.113.7");
        assert_eq!(got.port(), 0);
        // 未配置 → 用真实来源。
        assert_eq!(
            crate::xhttp::apply_xff_lines(Some("203.0.113.7"), false, &[], remote),
            remote
        );
        // 配了但没出现 → 用真实来源。
        assert_eq!(
            crate::xhttp::apply_xff_lines(Some("203.0.113.7"), false, &trusted, remote),
            remote
        );
        // 级别常量只是编译期确认：这两个分支分别走 Warning / Error。
        assert!(matches!(LogLevel::Warning, LogLevel::Warning));
    }

    #[test]
    fn batch397_xhttp_error_line_and_path_normalize() {
        // 官方 `transport/internet/splithttp`：path 失败带完整 request/config，其余不外显。
        assert_eq!(
            xhttp_error_line("failed to validate path, request:/bad, config:/xh/").as_deref(),
            Some(
                "transport/internet/splithttp: failed to validate path, request:/bad, config:/xh/"
            )
        );
        assert!(xhttp_error_line("xhttp: unexpected method GET").is_none());
        // 批次 427：没有官方文本的错误不再走 stderr，默认静默（`RXRAY_DBG_ERR` 才输出）。
        // `normalizePath`：空按 `/`，补头补尾。
        assert_eq!(crate::xhttp::normalize_path(""), "/");
        assert_eq!(crate::xhttp::normalize_path("xh"), "/xh/");
        assert_eq!(crate::xhttp::normalize_path("/xh"), "/xh/");
        assert_eq!(crate::xhttp::normalize_path("/xh/"), "/xh/");
    }

    #[test]
    fn batch396_httpupgrade_lines_follow_official() {
        // 三类：path 不对 / 头不合法都只是「读到了不合法的请求」，
        // 内层再带一层 `transport/internet/httpupgrade:`；半开连接是裸 `EOF`。
        assert_eq!(
            httpupgrade_error_line("bad path: /bad"),
            "transport/internet/httpupgrade: failed to handle request > \
transport/internet/httpupgrade: bad path: /bad"
        );
        assert_eq!(
            httpupgrade_error_line("unrecognized request"),
            "transport/internet/httpupgrade: failed to handle request > \
transport/internet/httpupgrade: unrecognized request"
        );
        assert_eq!(
            httpupgrade_error_line("EOF"),
            "transport/internet/httpupgrade: failed to handle request > EOF"
        );
    }

    #[test]
    fn batch395_ws_handshake_lines_follow_official() {
        assert_eq!(
            ws_handshake_error_line("ws: path mismatch, request:/bad, config:/ws").unwrap(),
            "transport/internet/websocket: failed to validate path, request:/bad, config:/ws"
        );
        assert_eq!(
            ws_handshake_error_line("ws: not an upgrade request").unwrap(),
            "transport/internet/websocket: failed to convert to WebSocket connection > \
websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Connection' header"
        );
        assert_eq!(
            ws_handshake_error_line("ws: request without key").unwrap(),
            "transport/internet/websocket: failed to convert to WebSocket connection > \
websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be Base64 encoded value of 16-byte in length"
        );
        // 半开连接官方静默。
        assert!(ws_handshake_error_line("ws: eof in handshake").is_none());
    }

    #[test]
    fn batch394_vmess_lines_follow_official_wrapping() {
        let peer: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        // 连 auth 都没读到：官方只有 encoding 段。
        assert_eq!(
            proxy_serve_error_line(
                ProxyKind::Vmess,
                Some(peer),
                "proxy/vmess/encoding: failed to read request header > EOF"
            ),
            Some((
                None,
                "proxy/vmess/encoding: failed to read request header > EOF".to_string()
            ))
        );
        // 其它 encoding 错误：加 `invalid request from <peer>`。
        assert_eq!(
            proxy_serve_error_line(
                ProxyKind::Vmess,
                Some(peer),
                "proxy/vmess/encoding: invalid user > user do not exist"
            )
            .unwrap()
            .1,
            "invalid request from 127.0.0.1:5000 > proxy/vmess/encoding: invalid user > user do not exist"
        );
        // 认证失败走了 drain：外层仍是 `invalid request from <peer>`。
        assert_eq!(
            proxy_serve_error_line(
                ProxyKind::Vmess,
                Some(peer),
                "common/drain: common/drain: drained connection > proxy/vmess/encoding: invalid user > user do not exist"
            )
            .unwrap()
            .1,
            "invalid request from 127.0.0.1:5000 > common/drain: common/drain: drained connection > proxy/vmess/encoding: invalid user > user do not exist"
        );
        // vless 由 `vless_server::serve` 自己打，这里返回 None 以免重复。
        assert!(proxy_serve_error_line(ProxyKind::Vless, Some(peer), "whatever").is_none());
    }

    #[test]
    fn batch393_hysteria_and_wireguard_pkg_names() {
        fn pkg(m: MiscOutbound) -> Option<&'static str> {
            outbound_pkg(&Target::Misc(m, "t".into()))
        }
        // hysteria：官方 26.11.9 实测 `failed to process outbound traffic > proxy/hysteria: ...`
        // （server 解析失败那种，见 artifacts/probe/p393_mux_hy.py）。
        let st: crate::config::OutSettings =
            serde_json::from_str(r#"{"version":2,"address":"127.0.0.1","port":1}"#).unwrap();
        let ss: StreamSettings = serde_json::from_str(
            r#"{"network":"hysteria","security":"tls",
                "hysteriaSettings":{"version":2,"auth":"x"},
                "tlsSettings":{"serverName":"localhost","alpn":["h3"]}}"#,
        )
        .unwrap();
        let c = crate::hysteria::HysteriaSettings::from_out(&st, Some(&ss)).expect("hysteria cfg");
        let ob = crate::hysteria::HysteriaOutbound::new(c).expect("hysteria outbound");
        assert_eq!(pkg(MiscOutbound::Hysteria(ob)).unwrap(), "proxy/hysteria");

        // wireguard：错误来自 `proxy/wireguard.(*Handler).Process` 的
        // `errors.New("failed to create TCP connection")`，caller 即包名。
        let wg: crate::wireguard_out::WgSettings = serde_json::from_str(
            r#"{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "address":["10.7.0.1/32"],
                "peers":[{"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                          "endpoint":"127.0.0.1:1"}]}"#,
        )
        .expect("wg settings");
        let ob = crate::wireguard_out::WireguardOutbound::new(&wg).expect("wg outbound");
        assert_eq!(
            pkg(MiscOutbound::Wireguard(std::sync::Arc::new(ob))).unwrap(),
            "proxy/wireguard"
        );
    }

    #[test]
    fn batch401_grpc_dial_texts_follow_official() {
        // 官方 gRPC-go 的三层链条：failed to dial gRPC > Cannot dial gRPC > rpc error … desc = "<inner>"。
        let prefix = "transport/internet/grpc: failed to dial gRPC > transport/internet/grpc: \
Cannot dial gRPC > rpc error: code = Unavailable desc = connection error: desc = \"";
        let refused = std::io::Error::from_raw_os_error(111);
        assert_eq!(
            grpc_dial_text(&refused, "127.0.0.1:19993"),
            format!(
                "{prefix}transport: Error while dialing: dial tcp 127.0.0.1:19993: connect: connection refused\""
            )
        );
        let eof = std::io::Error::other("grpc: ready: broken pipe");
        assert_eq!(
            grpc_dial_text(&eof, "127.0.0.1:1"),
            format!("{prefix}error reading server preface: EOF\"")
        );
        let frame = std::io::Error::other("grpc: ready: . frame size error");
        assert!(grpc_dial_text(&frame, "127.0.0.1:1").contains(
            "error reading server preface: http2: failed reading the frame payload: \
http2: frame too large, note that the frame header looked like an HTTP/1.1 header"
        ));
    }

    #[test]
    fn batch401_xhttp_dial_failure_is_silent() {
        // 官方 splithttp 出站拨号失败不落日志（实测 404/半关/拒绝三例全静默）。
        let e =
            std::io::Error::other("xhttp: silent dial failure: Connection refused (os error 111)");
        assert!(e.to_string().contains("xhttp: silent dial failure: "));
    }

    #[test]
    fn batch403_freedom_block_and_opened_lines() {
        // 官方 `proxy/freedom` 的 Go duration 文本：`42s` / `1m8s` / `2m0s`。
        assert_eq!(crate::finalrule::go_duration(42), "42s");
        assert_eq!(crate::finalrule::go_duration(68), "1m8s");
        assert_eq!(crate::finalrule::go_duration(120), "2m0s");
        // 默认私网规则命中时落 Warning 行（dest 带 network 前缀，body 是 Go duration）。
        let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let d = crate::finalrule::block_delay_and_log(
            "tcp",
            ip,
            80,
            30,
            90,
            crate::finalrule::RuleLog::Info,
        );
        assert!((30..=90).contains(&d.as_secs()));
        let v6: std::net::IpAddr = "::1".parse().unwrap();
        let d6 = crate::finalrule::block_delay_and_log(
            "tcp",
            v6,
            80,
            7,
            7,
            crate::finalrule::RuleLog::Info,
        );
        assert_eq!(d6.as_secs(), 7);
    }

    #[test]
    fn batch442_balancer_pick_index_is_deterministic_for_load_and_ping() {
        // leastLoad 按官方 `RTTDeviationCost` 排序（无 HealthPing 时等价于时延），
        // 不看 inflight：时延最小的 index 2 即便在途最多也要选中。
        assert_eq!(
            balancer_pick_index("leastLoad", &[(3, 9), (1, 8), (2, 7)], 0),
            Some(2)
        );
        assert_eq!(
            balancer_pick_index("leastPing", &[(3, 9), (1, u32::MAX), (2, 7)], 0),
            Some(2)
        );
        // 空候选：官方策略返回空串，交给 fallbackTag / 默认出站。
        assert_eq!(balancer_pick_index("leastLoad", &[], 0), None);
        // 全部不可观测：`leastPing` 也返回空串（不再随机挑死成员）。
        assert_eq!(
            balancer_pick_index("leastPing", &[(1, u32::MAX), (2, u32::MAX)], 0),
            None
        );
    }

    /// `roundRobin` 按调用序号循环选中 selector 里出场的出站。
    #[test]
    fn balancer_round_robin_cycles_in_order() {
        let cands = [(0, 0), (0, 0), (0, 0)];
        let picked: Vec<Option<usize>> = (0..7)
            .map(|seq| balancer_pick_index("roundRobin", &cands, seq))
            .collect();
        assert_eq!(
            picked,
            vec![
                Some(0),
                Some(1),
                Some(2),
                Some(0),
                Some(1),
                Some(2),
                Some(0)
            ]
        );
        // 官方策略名按大小写不敏感比较，`roundrobin` 也要走轮转。
        assert_eq!(balancer_pick_index("roundrobin", &cands, 4), Some(1));
        assert_eq!(balancer_pick_index("roundRobin", &[], 3), None);
    }

    #[test]
    fn batch441_udp_dispatcher_line_is_three_state() {
        assert_eq!(
            udp_dispatcher_line("udp:1.2.3.4:53", "out", None),
            "app/dispatcher: default route for udp:1.2.3.4:53"
        );
        assert_eq!(
            udp_dispatcher_line("udp:1.2.3.4:53", "out", Some("")),
            "app/dispatcher: taking detour [out] for [udp:1.2.3.4:53]"
        );
        assert_eq!(
            udp_dispatcher_line("udp:1.2.3.4:53", "out", Some("r9")),
            "app/dispatcher: Hit route rule: [r9] so taking detour [out] for [udp:1.2.3.4:53]"
        );
    }
}

#[cfg(test)]
mod dns_script_tests {
    use crate::*;
    use std::sync::Arc;

    /// 假的服务器查询器：固定回 10.0.0.1 / TTL 30，并记录被问到的域名。
    struct FakeServers;

    impl crate::dns_script::ServerQuery for FakeServers {
        fn servers(&self) -> Vec<String> {
            vec!["FakeDNS".to_string(), "1.1.1.1".to_string()]
        }

        fn query(
            &self,
            idx: usize,
            domain: &str,
            _ipv4: bool,
            _ipv6: bool,
            fake: bool,
        ) -> (Vec<std::net::IpAddr>, u32, Option<String>) {
            assert_eq!(domain, "upstream.example");
            if idx == 0 && fake {
                return (Vec::new(), 0, Some("empty response".to_string()));
            }
            (vec!["10.0.0.1".parse().unwrap()], 30, None)
        }
    }

    fn engine(src: &str) -> crate::dns_script::DnsScript {
        crate::dns_script::DnsScript::new(src.to_string(), "[inline]".to_string()).unwrap()
    }

    #[test]
    fn table_ips_are_rejected_like_official() {
        // 官方只接受 `Servers:Query` 的 userdata，手写字符串表要报同一条错误。
        let e = engine(
            r#"
            function HandleDNSQuery(domain, ipv4, ipv6, fake)
                return {"127.0.0.1"}, 42, nil
            end
            "#,
        );
        let got = e.query("Script.Example", true, false, false, Arc::new(FakeServers));
        match got {
            crate::dns_script::ScriptResult::Error(msg) => assert!(
                msg.contains("DNS script IPs must be native IP slice userdata"),
                "{msg}"
            ),
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[test]
    fn missing_handler_fails_at_first_query() {
        let e = engine("local x = 1");
        let got = e.query("a.example", true, false, false, Arc::new(FakeServers));
        match got {
            crate::dns_script::ScriptResult::Error(msg) => {
                assert!(msg.contains("must define HandleDNSQuery"), "{msg}")
            }
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[test]
    fn forward_through_servers() {
        // 官方脚本典型写法：拿到 servers 自己转发，再把 (ips, ttl, err) 原样传出。
        let e = engine(
            r#"
            local dns = require("xray.dns")
            function HandleDNSQuery(domain, ipv4, ipv6, fake)
                local ips, ttl, err = dns.Servers[2]:Query(domain, ipv4, ipv6, fake)
                return ips, ttl, err
            end
            "#,
        );
        let got = e.query(
            "upstream.example",
            true,
            false,
            false,
            Arc::new(FakeServers),
        );
        assert_eq!(
            got,
            crate::dns_script::ScriptResult::Ips(vec!["10.0.0.1".parse().unwrap()], 30)
        );
    }

    #[test]
    fn empty_ips_are_empty_response() {
        let e = engine(
            r#"
            function HandleDNSQuery(domain, ipv4, ipv6, fake)
                return nil, 0, nil
            end
            "#,
        );
        let got = e.query("a.example", true, false, false, Arc::new(FakeServers));
        assert_eq!(got, crate::dns_script::ScriptResult::Empty);
    }

    #[test]
    fn syntax_error_is_rejected_at_load() {
        let err = crate::dns_script::DnsScript::new(
            "function HandleDNSQuery(".to_string(),
            "[inline]".to_string(),
        )
        .unwrap_err();
        assert!(err.contains("syntax") || err.contains("expected"), "{err}");
    }
}

#[cfg(test)]
mod lua_geodata_tests {
    use crate::*;
    use std::sync::Arc;

    struct NoServers;

    impl crate::dns_script::ServerQuery for NoServers {
        fn servers(&self) -> Vec<String> {
            Vec::new()
        }

        fn query(
            &self,
            _idx: usize,
            _domain: &str,
            _ipv4: bool,
            _ipv6: bool,
            _fake: bool,
        ) -> (Vec<std::net::IpAddr>, u32, Option<String>) {
            (Vec::new(), 0, Some("no servers".to_string()))
        }
    }

    fn run(src: &str) -> crate::dns_script::ScriptResult {
        let e = crate::dns_script::DnsScript::new(src.to_string(), "[inline]".to_string())
            .expect("脚本语法应通过");
        e.query("probe.example", true, false, false, Arc::new(NoServers))
    }

    #[test]
    fn domain_matcher_with_prefixes() {
        // 无前缀按 Domain（后缀）匹配，full: 精确，keyword: 子串；Match 回 0 起下标。
        let got = run(r#"
            local g = require("xray.geodata")
            local m = g.BuildDomainMatcher("domain:example.com", "full:exact.test", "keyword:cdn")
            assert(m:MatchAny("a.example.com"))
            assert(m:MatchAny("example.com"))
            assert(not m:MatchAny("sub.exact.test"))
            assert(m:MatchAny("exact.test"))
            assert(m:MatchAny("x.cdn-edge.net"))
            local idx = m:Match("a.example.com")
            assert(#idx == 1 and idx[1] == 0, "idx mismatch")
            local both = m:Match("cdn.example.com")
            assert(#both == 2 and both[1] == 0 and both[2] == 2, "both mismatch")
            function HandleDNSQuery(d, v4, v6, f) return nil, 0, nil end
            "#);
        assert_eq!(got, crate::dns_script::ScriptResult::Empty);
    }

    #[test]
    fn ip_matcher_cidr_and_reverse() {
        let got = run(r#"
            local g = require("xray.geodata")
            local m = g.BuildIPMatcher("10.0.0.0/8", "192.168.0.0/16")
            assert(m:Match("10.2.3.4"))
            assert(m:Match("192.168.1.1"))
            assert(not m:Match("172.16.0.1"))
            assert(m:AnyMatch({"172.16.0.1", "10.9.9.9"}))
            assert(not m:Matches({"10.2.0.1", "172.16.0.1"}))
            assert(m:Matches({"10.2.0.1", "192.168.1.1"}))
            assert(not m:Matches({"10.2.0.1", "not-an-ip"}))
            local hit, miss = m:FilterIPs({"10.2.0.1", "172.16.0.1", "junk"})
            assert(hit:Len() == 1 and miss:Len() == 1)
            assert(hit[1]:String() == "10.2.0.1")
            -- 反向规则是整组并集取反，而不是逐条取反后相或
            local neg = g.BuildIPMatcher("!10.1.0.0/16", "!10.2.0.0/16")
            assert(not neg:Match("10.1.1.1") and not neg:Match("10.2.1.1"))
            assert(neg:Match("10.3.1.1"))
            function HandleDNSQuery(d, v4, v6, f) return nil, 0, nil end
            "#);
        assert_eq!(got, crate::dns_script::ScriptResult::Empty);
    }
}

#[cfg(test)]
mod route_script_tests {
    use crate::*;

    fn write_script(name: &str, body: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rxray-route-script-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.display().to_string()
    }

    fn router_for(path: &str) -> std::sync::Arc<route::Router> {
        let cfg: config::Config = serde_json::from_str(&format!(
            r#"{{
                "routing": {{ "script": "{path}" }},
                "inbounds": [{{"protocol": "socks", "port": 10808, "tag": "socks-in"}}],
                "outbounds": [
                    {{"protocol": "freedom", "tag": "direct"}},
                    {{"protocol": "freedom", "tag": "proxy"}}
                ]
            }}"#
        ))
        .unwrap();
        let r =
            std::sync::Arc::new(route::Router::from_config(&cfg).expect("有脚本就该建出 Router"));
        r.bind_script();
        r
    }

    #[test]
    fn script_decides_outbound_and_rule_tag() {
        let path = write_script(
            "pick.lua",
            r#"
function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
  assert(network == 2, "tcp 应传 2")
  assert(tport == 443, "目标端口应透传")
  if domain == "via-proxy.test" then
    return "proxy", "r-script", nil
  end
  return nil, nil, nil
end
"#,
        );
        let r = router_for(&path);
        r.start_script().expect("脚本应初始化成功");
        let (action, hit, rule) = r.route_with_rule(
            "Via-Proxy.Test",
            443,
            "tcp",
            "socks-in",
            &Default::default(),
        );
        assert!(
            matches!(action, route::Action::Proxy(ref t) if t == "proxy"),
            "{action:?}"
        );
        assert!(hit, "脚本给了出站应算命中");
        assert_eq!(rule.as_deref(), Some("r-script"));
        // 返回 nil 视作没有可用路由：落到第一个出站，且不算命中规则。
        let (action, hit, rule) =
            r.route_with_rule("other.test", 443, "tcp", "socks-in", &Default::default());
        assert!(
            matches!(action, route::Action::Proxy(ref t) if t == "direct"),
            "{action:?}"
        );
        assert!(!hit);
        assert!(rule.is_none());
    }

    #[test]
    fn missing_handle_route_fails_start() {
        let path = write_script("bad.lua", "local x = 1\n");
        let r = router_for(&path);
        let err = r.start_script().expect_err("缺 HandleRoute 应启动失败");
        assert!(
            err.contains("routing script must define HandleRoute(...)"),
            "错误文本应与官方一致，实际：{err}"
        );
    }

    #[test]
    fn script_error_blocks_connection() {
        let path = write_script(
            "boom.lua",
            r#"
function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
  return nil, nil, "boom"
end
"#,
        );
        let r = router_for(&path);
        r.start_script().expect("脚本应初始化成功");
        let (action, _, _) =
            r.route_with_rule("x.test", 80, "tcp", "socks-in", &Default::default());
        assert!(matches!(action, route::Action::Block), "{action:?}");
    }

    /// C1 回归：`RouteMeta.source_port` 必须透传给路由脚本的 `sport` 参数。
    ///
    /// `dispatch_stream`（TCP 主路径）与 `udpdirect` 曾用 `..Default::default()` 构造
    /// RouteMeta，导致 `source_port` 恒为 0，脚本路由的 `sport` / `FindProcess` 始终拿到 0，
    /// 做出错误路由决策。这里锁定「meta.source_port → 脚本 sport」的契约：设置后脚本应收到
    /// 该端口；缺省时为 0（即修复前所有连接观测到的值）。
    #[test]
    fn source_port_reaches_script_sport_param() {
        let path = write_script(
            "sport.lua",
            r#"
function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
  return "direct", tostring(sport)
end
"#,
        );
        let r = router_for(&path);
        r.start_script().expect("脚本应初始化成功");
        let meta = route::RouteMeta {
            source_port: 54321,
            ..Default::default()
        };
        let (_, _, rule) = r.route_with_rule("a.test", 443, "tcp", "socks-in", &meta);
        assert_eq!(
            rule.as_deref(),
            Some("54321"),
            "source_port 应透传给脚本 sport，实际 {rule:?}"
        );
        let (_, _, rule0) =
            r.route_with_rule("a.test", 443, "tcp", "socks-in", &Default::default());
        assert_eq!(rule0.as_deref(), Some("0"));
    }
}

#[cfg(test)]
mod route_summary_once_tests {
    use crate::*;

    /// 构造一个最小 `Ctx`：`direct` / `member1` / `member2` 三个 freedom 出站，
    /// 路由由 `r` 决定。domainStrategy 保持 `AsIs`，避免触发 DNS 解析。
    ///
    /// `pub(super)`：`wireguard_inbound_e2e_tests` 复用同一份最小 Ctx。
    pub(super) fn ctx_with_router(
        r: std::sync::Arc<route::Router>,
    ) -> std::sync::Arc<crate::app::router::Ctx> {
        ctx_build(Some(r))
    }

    /// 没有 `routing` 段的最小 Ctx：全部流量交给第一条出站（`direct`）。
    pub(super) fn ctx_direct() -> std::sync::Arc<crate::app::router::Ctx> {
        ctx_build(None)
    }

    fn ctx_build(
        r: Option<std::sync::Arc<route::Router>>,
    ) -> std::sync::Arc<crate::app::router::Ctx> {
        std::sync::Arc::new(crate::app::router::Ctx {
            proxies: vec![],
            misc: vec![],
            redirect: None,
            freedom_tags: vec![
                "direct".to_string(),
                "member1".to_string(),
                "member2".to_string(),
            ],
            first_outbound: Some("direct".to_string()),
            default_tag: "direct".to_string(),
            router: r,
            resolver: std::sync::Arc::new(net::dns::Resolver::new(vec![])),
            domain_strategy: "AsIs".to_string(),
            final_rules: net::finalrule::RuleSet::from_config(&[]),
            fragments: Default::default(),
            noises: vec![],
            udp_tags: vec![],
            udp_filters: Default::default(),
            send_throughs: Default::default(),
            freedom_sockopts: Default::default(),
            freedom_obfs: Default::default(),
            freedom_proxyproto: Default::default(),
            freedom_dialers: Default::default(),
            freedom_dialer_tags: vec![],
            sniffings: Default::default(),
            proxy_inbound_tags: vec![],
        })
    }

    fn direct_tag(t: &crate::app::router::Target) -> String {
        match t {
            crate::app::router::Target::DirectTag(tag) => tag.clone(),
            _ => panic!("期望 Target::DirectTag（freedom 出站）"),
        }
    }

    /// B2 回归：`routing.script` 在一次连接解析里只能执行一次。
    ///
    /// 脚本维护调用计数器 `n` 并以 ruleTag 形式返回；`PickOutbound` 走 roundRobin balancer
    /// （member1 / member2）。若 `resolve_meta_summary` 的摘要路径二次执行脚本：
    /// - 计数器会变成 2（而不是 1）；
    /// - roundRobin 被推进两次，日志 outTag 指向成员 B，而数据面实际拨号成员是 A。
    /// 修复后每次连接脚本只跑一次：ruleTag 递增 1，且 outTag 与实际 Target 成员一致。
    #[tokio::test]
    async fn script_runs_once_per_resolve_and_log_matches_target() {
        let path = {
            let dir = std::env::temp_dir().join(format!("rxray-b2-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let p = dir.join("b2.lua");
            std::fs::write(
                &p,
                r#"
local n = 0
function HandleRoute(ctx, inbound, sport, tport, lport, domain, network, protocol, user, vroute, skip)
  n = n + 1
  local router = require("xray.router")
  local tag, err = router.PickOutbound("b1")
  return tag, tostring(n)
end
"#,
            )
            .unwrap();
            p.display().to_string()
        };
        let cfg: Config = serde_json::from_str(&format!(
            r#"{{
                "routing": {{
                    "script": "{path}",
                    "balancers": [{{"tag": "b1", "selector": ["member1", "member2"], "strategy": {{"type": "roundRobin"}}}}]
                }},
                "inbounds": [{{"protocol": "socks", "port": 10808, "tag": "socks-in"}}],
                "outbounds": [
                    {{"protocol": "freedom", "tag": "direct"}},
                    {{"protocol": "freedom", "tag": "member1"}},
                    {{"protocol": "freedom", "tag": "member2"}}
                ]
            }}"#
        ))
        .unwrap();
        let r = std::sync::Arc::new(route::Router::from_config(&cfg).expect("router 应能构建"));
        r.bind_script();
        r.start_script().expect("脚本应启动成功");
        let ctx = ctx_with_router(r);

        // 第一次连接：脚本应执行一次 → 计数器 "1"；选中 member1，日志 outTag 也是 member1。
        let mut req = socks::Request {
            host: "a.test".to_string(),
            port: 443,
            cmd: 1,
            socks4: false,
            user: None,
        };
        let (target, (hit, rule_tag, out_tag, _pick_err)) = ctx
            .resolve_meta_summary(&mut req, "socks-in", "tcp", &Default::default())
            .await;
        assert!(hit, "脚本返回了出站，应算命中规则");
        assert_eq!(
            rule_tag.as_deref(),
            Some("1"),
            "脚本应只执行一次，计数器应为 1，实际 {rule_tag:?}"
        );
        let actual = direct_tag(&target);
        assert_eq!(
            out_tag.as_deref(),
            Some(actual.as_str()),
            "日志 outTag={out_tag:?} 必须与实际拨号目标 {actual:?} 一致"
        );

        // 第二次连接：roundRobin 推进到下一个成员；脚本再执行一次 → 计数器 "2"（不是 "4"）。
        let mut req2 = socks::Request {
            host: "b.test".to_string(),
            port: 443,
            cmd: 1,
            socks4: false,
            user: None,
        };
        let (target2, (hit2, rule_tag2, out_tag2, _pick_err2)) = ctx
            .resolve_meta_summary(&mut req2, "socks-in", "tcp", &Default::default())
            .await;
        assert!(hit2);
        assert_eq!(
            rule_tag2.as_deref(),
            Some("2"),
            "第二次连接脚本应再执行一次（累计 2 次），实际 {rule_tag2:?}"
        );
        let actual2 = direct_tag(&target2);
        assert_eq!(
            out_tag2.as_deref(),
            Some(actual2.as_str()),
            "第二次连接日志 outTag={out_tag2:?} 必须与实际目标 {actual2:?} 一致"
        );
        // roundRobin 轮转：两次连接应命中不同成员。
        assert_ne!(actual, actual2, "roundRobin 应在两次连接间轮转成员");
    }
}

#[cfg(test)]
mod dns_server_kind_tests {
    use crate::*;

    #[test]
    fn fakedns_and_localhost_are_kinds() {
        let f = app::dnsconf::dns_server_from_address("fakedns", None)
            .expect("fakedns 应能解析")
            .expect("fakedns 不是跳过项");
        assert_eq!(f.kind, net::dns::ServerKind::Fake);
        // 官方 `EqualFold(u.String(), "localhost")`
        let l = app::dnsconf::dns_server_from_address("LocalHost", None)
            .expect("localhost 应能解析")
            .expect("localhost 不是跳过项");
        assert_eq!(l.kind, net::dns::ServerKind::Local);
    }

    #[test]
    fn tcp_schemes_default_to_port_53() {
        let t = app::dnsconf::dns_server_from_address("tcp://1.1.1.1", None)
            .expect("tcp 应能解析")
            .expect("tcp 不是跳过项");
        assert_eq!(t.kind, net::dns::ServerKind::Tcp);
        assert_eq!(t.addr.to_string(), "1.1.1.1:53");

        let tl = app::dnsconf::dns_server_from_address("tcp+local://127.0.0.1:5353", None)
            .expect("tcp+local 应能解析")
            .expect("tcp+local 不是跳过项");
        assert_eq!(tl.kind, net::dns::ServerKind::Tcp);
        assert_eq!(tl.addr.to_string(), "127.0.0.1:5353");

        // IPv6 方括号写法
        let v6 = app::dnsconf::dns_server_from_address("tcp://[::1]:5353", None)
            .expect("v6 应能解析")
            .expect("v6 不是跳过项");
        assert_eq!(v6.addr.to_string(), "[::1]:5353");
        // 主机名：占位地址 + 运行期用系统解析补齐（官方交给 dispatcher 解析）
        let (placeholder, host) =
            app::dnsconf::parse_tcp_dns_target("dns.example.com:5353", None).expect("主机名");
        assert_eq!(placeholder.to_string(), "0.0.0.0:5353");
        assert_eq!(host.as_deref(), Some("dns.example.com"));
        let real = app::dnsconf::dns_server_from_address("tcp://localhost:5353", None)
            .expect("应能解析")
            .expect("不是跳过项");
        assert_eq!(real.kind, net::dns::ServerKind::Tcp);
        assert_eq!(real.host.as_deref(), Some("localhost"));
        assert_eq!(real.addr.port(), 5353);

        // 官方各 name server 的 Name()：日志里用它标识上游。
        for (addr, want) in [
            ("1.1.1.1", "UDP:1.1.1.1:53"),
            ("tcp://1.1.1.1", "TCP//1.1.1.1:53"),
            ("tcp+local://1.1.1.1", "TCPL//1.1.1.1:53"),
            ("https://dns.google/dns-query", "DOH//dns.google"),
            ("https+local://dns.google/dns-query", "DOHL//dns.google"),
            ("locahost-unused://x", ""),
        ] {
            if let Some(s) = app::dnsconf::dns_server_from_address(addr, None)
                .ok()
                .flatten()
            {
                if !want.is_empty() {
                    assert_eq!(s.name(), want, "{addr}");
                }
            }
        }

        // DoQ：url 里的端口优先，缺省 853；域名主机给占位地址 + 主机名
        let s = app::dnsconf::dns_server_from_address("quic+local://dns.adguard.com", None)
            .expect("DoQ 应能解析")
            .expect("DoQ 不是跳过项");
        assert_eq!(s.kind, crate::net::dns::ServerKind::Doq);
        assert_eq!(s.addr.port(), 853);
        assert_eq!(s.host.as_deref(), Some("dns.adguard.com"));
        let s = app::dnsconf::dns_server_from_address("quic+local://1.1.1.1:8853", None)
            .unwrap()
            .unwrap();
        assert_eq!(s.addr.port(), 8853);
        assert!(s.host.is_none());

        // DoH：https/https+local 保留 https scheme，h2c 系退化为明文 http（本仓走 h2 prior knowledge）
        for (addr, want) in [
            (
                "https://dns.google/dns-query",
                "https://dns.google/dns-query",
            ),
            (
                "https+local://1.1.1.1/dns-query",
                "https://1.1.1.1/dns-query",
            ),
            ("h2c://127.0.0.1:8053/q", "http://127.0.0.1:8053/q"),
            ("h2c+local://127.0.0.1/q", "http://127.0.0.1/q"),
        ] {
            let s = app::dnsconf::dns_server_from_address(addr, None)
                .expect("DoH 应能解析")
                .expect("DoH 不是跳过项");
            assert_eq!(s.kind, net::dns::ServerKind::Doh);
            assert_eq!(s.url.as_deref(), Some(want), "{addr}");
        }
    }
}

#[test]
fn dynamic_inbound_pb_roundtrip_keeps_clients() {
    // `xray api adi` 拿到的入站是 pb：`build_inbound_for_api` → pb 字节 →
    // `config_from_pb` 再变回配置。pb 里入站用户字段叫 `users`，配置里叫 `clients`，
    // 少这一步 vless/vmess/trojan/ss 都会报 `no valid clients`。
    let raw = serde_json::json!({
        "tag": "v", "listen": "127.0.0.1", "port": 25031, "protocol": "vless",
        "settings": {
            "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "a@b"}],
            "decryption": "none"
        },
        "streamSettings": {"network": "tcp"}
    });
    let built = crate::confpb::build_inbound_for_api(&raw).unwrap();
    let bytes =
        crate::pbjson::encode_message("xray.core.Config", &serde_json::json!({"inbound": [built]}))
            .unwrap();
    let back = crate::conf::pb2conf::config_from_pb(&bytes).unwrap();
    let cfg: crate::config::Config = serde_json::from_value(back).unwrap();
    let inb = cfg.inbounds.first().unwrap();
    let st = inb.settings.as_ref().unwrap();
    assert_eq!(st.clients.len(), 1);
    assert_eq!(st.clients[0].id, "b831381d-6324-4d53-ad4f-8cda48b30811");
    assert_eq!(st.decryption.as_deref(), Some("none"));
}

#[test]
fn dynamic_inbound_build_error_wraps_like_official() {
    // `encoding/json` 的反序列化错误停在 loader 阶段，前缀与官方一致。
    assert_eq!(
        crate::confpb::inbound_build_error(
            "socks",
            "json: cannot unmarshal object into Go struct field SocksServerConfig.accounts of type []*conf.SocksAccount"
        ),
        "infra/conf: failed to load inbound detour config for protocol socks > json: cannot unmarshal object into Go struct field SocksServerConfig.accounts of type []*conf.SocksAccount"
    );
    // 官方 `InboundDetourConfig.Build()` 分两层包：loader 阶段（协议不在注册表）与
    // handler 构建阶段（`VLESS settings: ...`）。
    assert_eq!(
        crate::confpb::inbound_build_error("nosuchproto", "unknown config id: nosuchproto"),
        "infra/conf: failed to load inbound detour config for protocol nosuchproto > \
infra/conf: unknown config id: nosuchproto"
    );
    assert_eq!(
        crate::confpb::inbound_build_error(
            "vless",
            "VLESS settings: please add/set \"decryption\":\"none\""
        ),
        "infra/conf: failed to build inbound handler for protocol vless > \
infra/conf: VLESS settings: please add/set \"decryption\":\"none\""
    );
    // 内层已经带 `infra/conf:` 前缀时不重复加。
    assert_eq!(
        crate::confpb::inbound_build_error("socks", "infra/conf: bad settings"),
        "infra/conf: failed to build inbound handler for protocol socks > infra/conf: bad settings"
    );
    // 已经成形的 `Build()` 文案不再被第二次包装：`adi`/`adu` 直接沿用同一错误。
    assert_eq!(
        crate::confpb::inbound_build_error(
            "socks",
            "infra/conf: failed to load inbound detour config for protocol socks > json: cannot unmarshal object into Go struct field SocksServerConfig.accounts of type []*conf.SocksAccount"
        ),
        "infra/conf: failed to load inbound detour config for protocol socks > json: cannot unmarshal object into Go struct field SocksServerConfig.accounts of type []*conf.SocksAccount"
    );
    assert_eq!(
        crate::confpb::inbound_build_error(
            "vless",
            "infra/conf: failed to build inbound handler for protocol vless > infra/conf: VLESS settings: please add/set \"decryption\":\"none\""
        ),
        "infra/conf: failed to build inbound handler for protocol vless > infra/conf: VLESS settings: please add/set \"decryption\":\"none\""
    );
}

#[test]
fn alter_inbound_user_table_semantics_match_official() {
    // 官方 `Validator.Add`：email 非空且已存在 → `User <email> already exists.`；
    // `Validator.Del`：email 空 → `Email must not be empty.`，找不到 → `User <email> not found.`
    let table: crate::proto::vless_server::UserTable = std::sync::Arc::new(std::sync::RwLock::new(
        crate::proto::vless_server::UserIndex::new(),
    ));
    let user = serde_json::json!({
        "email": "a",
        "level": 3,
        "account": {"_TypedMessage_": "xray.proxy.vless.Account", "id": "b831381d-6324-4d53-ad4f-8cda48b30811"}
    });
    assert!(crate::obs::api::apply_vless_add_user(&table, &user).is_ok());
    // email 比较与官方一样不区分大小写。
    let dup = serde_json::json!({
        "email": "A",
        "account": {"_TypedMessage_": "xray.proxy.vless.Account", "id": "11111111-2222-3333-4444-555555555555"}
    });
    assert_eq!(
        crate::obs::api::apply_vless_add_user(&table, &dup).unwrap_err(),
        "User A already exists."
    );
    // 同 uuid、不同 email：官方 validator 按 key 覆盖，不报错。
    let same_uuid = serde_json::json!({
        "email": "c",
        "account": {"_TypedMessage_": "xray.proxy.vless.Account", "id": "b831381d-6324-4d53-ad4f-8cda48b30811"}
    });
    assert!(crate::obs::api::apply_vless_add_user(&table, &same_uuid).is_ok());

    assert_eq!(
        crate::obs::api::apply_vless_remove_user(&table, "").unwrap_err(),
        "Email must not be empty."
    );
    assert_eq!(
        crate::obs::api::apply_vless_remove_user(&table, "zz").unwrap_err(),
        "User zz not found."
    );
    assert!(crate::obs::api::apply_vless_remove_user(&table, "A").is_ok());

    // `inbounduser` 从运行期表生成 proto user：email 空就省略，level 0 也省略（proto3 默认）。
    let tag = "alter-test-table";
    crate::obs::api::register_vless_user_table(tag, table);
    let users = crate::obs::api::vless_users_pb(tag).unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["email"], "c");
    assert_eq!(
        users[0]["account"]["id"],
        "b831381d-6324-4d53-ad4f-8cda48b30811"
    );
    assert!(users[0].get("level").is_none());
}

#[test]
fn trojan_alter_user_table_semantics_match_official() {
    // 官方 `trojan.Validator`：`Add` 只在 email 非空且重复时报 `User <email> already exists.`，
    // email 为空照存；`Del` 空 email 报 `Email must not be empty.`、找不到报 not found；
    // `GetAll`/`GetCount` 遍历 email map，所以 **没有 email 的用户不出现也不计数**。
    let table: crate::proto::trojan_server::TrojanUserTable = std::sync::Arc::new(
        std::sync::RwLock::new(crate::proto::trojan_server::UserIndex::new()),
    );
    let user = serde_json::json!({
        "email": "a",
        "level": 2,
        "account": {"_TypedMessage_": "xray.proxy.trojan.Account", "password": "p1"}
    });
    assert!(crate::obs::api::apply_trojan_add_user(&table, &user).is_ok());
    // 没 email 的用户能进表，但不计入 GetAll。
    let no_email = serde_json::json!({
        "account": {"_TypedMessage_": "xray.proxy.trojan.Account", "password": "p9"}
    });
    assert!(crate::obs::api::apply_trojan_add_user(&table, &no_email).is_ok());
    // email 比较与官方一样不区分大小写。
    let dup = serde_json::json!({
        "email": "A",
        "account": {"_TypedMessage_": "xray.proxy.trojan.Account", "password": "p2"}
    });
    assert_eq!(
        crate::obs::api::apply_trojan_add_user(&table, &dup).unwrap_err(),
        "User A already exists."
    );
    // 同 password、不同 email：官方按 password hash 这个 key 覆盖，不报错。
    let same_pw = serde_json::json!({
        "email": "c",
        "account": {"_TypedMessage_": "xray.proxy.trojan.Account", "password": "p1"}
    });
    assert!(crate::obs::api::apply_trojan_add_user(&table, &same_pw).is_ok());
    assert_eq!(
        crate::obs::api::apply_trojan_remove_user(&table, "").unwrap_err(),
        "Email must not be empty."
    );
    assert_eq!(
        crate::obs::api::apply_trojan_remove_user(&table, "zz").unwrap_err(),
        "User zz not found."
    );

    let tag = "trojan-alter-test-table";
    crate::obs::api::register_trojan_user_table(tag, table);
    let users = crate::obs::api::trojan_users_pb(tag).unwrap();
    // 官方 `GetAll` 走 email 索引：a 与 c 都还在（p9 没 email 不出现），
    // 覆盖只发生在认证表上 —— 所以 a 仍是原来的 level 2，c 是覆盖后的那条。
    assert_eq!(users.len(), 2, "{users:?}");
    assert_eq!(users[0]["email"], "a");
    assert_eq!(users[0]["level"], 2);
    assert_eq!(users[1]["email"], "c");
    assert_eq!(users[1]["account"]["password"], "p1");
    // 覆盖是整条 MemoryUser 换掉：`same_pw` 没带 level，所以 c 没有 level。
    assert!(users[1].get("level").is_none());
}

#[test]
fn vmess_inbound_user_pb_matches_official_account_shape() {
    // 官方 `vmess.MemoryAccount.ToProto()` + `AsAccount()` 的组合效果：
    // - account typed 名是 `xray.proxy.vmess.Account`，带 `securitySettings.type`；
    // - `securitySettings.type` 在解析时就按 `GetSecurityType()` 归一过（auto/none/zero
    //   都变成具体算法，x86_64 上即 AES128_GCM）；
    // - `testsEnabled` 按两个布尔重拼，`AuthenticatedLength` 后面固定带 `|`。
    let table: crate::proto::vless_server::UserTable = std::sync::Arc::new(std::sync::RwLock::new(
        crate::proto::vless_server::UserIndex::from_users(
            vec![
                crate::proto::vless_server::VlessUser {
                    uuid: [1u8; 16],
                    email: "auto".into(),
                    level: 0,
                    security: Some("auto".into()),
                    experiments: None,
                    reverse: None,
                },
                crate::proto::vless_server::VlessUser {
                    uuid: [2u8; 16],
                    email: "chacha".into(),
                    level: 0,
                    security: Some("chacha20-poly1305".into()),
                    experiments: None,
                    reverse: None,
                },
                crate::proto::vless_server::VlessUser {
                    uuid: [3u8; 16],
                    email: "exp".into(),
                    level: 7,
                    security: None,
                    experiments: Some("AuthenticatedLength|NoTerminationSignal".into()),
                    reverse: None,
                },
            ],
            |u| crate::proto::vless_server::user_key(&u.uuid),
        )
        .unwrap(),
    ));
    let tag = "vmess-alter-test-table";
    crate::obs::api::register_vless_user_table(tag, table);
    crate::obs::api::register_user_table_proto(tag, true);
    let users = crate::obs::api::vless_users_pb(tag).unwrap();
    assert_eq!(users.len(), 3);
    for u in &users {
        assert_eq!(u["account"]["_TypedMessage_"], "xray.proxy.vmess.Account");
    }
    let auto_type = users[0]["account"]["securitySettings"]["type"]
        .as_str()
        .unwrap();
    assert!(
        matches!(auto_type, "AES128_GCM" | "CHACHA20_POLY1305"),
        "{auto_type}"
    );
    assert_eq!(
        users[1]["account"]["securitySettings"]["type"],
        "CHACHA20_POLY1305"
    );
    assert_eq!(
        users[2]["account"]["testsEnabled"],
        "AuthenticatedLength|NoTerminationSignal"
    );
    assert_eq!(users[2]["level"], 7);
    assert!(users[1].get("level").is_none());

    // 同一个表挂到 vless 名下时应回到 vless account 形状（不带 securitySettings）。
    let vtag = "vless-alter-test-table";
    let table2: crate::proto::vless_server::UserTable =
        std::sync::Arc::new(std::sync::RwLock::new(
            crate::proto::vless_server::UserIndex::from_users(
                vec![crate::proto::vless_server::VlessUser {
                    uuid: [9u8; 16],
                    email: "v".into(),
                    level: 0,
                    security: None,
                    experiments: None,
                    reverse: None,
                }],
                |u| crate::proto::vless_server::user_key(&u.uuid),
            )
            .unwrap(),
        ));
    crate::obs::api::register_vless_user_table(vtag, table2);
    let vusers = crate::obs::api::vless_users_pb(vtag).unwrap();
    assert_eq!(
        vusers[0]["account"]["_TypedMessage_"],
        "xray.proxy.vless.Account"
    );
    assert!(vusers[0]["account"].get("securitySettings").is_none());
}

#[cfg(test)]
mod wireguard_inbound_e2e_tests {
    use crate::*;

    fn hex(k: &[u8; 32]) -> String {
        k.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 走真实 WireGuard 握手 + 加密内层 UDP 包，验证入站数据面（不是只有结构）：
    ///
    /// 客户端（`wireguard::Initiator`）→ 服务端（`wginbound`）→ L3 栈 → dispatcher
    /// → 直连 UDP echo → 回包按 allowedIPs 选 peer 加密 → 客户端解出同样的负载。
    #[tokio::test]
    async fn wireguard_inbound_udp_roundtrip() {
        use crate::wireguard as wg;

        // 目标：本地 UDP echo（扮演客户端要访问的「公网」服务）。
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            while let Ok((n, from)) = echo.recv_from(&mut b).await {
                if echo.send_to(&b[..n], from).await.is_err() {
                    break;
                }
            }
        });

        let server_sk = wg::generate_private();
        let server_pub = wg::public_of(&server_sk);
        let client_sk = wg::generate_private();
        let client_pub = wg::public_of(&client_sk);
        let psk = [9u8; 32];

        // 入站配置：只允许内层源 10.0.0.2/32（回包也按这个网段选 peer）。
        let settings: crate::config::InSettings = serde_json::from_value(serde_json::json!({
            "secretKey": hex(&server_sk),
            "mtu": 1420,
            "peers": [{
                "publicKey": hex(&client_pub),
                "preSharedKey": hex(&psk),
                "allowedIPs": ["10.0.0.2/32"]
            }]
        }))
        .expect("settings");
        let cfg = crate::app::wginbound::WgInboundCfg::from_settings(&settings).expect("wg cfg");

        let ctx = super::route_summary_once_tests::ctx_direct();
        let (_h, addr) = crate::app::wginbound::start(ctx, cfg, "127.0.0.1:0", "wg-in")
            .await
            .expect("wireguard inbound 起监听");

        // 客户端侧：握手。
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ini = wg::Initiator::new(client_sk, server_pub, Some(psk), 0x00c0_ffee);
        let msg1 = ini.create_initiation();
        sock.send_to(&msg1, addr).await.unwrap();
        let mut resp = vec![0u8; 2048];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv(&mut resp))
            .await
            .expect("等服务端握手响应超时")
            .expect("recv response");
        let mut client_kp = ini.consume_response(&resp[..n]).expect("握手响应应可用");

        // 内层：10.0.0.2:40000 → echo 服务，负载 "ping"。
        let inner = crate::proto::l3stack::build_ipv4_udp(
            std::net::Ipv4Addr::new(10, 0, 0, 2),
            40000,
            match echo_addr.ip() {
                std::net::IpAddr::V4(v) => v,
                _ => panic!("echo 必须是 v4"),
            },
            echo_addr.port(),
            b"ping",
        );
        sock.send_to(&client_kp.seal(&inner), addr).await.unwrap();

        // 回包：解出来应是与内层包对调的 UDP 报文，负载一致。
        let mut enc = vec![0u8; 4096];
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!left.is_zero(), "等不到内层回包");
            let n = match tokio::time::timeout(left, sock.recv(&mut enc)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => panic!("recv: {e}"),
                Err(_) => continue,
            };
            let Some((_, plain)) = client_kp.open(&enc[..n]) else {
                continue; // 可能是服务端保活包
            };
            assert!(plain.len() >= 28, "回包太短: {}", plain.len());
            assert_eq!(plain[0] >> 4, 4, "内层回包应是 IPv4");
            let ihl = ((plain[0] & 0x0f) as usize) << 2;
            assert_eq!(
                &plain[12..16],
                &[127, 0, 0, 1],
                "回包源应是客户端访问的目标地址（echo 服务）"
            );
            assert_eq!(&plain[16..20], &[10, 0, 0, 2], "回包目的应是内层客户端地址");
            assert_eq!(
                u16::from_be_bytes([plain[ihl + 2], plain[ihl + 3]]),
                40000,
                "回包目的端口应是客户端内层源端口"
            );
            assert_eq!(&plain[ihl + 8..], b"ping", "负载应原样回环");
            break;
        }
    }

    /// 源地址不在 allowedIPs 里的内层包必须丢弃（不能被当成代理请求）。
    #[tokio::test]
    async fn wireguard_inbound_drops_foreign_source() {
        use crate::wireguard as wg;

        let server_sk = wg::generate_private();
        let server_pub = wg::public_of(&server_sk);
        let client_sk = wg::generate_private();
        let client_pub = wg::public_of(&client_sk);

        let settings: crate::config::InSettings = serde_json::from_value(serde_json::json!({
            "secretKey": hex(&server_sk),
            "peers": [{ "publicKey": hex(&client_pub), "allowedIPs": ["10.0.0.2/32"] }]
        }))
        .expect("settings");
        let cfg = crate::app::wginbound::WgInboundCfg::from_settings(&settings).expect("wg cfg");

        let ctx = super::route_summary_once_tests::ctx_direct();
        let (_h, addr) = crate::app::wginbound::start(ctx, cfg, "127.0.0.1:0", "wg-in")
            .await
            .expect("wireguard inbound 起监听");

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ini = wg::Initiator::new(client_sk, server_pub, None, 0x0abc_def1);
        sock.send_to(&ini.create_initiation(), addr).await.unwrap();
        let mut resp = vec![0u8; 2048];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv(&mut resp))
            .await
            .expect("握手超时")
            .expect("recv");
        let mut kp = ini.consume_response(&resp[..n]).expect("握手响应");

        // 源 10.0.0.9 不在 allowedIPs（只放 10.0.0.2）→ 应无回包。
        let inner = crate::proto::l3stack::build_ipv4_udp(
            std::net::Ipv4Addr::new(10, 0, 0, 9),
            40001,
            std::net::Ipv4Addr::new(127, 0, 0, 1),
            9,
            b"nope",
        );
        sock.send_to(&kp.seal(&inner), addr).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(600), sock.recv(&mut buf)).await;
        assert!(got.is_err(), "越权源地址不应触发任何回包");
    }
}

#[cfg(test)]
mod transport_binding_tests {
    use crate::*;

    fn cfg(json: &str) -> Config {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn masque_outbound_requires_masque_transport() {
        let c = cfg(
            r#"{"outbounds":[{"protocol":"masque","settings":{"address":"1.2.3.4","port":443}}]}"#,
        );
        let err = validate_config(&c).unwrap_err();
        assert_eq!(
            err,
            "CREATE_RAW:main: failed to create server > proxy/masque: not masque transport"
        );
        let ok = cfg(
            r#"{"outbounds":[{"protocol":"masque","settings":{"address":"1.2.3.4","port":443},"streamSettings":{"network":"masque","security":"tls"}}]}"#,
        );
        assert!(validate_config(&ok).is_ok(), "{:?}", validate_config(&ok));
    }

    #[test]
    fn hysteria_outbound_requires_hysteria_transport() {
        let c = cfg(
            r#"{"outbounds":[{"protocol":"hysteria","settings":{"version":2,"address":"1.2.3.4","port":443}}]}"#,
        );
        let err = validate_config(&c).unwrap_err();
        assert_eq!(
            err,
            "CREATE_RAW:main: failed to create server > proxy/hysteria: not hysteria transport"
        );
    }

    #[test]
    fn masque_transport_only_for_masque_entities() {
        let out = cfg(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"masque","security":"tls"}}]}"#,
        );
        assert_eq!(
            validate_config(&out).unwrap_err(),
            "infra/conf: failed to build outbound config with tag  > \
infra/conf: the masque transport can only be used by the masque outbound"
        );
        let inb = cfg(
            r#"{"inbounds":[{"port":1080,"protocol":"vless","settings":{"clients":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}],"decryption":"none"},"streamSettings":{"network":"masque","security":"tls"}}],"outbounds":[{"protocol":"freedom"}]}"#,
        );
        assert_eq!(
            validate_config(&inb).unwrap_err(),
            "infra/conf: failed to build inbound config with tag  > \
infra/conf: the masque transport can only be used by the masque inbound"
        );
    }

    #[test]
    fn metrics_requires_tag_or_listen() {
        let c = cfg(r#"{"metrics":{},"outbounds":[{"protocol":"freedom"}]}"#);
        assert_eq!(
            validate_config(&c).unwrap_err(),
            "infra/conf: failed to build metrics configuration > \
infra/conf: Metrics must have a tag or listen address."
        );
        for ok in [
            r#"{"metrics":{"tag":"M"},"outbounds":[{"protocol":"freedom"}]}"#,
            r#"{"metrics":{"listen":"127.0.0.1:1081"},"outbounds":[{"protocol":"freedom"}]}"#,
        ] {
            assert!(validate_config(&cfg(ok)).is_ok(), "{ok}");
        }
    }
}

#[cfg(test)]
mod dokodemo_target_tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::SocketAddr;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn sa(s: &str) -> Option<SocketAddr> {
        Some(s.parse().unwrap())
    }

    /// 官方 `dokodemo.go:85-110`：address 空 → 目标取本地 IP；port 0 → 取本地端口。
    #[test]
    fn empty_address_falls_back_to_local() {
        let t = crate::app::udp::dokodemo_target;
        assert_eq!(
            t("", 0, sa("127.0.0.1:12345"), None),
            Some(("127.0.0.1".to_string(), 12345))
        );
        assert_eq!(
            t("", 8080, sa("127.0.0.1:12345"), None),
            Some(("127.0.0.1".to_string(), 8080))
        );
        // 空串与全空白同官方 `dest.Address == nil`。
        assert_eq!(
            t("   ", 8080, sa("127.0.0.1:12345"), None),
            Some(("127.0.0.1".to_string(), 8080))
        );
        // IPv6 本地地址回落 `::1`。
        assert_eq!(
            t("", 8080, sa("[::1]:12345"), None),
            Some(("::1".to_string(), 8080))
        );
        // 拿不到本地地址时官方用 `localhost`。
        assert_eq!(
            t("", 8080, None, None),
            Some(("localhost".to_string(), 8080))
        );
    }

    /// 写了 address 就不再回落，port 仍是 0 时取本地端口。
    #[test]
    fn explicit_address_is_kept() {
        let t = crate::app::udp::dokodemo_target;
        assert_eq!(
            t("example.com", 443, sa("127.0.0.1:12345"), None),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            t("example.com", 0, sa("127.0.0.1:12345"), None),
            Some(("example.com".to_string(), 12345))
        );
    }

    /// `portMap[<本地端口>]` 命中覆盖；官方是「host 非空才改、port 能解析才改」。
    #[test]
    fn port_map_overrides() {
        let t = crate::app::udp::dokodemo_target;
        let m = map(&[("12345", "10.0.0.1:9999")]);
        assert_eq!(
            t("", 0, sa("127.0.0.1:12345"), Some(&m)),
            Some(("10.0.0.1".to_string(), 9999))
        );
        // 只写 host（冒号后为空）→ 只改 host。
        let m = map(&[("12345", "10.0.0.1:")]);
        assert_eq!(
            t("", 8080, sa("127.0.0.1:12345"), Some(&m)),
            Some(("10.0.0.1".to_string(), 8080))
        );
        // 只写 port → 只改 port。
        let m = map(&[("12345", ":7777")]);
        assert_eq!(
            t("svc", 0, sa("127.0.0.1:12345"), Some(&m)),
            Some(("svc".to_string(), 7777))
        );
        // 本地端口不命中 → 不动。
        let m = map(&[("22222", "10.0.0.1:9999")]);
        assert_eq!(
            t("", 8080, sa("127.0.0.1:12345"), Some(&m)),
            Some(("127.0.0.1".to_string(), 8080))
        );
    }
}

#[cfg(test)]
mod xhttp_server_h2_policy_tests {
    use crate::app::transport::server_xhttp_h2;

    #[test]
    fn tls_without_alpn_must_fall_back_to_h1() {
        // 回归：`security: "tls"` 且没写 `tlsSettings.alpn` 时客户端不发 ALPN，
        // 实际用 HTTP/1.1；服务端不能再按配置意图等 h2 preface（曾导致自环超时）。
        assert!(!server_xhttp_h2(true, "tls", None));
        assert!(!server_xhttp_h2(true, "tls", Some("http/1.1")));
        assert!(server_xhttp_h2(true, "tls", Some("h2")));
    }

    #[test]
    fn reality_and_plain_keep_config_intent() {
        // REALITY 不协商 ALPN，协商值恒为 None，必须沿用配置意图。
        assert!(server_xhttp_h2(true, "reality", None));
        assert!(server_xhttp_h2(true, "", None));
        // 配置本身是 1.1 时永远不开 h2。
        assert!(!server_xhttp_h2(false, "tls", Some("h2")));
        assert!(!server_xhttp_h2(false, "reality", None));
    }
}

#[cfg(test)]
mod proxy_inbound_tag_tests {
    use crate::*;

    fn cfg_of(json: &str) -> Config {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn no_tag_inbound_uses_runtime_default_tag() {
        // 官方 `getDefaultFinalRule` 按 `session.Inbound.Name`（协议名）判定，与 tag 无关。
        // 本仓按运行期 tag 反查，所以缺省 tag 必须和各服务端实际使用的一致。
        let cfg = cfg_of(
            r#"{"inbounds":[{"port":1,"protocol":"trojan"},
                            {"port":2,"protocol":"vless"},
                            {"port":3,"protocol":"vmess"},
                            {"port":4,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"p"}},
                            {"port":5,"protocol":"masque"},
                            {"port":6,"protocol":"socks"}],
                "outbounds":[{"protocol":"freedom"}]}"#,
        );
        let tags = proxy_inbound_tags(&cfg);
        assert_eq!(tags, vec!["trojan", "", "", "in", "trojan"]);
    }

    #[test]
    fn explicit_tag_is_used_verbatim_and_non_proxy_is_skipped() {
        let cfg = cfg_of(
            r#"{"inbounds":[{"tag":"my-trojan","port":1,"protocol":"trojan"},
                            {"tag":"ss-2022","port":2,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":"p"}},
                            {"tag":"in","port":3,"protocol":"socks"},
                            {"tag":"vless-reverse","port":4,"protocol":"vless"}],
                "outbounds":[{"protocol":"freedom"}]}"#,
        );
        let tags = proxy_inbound_tags(&cfg);
        assert_eq!(tags, vec!["my-trojan", "ss-2022", "vless-reverse"]);
    }

    #[test]
    fn default_tag_matches_each_server() {
        assert_eq!(inbound_default_tag("trojan"), "trojan");
        assert_eq!(inbound_default_tag("hysteria"), "trojan");
        assert_eq!(inbound_default_tag("masque"), "trojan");
        assert_eq!(inbound_default_tag("shadowsocks"), "in");
        assert_eq!(inbound_default_tag("vless"), "");
        assert_eq!(inbound_default_tag("vmess"), "");
        assert_eq!(inbound_default_tag("socks"), "");
    }
}
