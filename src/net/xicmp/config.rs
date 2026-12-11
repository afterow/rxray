//! 官方 `infra/conf` 的 `Xicmp` 段：
//!
//! ```json
//! {"type": "xicmp", "settings": {"dgram": true, "ips": ["1.2.3.4"]}}
//! ```
//!
//! 配置期只做 `ips` 的 `netip.ParseAddr` 校验（官方 `Xicmp.Build`）；`dgram`
//! 与「域名目标但没给 ips」这两条都到运行期 `WrapPacketConnClient` 才生效。

/// Go `encoding/json` 的类型名，用于复刻 `cannot unmarshal ...` 文案。
fn go_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

#[derive(Debug, Clone, Default)]
pub struct XicmpCfg {
    pub dgram: bool,
    /// 原样的字符串（官方 `[]string`，运行期 `netip.MustParseAddr`）。
    pub ips: Vec<String>,
}

impl XicmpCfg {
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<Self, String> {
        // 调用方有两种形状：配置期链校验拿到的是整个 mask 对象
        // （`{"type":"xicmp","settings":{...}}`），运行期拿到的是内层 settings。
        // 与 xdns 一样的处理：有 `settings` 子对象就进去。
        let s = match settings {
            Some(v) if v.get("settings").map(|x| x.is_object()).unwrap_or(false) => &v["settings"],
            Some(v) => v,
            None => &serde_json::Value::Null,
        };
        // Go 的 json tag 是 `dgram`；`encoding/json` 对字段名大小写不敏感。
        let dgram_val = s.get("dgram").or_else(|| s.get("DGRAM"));
        let dgram = match dgram_val {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(v) => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field Xicmp.dgram of type bool",
                    go_kind(v)
                ))
            }
        };
        let mut ips = Vec::new();
        match s.get("ips").or_else(|| s.get("IPs")) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Array(arr)) => {
                for (idx, v) in arr.iter().enumerate() {
                    let Some(text) = v.as_str() else {
                        // Go 对 slice 元素报的是 `Xicmp.ips.<下标>`（不带 struct field 前缀）。
                        return Err(format!(
                            "json: cannot unmarshal {} into Xicmp.ips.{} of type string",
                            go_kind(v),
                            idx
                        ));
                    };
                    // 官方 `Xicmp.Build` 用 `netip.ParseAddr`，错误原文直接透传。
                    super::netip::parse_addr(text)?;
                    ips.push(text.to_string());
                }
            }
            Some(v) => {
                return Err(format!(
                    "json: cannot unmarshal {} into Go struct field Xicmp.ips of type []string",
                    go_kind(v)
                ))
            }
        }
        Ok(Self { dgram, ips })
    }

    pub fn ip_addrs(&self) -> Vec<std::net::IpAddr> {
        self.ips
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dgram_and_ips() {
        let v = serde_json::json!({"dgram": true, "ips": ["1.2.3.4", "::1"]});
        let c = XicmpCfg::from_settings(Some(&v)).unwrap();
        assert!(c.dgram);
        assert_eq!(c.ip_addrs().len(), 2);
        // 空 settings 与 null 都合法：dgram=false、ips 空。
        assert!(!XicmpCfg::from_settings(None).unwrap().dgram);
        let c = XicmpCfg::from_settings(Some(&serde_json::json!({}))).unwrap();
        assert!(c.ips.is_empty());
        // 非法 IP 报官方的 netip 文案。
        let err =
            XicmpCfg::from_settings(Some(&serde_json::json!({"ips": ["1.2.3"]}))).unwrap_err();
        assert_eq!(err, "ParseAddr(\"1.2.3\"): IPv4 address too short");
        // Go 的 json 反序列化文案。
        let err = XicmpCfg::from_settings(Some(&serde_json::json!({"dgram": "true"}))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal string into Go struct field Xicmp.dgram of type bool"
        );
        let err =
            XicmpCfg::from_settings(Some(&serde_json::json!({"ips": "1.2.3.4"}))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal string into Go struct field Xicmp.ips of type []string"
        );
    }

    #[test]
    fn go_kind_maps_all_json_types() {
        assert_eq!(go_kind(&serde_json::json!(null)), "null");
        assert_eq!(go_kind(&serde_json::json!(true)), "bool");
        assert_eq!(go_kind(&serde_json::json!(1)), "number");
        assert_eq!(go_kind(&serde_json::json!("s")), "string");
        assert_eq!(go_kind(&serde_json::json!([])), "array");
        assert_eq!(go_kind(&serde_json::json!({})), "object");
    }

    #[test]
    fn from_settings_unwraps_settings_object() {
        // 配置期链校验传入整个 mask 对象（含 type/settings），运行期传入内层 settings。
        let v = serde_json::json!({"type": "xicmp", "settings": {"dgram": true, "ips": ["1.2.3.4", "::1"]}});
        let c = XicmpCfg::from_settings(Some(&v)).unwrap();
        assert!(c.dgram);
        assert_eq!(c.ips, vec!["1.2.3.4", "::1"]);
    }

    #[test]
    fn uppercase_fields_and_null_defaults() {
        // Go encoding/json 字段名大小写不敏感：DGRAM / IPs 也接受。
        let c = XicmpCfg::from_settings(Some(
            &serde_json::json!({"DGRAM": true, "IPs": ["1.2.3.4"]}),
        ))
        .unwrap();
        assert!(c.dgram);
        assert_eq!(c.ips, vec!["1.2.3.4"]);

        // 显式 null 与缺省等价：dgram=false、ips 空。
        let c = XicmpCfg::from_settings(Some(&serde_json::json!({"dgram": null, "ips": null})))
            .unwrap();
        assert!(!c.dgram);
        assert!(c.ips.is_empty());

        // 显式 false 正常解析。
        let c = XicmpCfg::from_settings(Some(&serde_json::json!({"dgram": false}))).unwrap();
        assert!(!c.dgram);
    }

    #[test]
    fn dgram_wrong_type_reports_go_kind() {
        for (val, kind) in [
            (serde_json::json!(1), "number"),
            (serde_json::json!([]), "array"),
            (serde_json::json!({}), "object"),
        ] {
            let err =
                XicmpCfg::from_settings(Some(&serde_json::json!({"dgram": val}))).unwrap_err();
            assert_eq!(
                err,
                format!(
                    "json: cannot unmarshal {kind} into Go struct field Xicmp.dgram of type bool"
                )
            );
        }
    }

    #[test]
    fn ips_non_string_element_reports_index() {
        // slice 元素类型错误带下标，且不带 struct field 前缀（对齐 Go 文案）。
        let err =
            XicmpCfg::from_settings(Some(&serde_json::json!({"ips": ["1.2.3.4", 5]}))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal number into Xicmp.ips.1 of type string"
        );
        let err = XicmpCfg::from_settings(Some(&serde_json::json!({"ips": [{}]}))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal object into Xicmp.ips.0 of type string"
        );
    }

    #[test]
    fn ips_wrong_top_level_type_reports_go_kind() {
        let err = XicmpCfg::from_settings(Some(&serde_json::json!({"ips": 123}))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal number into Go struct field Xicmp.ips of type []string"
        );
        let err = XicmpCfg::from_settings(Some(&serde_json::json!({"ips": {}}))).unwrap_err();
        assert_eq!(
            err,
            "json: cannot unmarshal object into Go struct field Xicmp.ips of type []string"
        );
    }

    #[test]
    fn ips_invalid_addr_passthrough_netip_error() {
        // 官方 Xicmp.Build 直接透传 netip.ParseAddr 错误，前缀锁定输入与引号口径。
        let err =
            XicmpCfg::from_settings(Some(&serde_json::json!({"ips": ["999.1.1.1"]}))).unwrap_err();
        assert!(
            err.starts_with("ParseAddr(\"999.1.1.1\"):"),
            "实际错误: {err}"
        );
        let err =
            XicmpCfg::from_settings(Some(&serde_json::json!({"ips": ["not-an-ip"]}))).unwrap_err();
        assert!(
            err.starts_with("ParseAddr(\"not-an-ip\"):"),
            "实际错误: {err}"
        );
    }

    #[test]
    fn ip_addrs_parses_and_filters_unparseable() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        // 直接构造绕过配置期校验，验证 ip_addrs 对不可解析串的过滤。
        let cfg = XicmpCfg {
            dgram: false,
            ips: vec![
                "1.2.3.4".to_string(),
                "::1".to_string(),
                "not-ip".to_string(),
            ],
        };
        assert_eq!(
            cfg.ip_addrs(),
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
        );
    }
}
