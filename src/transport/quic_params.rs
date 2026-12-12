//! `finalmask.quicParams` 的接收窗口 / 空闲超时映射到 quinn `TransportConfig`。
//!
//! 官方（`transport/internet/hysteria/{dialer,hub}.go`）把 `quicParams` 直接塞进
//! quic-go 的 `quic.Config`：
//!
//! - `InitialStreamReceiveWindow` 缺省 8 MiB、`MaxStreamReceiveWindow` 缺省 8 MiB；
//! - `InitialConnectionReceiveWindow` 缺省 8 MiB × 5/2 = 20 MiB、`MaxConnectionReceiveWindow`
//!   同名缺省；
//! - `MaxIdleTimeout` 缺省 30s；`KeepAlivePeriod` 官方默认不设（注释掉了）。
//!
//! quic-go 的窗口是**自增长上限**（从 Initial 涨到 Max），quinn 的
//! `stream_receive_window` / `receive_window` 是**固定值**、没有自动调谐。这里取
//! 官方 `Max*`（默认值同样是 8 MiB / 20 MiB）作为固定值：等价于官方长连接
//! 稳态下的上限，比取 Initial 更接近官方吞吐；代价是内存占用按上限预留，
//! 且不会像 quic-go 那样在小流量时收缩。

use std::time::Duration;

use crate::config::QuicParams;

/// 官方缺省值。
pub const DEFAULT_STREAM_WINDOW: u64 = 8 << 20; // 8388608
pub const DEFAULT_CONN_WINDOW: u64 = DEFAULT_STREAM_WINDOW * 5 / 2; // 20971520

/// 一份解析好的窗口/超时参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicParamsResolved {
    pub stream_window: u64,
    pub conn_window: u64,
    pub idle_timeout: Duration,
    /// 官方默认不设 keep-alive（`dialer.go` 里那段被注释掉了）。
    pub keep_alive: Option<Duration>,
    /// 官方 `DisablePathMTUDiscovery`：quic-go 关掉 DPLPMTUD；quinn 对应
    /// `mtu_discovery_config(None)`（UDP 载荷固定在下限 MTU 上）。
    pub disable_path_mtu: bool,
}

impl Default for QuicParamsResolved {
    fn default() -> Self {
        Self {
            stream_window: DEFAULT_STREAM_WINDOW,
            conn_window: DEFAULT_CONN_WINDOW,
            idle_timeout: Duration::from_secs(30),
            keep_alive: None,
            disable_path_mtu: false,
        }
    }
}

/// 把 `quicParams` 归一成具体数值（`0`/缺省按官方缺省处理）。
pub fn resolve(q: Option<&QuicParams>) -> QuicParamsResolved {
    let mut out = QuicParamsResolved::default();
    if let Some(q) = q {
        if let Some(v) = q.max_stream_receive_window.filter(|v| *v > 0) {
            out.stream_window = v;
        } else if let Some(v) = q.init_stream_receive_window.filter(|v| *v > 0) {
            // 只给了 Initial：官方此时 Max 仍是缺省 8 MiB；取二者较大值更贴近上限语义。
            out.stream_window = v.max(DEFAULT_STREAM_WINDOW);
        }
        if let Some(v) = q.max_conn_receive_window.filter(|v| *v > 0) {
            out.conn_window = v;
        } else if let Some(v) = q.init_conn_receive_window.filter(|v| *v > 0) {
            out.conn_window = v.max(DEFAULT_CONN_WINDOW);
        }
        if let Some(secs) = q.max_idle_timeout.filter(|v| *v > 0) {
            out.idle_timeout = Duration::from_secs(secs as u64);
        }
        if let Some(secs) = q.keep_alive_period.filter(|v| *v > 0) {
            out.keep_alive = Some(Duration::from_secs(secs as u64));
        }
        out.disable_path_mtu = q.disable_path_mtu_discovery.unwrap_or(false);
    }
    out
}

/// 官方两个端口的 `MaxIncomingStreams` 缺省不同：客户端（quic-go 缺省）100、
/// hysteria/doh 服务端写死 1024（`hub.go:317`）。配置给了 ≥8 的值时两端都用它。
pub fn max_incoming_streams(q: Option<&QuicParams>, default: u64) -> u64 {
    q.and_then(|q| q.max_incoming_streams)
        .filter(|v| *v >= 8)
        .map(|v| v as u64)
        .unwrap_or(default)
}

/// 应用到 quinn 的 `TransportConfig`（窗口 + 空闲超时 + keep-alive）。
pub fn apply(q: Option<&QuicParams>, tc: &mut quinn::TransportConfig) {
    let r = resolve(q);
    if let Ok(v) = quinn::VarInt::from_u64(r.stream_window) {
        tc.stream_receive_window(v);
    }
    if let Ok(v) = quinn::VarInt::from_u64(r.conn_window) {
        tc.receive_window(v);
    }
    if let Ok(t) = quinn::IdleTimeout::try_from(r.idle_timeout) {
        tc.max_idle_timeout(Some(t));
    }
    if let Some(ka) = r.keep_alive {
        tc.keep_alive_interval(Some(ka));
    }
    if r.disable_path_mtu {
        // quinn 的 MTU 发现是「从下限开始向上探」，关掉即固定在下限。
        tc.mtu_discovery_config(None);
    }
}

/// 官方 `QuicParamsConfig` 的字段 → JSON 类型名（Go `encoding/json` 的报错里用）。
/// 顺序无关：调用方按 JSON 文档里的键顺序逐个检查，和 Go 一样「先撞先报」。
fn go_field_type(name: &str) -> Option<(&'static str, &'static str)> {
    Some(match name {
        "congestion" | "bbrProfile" => ("string", "string"),
        "brutalUp" | "brutalDown" => ("conf.Bandwidth", "string"),
        "debug"
        | "brutalDisableLossCompensation"
        | "disablePathMTUDiscovery"
        | "disableChromeParrot"
        | "disableGSO"
        | "disableStatelessReset" => ("bool", "bool"),
        "initStreamReceiveWindow"
        | "maxStreamReceiveWindow"
        | "initConnectionReceiveWindow"
        | "maxConnectionReceiveWindow" => ("uint64", "number"),
        "maxIdleTimeout" | "keepAlivePeriod" | "maxIncomingStreams" => ("int64", "number"),
        _ => return None,
    })
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// 复刻 Go `encoding/json` 的类型错误文案：
/// `json: cannot unmarshal <kind> into Go struct field XDNS.resolvers.<i>.quicConfig.<key> of type <goType>`。
/// `null` 在 Go 里对任何目标类型都合法（置零值），所以放过。
pub fn check_json_types(v: &serde_json::Value, index: usize) -> Result<(), String> {
    let Some(obj) = v.as_object() else {
        return Err(format!(
            "json: cannot unmarshal {} into Go struct field XDNS.resolvers.{index}.quicConfig of type conf.QuicParamsConfig",
            json_kind(v)
        ));
    };
    for (key, val) in obj {
        let Some((go_ty, allowed)) = go_field_type(key) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        let kind = json_kind(val);
        if kind != allowed {
            return Err(format!(
                "json: cannot unmarshal {kind} into Go struct field XDNS.resolvers.{index}.quicConfig.{key} of type {go_ty}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(json: &str) -> QuicParams {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn defaults_match_official() {
        let r = resolve(None);
        assert_eq!(r.stream_window, 8388608);
        assert_eq!(r.conn_window, 20971520);
        assert_eq!(r.idle_timeout, Duration::from_secs(30));
        assert_eq!(r.keep_alive, None);
    }

    #[test]
    fn max_wins_over_init() {
        // 官方把 Initial/Max 分别塞进 quic.Config；quinn 只有一个固定值，取 Max。
        let r = resolve(Some(&q(
            r#"{"initStreamReceiveWindow": 1000000, "maxStreamReceiveWindow": 4000000,
                "initConnectionReceiveWindow": 2000000, "maxConnectionReceiveWindow": 5000000,
                "maxIdleTimeout": 12, "keepAlivePeriod": 7}"#,
        )));
        assert_eq!(r.stream_window, 4000000);
        assert_eq!(r.conn_window, 5000000);
        assert_eq!(r.idle_timeout, Duration::from_secs(12));
        assert_eq!(r.keep_alive, Some(Duration::from_secs(7)));
    }

    #[test]
    fn init_only_keeps_official_max_floor() {
        // 只给 Initial 时，官方 Max 仍缺省 8 MiB / 20 MiB；取较大值。
        let r = resolve(Some(&q(
            r#"{"initStreamReceiveWindow": 1048576, "initConnectionReceiveWindow": 4194304}"#,
        )));
        assert_eq!(r.stream_window, DEFAULT_STREAM_WINDOW);
        assert_eq!(r.conn_window, DEFAULT_CONN_WINDOW);
        let r = resolve(Some(&q(
            r#"{"initStreamReceiveWindow": 16777216, "initConnectionReceiveWindow": 33554432}"#,
        )));
        assert_eq!(r.stream_window, 16777216);
        assert_eq!(r.conn_window, 33554432);
    }

    #[test]
    fn check_json_types_accepts_valid_null_and_unknown() {
        // 合法对象：已知键类型匹配；字段级 null 放过；未知键跳过。
        let v = serde_json::json!({
            "congestion": "bbr",
            "brutalUp": "100mbps",
            "debug": true,
            "maxStreamReceiveWindow": 8388608,
            "maxIdleTimeout": 30,
            "maxIncomingStreams": 1024,
            "unknownKey": 123,
            "keepAlivePeriod": null
        });
        assert!(check_json_types(&v, 0).is_ok());

        // 顶层非对象一律报错，index 透传到字段路径。
        for bad in [
            serde_json::json!([]),
            serde_json::json!("x"),
            serde_json::json!(1),
            serde_json::json!(true),
            serde_json::json!(null),
        ] {
            let err = check_json_types(&bad, 2).unwrap_err();
            assert!(
                err.contains("XDNS.resolvers.2.quicConfig of type conf.QuicParamsConfig"),
                "实际报错：{err}"
            );
        }
    }

    #[test]
    fn check_json_types_reports_go_field_type() {
        // string 字段收到 number
        let v = serde_json::json!({"congestion": 1});
        let err = check_json_types(&v, 1).unwrap_err();
        assert!(err.contains("cannot unmarshal number into"));
        assert!(err.contains("quicConfig.congestion of type string"));
        assert!(err.contains("XDNS.resolvers.1."));

        // conf.Bandwidth 字段收到 number
        let v = serde_json::json!({"brutalUp": 123});
        let err = check_json_types(&v, 0).unwrap_err();
        assert!(err.contains("quicConfig.brutalUp of type conf.Bandwidth"));

        // bool 字段收到 string
        let v = serde_json::json!({"disablePathMTUDiscovery": "yes"});
        let err = check_json_types(&v, 0).unwrap_err();
        assert!(err.contains("quicConfig.disablePathMTUDiscovery of type bool"));

        // uint64 字段收到 string
        let v = serde_json::json!({"maxStreamReceiveWindow": "8m"});
        let err = check_json_types(&v, 0).unwrap_err();
        assert!(err.contains("quicConfig.maxStreamReceiveWindow of type uint64"));

        // int64 字段收到 bool
        let v = serde_json::json!({"maxIdleTimeout": true});
        let err = check_json_types(&v, 0).unwrap_err();
        assert!(err.contains("quicConfig.maxIdleTimeout of type int64"));

        // number 对 number 合法（含整型/浮点）
        let v = serde_json::json!({"maxIncomingStreams": 1024});
        assert!(check_json_types(&v, 0).is_ok());
    }
}

/// 官方 `quic.Transport.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}`
/// 的等价实现：本端生成的源连接 ID 全部为零长度。
///
/// 官方在 `!quicParams.DisableChromeParrot`（**默认**）时启用，用来模仿 Chrome 的
/// QUIC 指纹（源 CID 不带任何可关联字节）。quinn 没内置这个生成器，但
/// `TransportConfig::cid_generator`（`quinn_proto` 直接 re-export）可以挂自定义实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct ZeroLengthCid;

impl quinn_proto::ConnectionIdGenerator for ZeroLengthCid {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        // 零长度：`ConnectionId::new(&[])`。
        quinn_proto::ConnectionId::new(&[])
    }

    fn cid_len(&self) -> usize {
        0
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// 官方 `ChromeParrot: !quicParams.DisableChromeParrot`（缺省为 true）。
pub fn chrome_parrot(q: Option<&QuicParams>) -> bool {
    !q.and_then(|q| q.disable_chrome_parrot).unwrap_or(false)
}

/// 按官方口径给客户端 **Endpoint** 挂上零长度源 CID 生成器。
///
/// 官方改的是 `quic.Transport.ConnectionIDGenerator`（拨号侧的 Transport 对象），
/// 在 quinn 里对应 `EndpointConfig::cid_generator`（作用于该 endpoint 上所有本地 CID）。
/// 服务端不这么做。
pub fn apply_chrome_parrot(q: Option<&QuicParams>, ep: &mut quinn::EndpointConfig) {
    if chrome_parrot(q) {
        ep.cid_generator(|| Box::new(ZeroLengthCid));
    }
}

#[cfg(test)]
mod cid_tests {
    use super::*;
    use quinn_proto::ConnectionIdGenerator as _;

    #[test]
    fn zero_length_cid_matches_chrome_parrot() {
        let mut g = ZeroLengthCid;
        let cid = g.generate_cid();
        assert_eq!(cid.len(), 0, "CID 必须是零长度");
        assert_eq!(g.cid_len(), 0);
        assert!(g.cid_lifetime().is_none());
    }

    #[test]
    fn chrome_parrot_defaults_on() {
        assert!(chrome_parrot(None));
        let off: QuicParams = serde_json::from_str(r#"{"disableChromeParrot": true}"#).unwrap();
        assert!(!chrome_parrot(Some(&off)));
        let on: QuicParams = serde_json::from_str(r#"{"disableChromeParrot": false}"#).unwrap();
        assert!(chrome_parrot(Some(&on)));
    }

    #[test]
    fn disable_path_mtu_toggle_keeps_official_defaults() {
        let on: QuicParams = serde_json::from_str(r#"{"disablePathMTUDiscovery": true}"#).unwrap();
        let off: QuicParams = serde_json::from_str(r#"{}"#).unwrap();
        assert!(resolve(Some(&on)).disable_path_mtu);
        assert!(!resolve(Some(&off)).disable_path_mtu);
        // 该开关不影响窗口/超时缺省。
        let ra = resolve(Some(&on));
        assert_eq!(ra.stream_window, DEFAULT_STREAM_WINDOW);
        assert_eq!(ra.conn_window, DEFAULT_CONN_WINDOW);
        assert_eq!(ra.idle_timeout, Duration::from_secs(30));
        let mut tc = quinn::TransportConfig::default();
        apply(Some(&on), &mut tc);
    }

    #[test]
    fn max_incoming_streams_defaults_per_role() {
        let none: Option<&QuicParams> = None;
        assert_eq!(max_incoming_streams(none, 100), 100);
        assert_eq!(max_incoming_streams(none, 1024), 1024);
        let big: QuicParams = serde_json::from_str(r#"{"maxIncomingStreams":2048}"#).unwrap();
        assert_eq!(max_incoming_streams(Some(&big), 100), 2048);
        // 低于官方下限的值不生效（配置期已报错，运行期再兜一层）。
        let small: QuicParams = serde_json::from_str(r#"{"maxIncomingStreams":4}"#).unwrap();
        assert_eq!(max_incoming_streams(Some(&small), 1024), 1024);
        let zero: QuicParams = serde_json::from_str(r#"{"maxIncomingStreams":0}"#).unwrap();
        assert_eq!(max_incoming_streams(Some(&zero), 1024), 1024);
    }
}
