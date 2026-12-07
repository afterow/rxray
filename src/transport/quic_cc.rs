//! QUIC 拥塞控制：官方 `finalmask.quicParams`（`infra/conf.QuicParamsConfig`）的
//! 解析与 quinn 控制器映射。
//!
//! 官方（`transport/internet/hysteria/{hub,dialer}.go`）在连接建立后用 quic-go 的
//! `congestion.UseBBR` / `UseBrutal` 切换控制器；quinn 只允许在**连接创建前**通过
//! `TransportConfig::congestion_controller_factory` 指定，因此这里按本地配置的
//! `brutalUp/Down` 取 `min(up, down)` 作为 brutal 速率（官方是在拿到对端带宽后
//! 才取 min 的。

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{
    BbrConfig, Controller, ControllerFactory, ControllerMetrics, NewRenoConfig,
};
use quinn_proto::RttEstimator;

use crate::config::QuicParams;

/// 官方 `Bandwidth.Bps()`：数字 + 单位，单位缺省按 bit，结果换算成字节/秒。
pub fn parse_bandwidth(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Ok(0);
    }
    let idx = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    // 官方 `strconv.ParseFloat(numStr, 64)` 的错误是**裸 Go 错误**（错误链里没有包名）。
    let num: f64 = t[..idx].parse().map_err(|_| {
        format!(
            "strconv.ParseFloat: parsing \"{}\": invalid syntax",
            &t[..idx]
        )
    })?;
    let unit = t[idx..].trim();
    let mul: u64 = match unit {
        "" | "b" | "bps" => 1,
        "k" | "kb" | "kbps" => 1024,
        "m" | "mb" | "mbps" => 1024 * 1024,
        "g" | "gb" | "gbps" => 1024 * 1024 * 1024,
        "t" | "tb" | "tbps" => 1024u64 * 1024 * 1024 * 1024,
        other => return Err(format!("unsupported unit: {other}")),
    };
    Ok((num * mul as f64) as u64 / 8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbrProfile {
    Conservative,
    Standard,
    Aggressive,
}

/// 运行期拥塞控制计划（对应官方 `internet.QuicParams.Congestion` 的四种取值）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CcPlan {
    Reno,
    Bbr(BbrProfile),
    Brutal {
        rate: u64,
        disable_loss_compensation: bool,
    },
}

const MIN_BRUTAL_BPS: u64 = 65536;

fn bbr_profile(s: &str) -> Result<BbrProfile, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "standard" => Ok(BbrProfile::Standard),
        "conservative" => Ok(BbrProfile::Conservative),
        "aggressive" => Ok(BbrProfile::Aggressive),
        _ => Err("unknown bbr profile".to_string()),
    }
}

/// 官方 `QuicParamsConfig.Build` 的校验顺序与错误文本。
pub fn plan(q: Option<&QuicParams>) -> Result<CcPlan, String> {
    let Some(q) = q else {
        // 官方默认 `bbrProfile: standard` + `congestion: ""` + up/down=0 → BBR。
        return Ok(CcPlan::Bbr(BbrProfile::Standard));
    };
    let profile = bbr_profile(q.bbr_profile.as_deref().unwrap_or(""))?;
    let up = parse_bandwidth(q.brutal_up.as_deref().unwrap_or(""))?;
    let down = parse_bandwidth(q.brutal_down.as_deref().unwrap_or(""))?;
    if up > 0 && up < MIN_BRUTAL_BPS {
        return Err("BrutalUp must be at least 65536 bytes per second".to_string());
    }
    if down > 0 && down < MIN_BRUTAL_BPS {
        return Err("BrutalDown must be at least 65536 bytes per second".to_string());
    }
    let disable = q.brutal_disable_loss_compensation.unwrap_or(false);
    let congestion = q
        .congestion
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match congestion.as_str() {
        "" | "brutal" => {
            if up == 0 || down == 0 {
                Ok(CcPlan::Bbr(profile))
            } else {
                Ok(CcPlan::Brutal {
                    rate: up.min(down),
                    disable_loss_compensation: disable,
                })
            }
        }
        "reno" => Ok(CcPlan::Reno),
        "bbr" => Ok(CcPlan::Bbr(profile)),
        "force-brutal" => {
            if up == 0 {
                return Err("force-brutal requires up".to_string());
            }
            Ok(CcPlan::Brutal {
                rate: up,
                disable_loss_compensation: disable,
            })
        }
        other => Err(format!(
            "unknown congestion control: {other}, valid values: reno, bbr, brutal, force-brutal"
        )),
    }
}

/// 官方 `QuicParamsConfig.Build` 的**全部**配置期校验（`transport_finalmask.go:1218-1276`）：
/// 先 `bbr profile`/带宽单位/下限、再 `congestion` 取值，最后是窗口/超时/流数边界。
/// 错误文案逐字对齐，顺序也一致（多个字段同时非法时先报先出现的那条）。
pub fn validate(q: Option<&QuicParams>) -> Result<(), String> {
    plan(q)?;
    let Some(q) = q else { return Ok(()) };
    for (v, name) in [
        (
            q.init_stream_receive_window.unwrap_or(0),
            "InitStreamReceiveWindow",
        ),
        (
            q.max_stream_receive_window.unwrap_or(0),
            "MaxStreamReceiveWindow",
        ),
        (
            q.init_conn_receive_window.unwrap_or(0),
            "InitConnectionReceiveWindow",
        ),
        (
            q.max_conn_receive_window.unwrap_or(0),
            "MaxConnectionReceiveWindow",
        ),
    ] {
        if v > 0 && v < 16384 {
            return Err(format!("{name} must be at least 16384"));
        }
    }
    let idle = q.max_idle_timeout.unwrap_or(0);
    if idle != 0 && !(4..=120).contains(&idle) {
        return Err("MaxIdleTimeout must be between 4 and 120".to_string());
    }
    let ka = q.keep_alive_period.unwrap_or(0);
    if ka != 0 && !(2..=60).contains(&ka) {
        return Err("KeepAlivePeriod must be between 2 and 60".to_string());
    }
    let mis = q.max_incoming_streams.unwrap_or(0);
    if mis != 0 && mis < 8 {
        return Err("MaxIncomingStreams must be at least 8".to_string());
    }
    Ok(())
}

/// 官方 `dialer.go:206-216`：鉴权通过后拿服务端响应头 `Hysteria-CC-RX`（服务端
/// `BrutalDown`，字节/秒）重建计划 —— 与配置期 `plan()` 的唯一差别是 `"" | "brutal"`
/// 一档的带宽取 `min(local BrutalUp, 对端 down)`，而不是本地 `min(up, down)`。
pub fn plan_with_peer(q: Option<&QuicParams>, peer_down: u64) -> Result<CcPlan, String> {
    let Some(q) = q else {
        return Ok(CcPlan::Bbr(BbrProfile::Standard));
    };
    let profile = bbr_profile(q.bbr_profile.as_deref().unwrap_or(""))?;
    let up = parse_bandwidth(q.brutal_up.as_deref().unwrap_or(""))?;
    let disable = q.brutal_disable_loss_compensation.unwrap_or(false);
    let congestion = q
        .congestion
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match congestion.as_str() {
        "" | "brutal" => {
            if up == 0 || peer_down == 0 {
                Ok(CcPlan::Bbr(profile))
            } else {
                Ok(CcPlan::Brutal {
                    rate: up.min(peer_down).max(MIN_BRUTAL_BPS),
                    disable_loss_compensation: disable,
                })
            }
        }
        "force-brutal" => {
            if up == 0 {
                return Err("force-brutal requires up".to_string());
            }
            Ok(CcPlan::Brutal {
                rate: up,
                disable_loss_compensation: disable,
            })
        }
        // reno/bbr 与配置期一致，直接复用。
        _ => plan(Some(q)),
    }
}

impl Default for CcPlan {
    fn default() -> Self {
        // 官方无 quicParams 时的等价档：BBR(standard)。
        CcPlan::Bbr(BbrProfile::Standard)
    }
}

impl CcPlan {
    /// 建 `TransportConfig` 时用：把计划落成 quinn 的控制器工厂。
    pub fn factory(&self) -> Arc<dyn ControllerFactory + Send + Sync> {
        match self {
            CcPlan::Reno => Arc::new(NewRenoConfig::default()),
            CcPlan::Bbr(profile) => {
                // quinn 的 BBR 没有 profile 概念，这里用初始窗口近似官方三档
                // （standard 取 quinn 默认 10×MTU，conservative 4×，aggressive 20×）。
                let mtu = 1200u64;
                let mut cfg = BbrConfig::default();
                cfg.initial_window(match profile {
                    BbrProfile::Conservative => 4 * mtu,
                    BbrProfile::Standard => 10 * mtu,
                    BbrProfile::Aggressive => 20 * mtu,
                });
                Arc::new(cfg)
            }
            CcPlan::Brutal {
                rate,
                disable_loss_compensation,
            } => Arc::new(BrutalConfig::new(*rate, *disable_loss_compensation)),
        }
    }

    /// 仅用于启动日志（官方同位置不打日志，但这里要能自证生效档位）。
    pub fn describe(&self) -> String {
        match self {
            CcPlan::Reno => "reno".to_string(),
            CcPlan::Bbr(p) => format!(
                "bbr({})",
                match p {
                    BbrProfile::Conservative => "conservative",
                    BbrProfile::Standard => "standard",
                    BbrProfile::Aggressive => "aggressive",
                }
            ),
            CcPlan::Brutal {
                rate,
                disable_loss_compensation,
            } => format!(
                "brutal({rate} B/s{})",
                if *disable_loss_compensation {
                    ", loss-compensation off"
                } else {
                    ""
                }
            ),
        }
    }

    /// 官方 cc 头里放的是 `BrutalDown`（字节/秒），与是否真的用 brutal 无关。
    pub fn down_bytes_per_second(&self) -> u64 {
        match self {
            CcPlan::Brutal { rate, .. } => *rate,
            _ => 0,
        }
    }
}

/// brutal 的窗口公式：`rate × srtt`（BDP），开了 loss compensation 时再被
/// `ack_rate × srtt` 压住，避免把窗口顶到链路容量以上。
pub fn brutal_window(
    rate: u64,
    srtt: Duration,
    min_window: u64,
    ack_rate: Option<u64>,
    disable_loss_compensation: bool,
) -> u64 {
    let secs = srtt.as_secs_f64().max(0.001);
    let bdp = (rate as f64 * secs) as u64;
    let mut w = bdp.max(min_window);
    if !disable_loss_compensation {
        if let Some(a) = ack_rate.filter(|a| *a > 0) {
            let cap = (a as f64 * secs) as u64;
            w = w.min(cap.max(min_window));
        }
    }
    w
}

#[derive(Clone)]
pub struct BrutalConfig {
    rate: u64,
    disable_loss_compensation: bool,
}

impl BrutalConfig {
    pub fn new(rate: u64, disable_loss_compensation: bool) -> Self {
        Self {
            rate: rate.max(MIN_BRUTAL_BPS),
            disable_loss_compensation,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mtu = u64::from(current_mtu.max(576));
        Box::new(Brutal {
            rate: self.rate,
            disable_loss_compensation: self.disable_loss_compensation,
            window: (self.rate / 10).max(2 * mtu),
            min_window: 2 * mtu,
            srtt: Duration::from_millis(100),
            ack_bytes: 0,
            batch_start: now,
            last_ack_rate: 0,
            mtu: current_mtu,
        })
    }
}

/// 官方 quic-go brutal 的等价实现：窗口钉在 `rate × srtt`，丢包不降速，
/// 可选 loss compensation（按实际 ack 速率压窗口）。
#[derive(Clone)]
struct Brutal {
    rate: u64,
    disable_loss_compensation: bool,
    window: u64,
    min_window: u64,
    srtt: Duration,
    ack_bytes: u64,
    batch_start: Instant,
    last_ack_rate: u64,
    mtu: u16,
}

impl Brutal {
    fn refresh(&mut self, ack_rate: Option<u64>) {
        self.window = brutal_window(
            self.rate,
            self.srtt,
            self.min_window,
            ack_rate,
            self.disable_loss_compensation,
        );
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.srtt = rtt.get().max(Duration::from_millis(1));
        self.ack_bytes = self.ack_bytes.saturating_add(bytes);
        self.refresh(Some(self.last_ack_rate).filter(|r| *r > 0));
        let _ = now;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        let elapsed = now.saturating_duration_since(self.batch_start);
        if elapsed >= self.srtt && self.ack_bytes > 0 {
            let rate = (self.ack_bytes as f64 / elapsed.as_secs_f64()) as u64;
            self.last_ack_rate = rate;
            self.ack_bytes = 0;
            self.batch_start = now;
            self.refresh(Some(rate));
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        _lost_bytes: u64,
    ) {
        // brutal 的核心语义：随机丢包不改窗口。开了 loss compensation 时按最近的
        // ack 速率压一次，等价于官方 `brutal` 的补偿分支。
        if !self.disable_loss_compensation && self.last_ack_rate > 0 {
            self.refresh(Some(self.last_ack_rate));
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.min_window = 2 * u64::from(new_mtu.max(576));
        self.refresh(None);
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> ControllerMetrics {
        let secs = self.srtt.as_secs_f64().max(0.001);
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window;
        m.ssthresh = None;
        m.pacing_rate = Some((self.window as f64 / secs * 8.0) as u64);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(json: &str) -> QuicParams {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn bandwidth_units_match_official() {
        assert_eq!(parse_bandwidth("").unwrap(), 0);
        assert_eq!(parse_bandwidth("1048576 bps").unwrap(), 131072);
        assert_eq!(parse_bandwidth("100 mbps").unwrap(), 13_107_200);
        assert_eq!(parse_bandwidth("1gbps").unwrap(), 134_217_728);
        assert_eq!(parse_bandwidth("0.5 mbps").unwrap(), 65_536);
        assert!(parse_bandwidth("100 xyz")
            .unwrap_err()
            .contains("unsupported unit"));
    }

    #[test]
    fn plan_defaults_to_bbr_standard() {
        assert_eq!(plan(None).unwrap(), CcPlan::Bbr(BbrProfile::Standard));
    }

    #[test]
    fn plan_matches_official_validation() {
        // 没配 brutalUp/Down → 退 BBR（官方 `"" | "brutal"` 分支）。
        assert_eq!(
            plan(Some(&q(r#"{"congestion":"brutal"}"#))).unwrap(),
            CcPlan::Bbr(BbrProfile::Standard)
        );
        // 两档都配齐 → brutal(min(up, down))。
        assert_eq!(
            plan(Some(&q(
                r#"{"congestion":"brutal","brutalUp":"1 mbps","brutalDown":"2 mbps"}"#
            )))
            .unwrap(),
            CcPlan::Brutal {
                rate: 131_072,
                disable_loss_compensation: false
            }
        );
        assert_eq!(
            plan(Some(&q(r#"{"congestion":"reno"}"#))).unwrap(),
            CcPlan::Reno
        );
        assert_eq!(
            plan(Some(&q(
                r#"{"congestion":"bbr","bbrProfile":"aggressive"}"#
            )))
            .unwrap(),
            CcPlan::Bbr(BbrProfile::Aggressive)
        );
        assert_eq!(
            plan(Some(&q(
                r#"{"congestion":"force-brutal","brutalUp":"2 mbps"}"#
            )))
            .unwrap(),
            CcPlan::Brutal {
                rate: 262_144,
                disable_loss_compensation: false
            }
        );
        assert_eq!(
            plan(Some(&q(r#"{"congestion":"force-brutal"}"#))).unwrap_err(),
            "force-brutal requires up"
        );
        assert_eq!(
            plan(Some(&q(r#"{"brutalUp":"8 kbps"}"#))).unwrap_err(),
            "BrutalUp must be at least 65536 bytes per second"
        );
        assert_eq!(
            plan(Some(&q(r#"{"bbrProfile":"turbo"}"#))).unwrap_err(),
            "unknown bbr profile"
        );
        assert!(plan(Some(&q(r#"{"congestion":"cubic"}"#)))
            .unwrap_err()
            .starts_with("unknown congestion control: cubic"));
    }

    #[test]
    fn brutal_window_is_bdp_and_compensates() {
        let srtt = Duration::from_millis(20);
        // 1MB/s × 20ms ≈ 20KB
        let w = brutal_window(1_048_576, srtt, 2400, None, false);
        assert_eq!(w, 20_971);
        // ack_rate 只有一半时，窗口被压到 10KB 左右。
        let w = brutal_window(1_048_576, srtt, 2400, Some(524_288), false);
        assert_eq!(w, 10_485);
        // 关掉 loss compensation 时不受 ack_rate 影响。
        let w = brutal_window(1_048_576, srtt, 2400, Some(524_288), true);
        assert_eq!(w, 20_971);
        // 下限永远不低于 2×MTU。
        let w = brutal_window(65_536, Duration::from_millis(1), 2400, None, false);
        assert_eq!(w, 2400);
    }

    #[test]
    fn brutal_controller_keeps_window_on_loss() {
        let cfg = Arc::new(BrutalConfig::new(1_048_576, true));
        let mut c = cfg.build(Instant::now(), 1200);
        let w0 = c.window();
        c.on_congestion_event(Instant::now(), Instant::now(), false, 1200);
        assert_eq!(c.window(), w0, "brutal must not back off on loss");
        assert!(c.initial_window() >= 2 * 1200);
    }

    #[test]
    fn peer_down_drives_brutal_rate() {
        let q = q(r#"{"congestion":"brutal","brutalUp":"10 mbps","brutalDown":"20 mbps"}"#);
        // 对端只通告 5 mbps → 取 min(10, 5)
        assert_eq!(
            plan_with_peer(Some(&q), 5 * 1024 * 1024 / 8).unwrap(),
            CcPlan::Brutal {
                rate: 5 * 1024 * 1024 / 8,
                disable_loss_compensation: false
            }
        );
        // 对端没开 brutal（down=0）→ 落 BBR
        assert_eq!(
            plan_with_peer(Some(&q), 0).unwrap(),
            CcPlan::Bbr(BbrProfile::Standard)
        );
        // 对端更高 → 仍受本地 BrutalUp 限制
        assert_eq!(
            plan_with_peer(Some(&q), 100 * 1024 * 1024).unwrap(),
            CcPlan::Brutal {
                rate: 10 * 1024 * 1024 / 8,
                disable_loss_compensation: false
            }
        );
    }

    #[test]
    fn peer_down_ignored_by_force_brutal() {
        let q = q(r#"{"congestion":"force-brutal","brutalUp":"3 mbps"}"#);
        assert_eq!(
            plan_with_peer(Some(&q), 0).unwrap(),
            CcPlan::Brutal {
                rate: 3 * 1024 * 1024 / 8,
                disable_loss_compensation: false
            }
        );
    }

    #[test]
    fn validate_reports_official_bounds_in_order() {
        // 窗口下限 16384（每项各一例，文案逐字对齐）
        for (json, msg) in [
            (
                r#"{"initStreamReceiveWindow":8192}"#,
                "InitStreamReceiveWindow must be at least 16384",
            ),
            (
                r#"{"maxStreamReceiveWindow":10000}"#,
                "MaxStreamReceiveWindow must be at least 16384",
            ),
            (
                r#"{"initConnectionReceiveWindow":8000}"#,
                "InitConnectionReceiveWindow must be at least 16384",
            ),
            (
                r#"{"maxConnectionReceiveWindow":16000}"#,
                "MaxConnectionReceiveWindow must be at least 16384",
            ),
            (
                r#"{"maxIdleTimeout":3}"#,
                "MaxIdleTimeout must be between 4 and 120",
            ),
            (
                r#"{"maxIdleTimeout":121}"#,
                "MaxIdleTimeout must be between 4 and 120",
            ),
            (
                r#"{"keepAlivePeriod":1}"#,
                "KeepAlivePeriod must be between 2 and 60",
            ),
            (
                r#"{"keepAlivePeriod":61}"#,
                "KeepAlivePeriod must be between 2 and 60",
            ),
            (
                r#"{"maxIncomingStreams":7}"#,
                "MaxIncomingStreams must be at least 8",
            ),
        ] {
            let qq = q(json);
            assert_eq!(validate(Some(&qq)).unwrap_err(), msg, "{json}");
        }
        // 边界值本身合法。
        let ok = q(
            r#"{"initStreamReceiveWindow":16384,"maxStreamReceiveWindow":16384,"initConnectionReceiveWindow":16384,"maxConnectionReceiveWindow":16384,"maxIdleTimeout":4,"keepAlivePeriod":60,"maxIncomingStreams":8}"#,
        );
        assert!(validate(Some(&ok)).is_ok());
        // 0 表示「用官方缺省」，不校验。
        let zeros = q(
            r#"{"initStreamReceiveWindow":0,"maxIdleTimeout":0,"keepAlivePeriod":0,"maxIncomingStreams":0}"#,
        );
        assert!(validate(Some(&zeros)).is_ok());
        assert!(validate(None).is_ok());
        // 拥塞档的错误先报（与官方 Build 的顺序一致）。
        let both = q(r#"{"congestion":"cubic","maxIdleTimeout":3}"#);
        assert_eq!(
            validate(Some(&both)).unwrap_err(),
            "unknown congestion control: cubic, valid values: reno, bbr, brutal, force-brutal"
        );
    }
}
