//! `policy.levels` 的超时策略：官方 `features/policy/policy.go` 的 `SessionDefault()`
//! 与 `Timeout`。
//!
//! 官方默认值（`SessionDefault()`）：
//! - `Handshake` = 60s（注释说明对齐 nginx `client_header_timeout`）
//! - `ConnectionIdle` = 300s
//! - `UplinkOnly` / `DownlinkOnly` = 1s
//!
//! 配置里 `policy.levels.<level>` 写了哪个字段就覆盖哪个，其余取默认。
//!
//! 数据面只接入了 `connIdle`（socks 出站 UDP 关联的空闲回收）。入站/出站 TCP
//! 隧道**不做**超时：官方虽把这些值交给 `signal.CancelAfterInactivity`，但取消的
//! context 打断不了阻塞中的 `io.Reader.Read`，实测官方在 `connIdle: 1` 下静置 2.5s
//! 后照样收发（`testenv/e2e/policy_conn_idle_e2e.py` 有官方对照），所以再做一个
//! 「静置就断」的超时反而是与官方不一致的行为。

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

/// 某个 level 的超时。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    pub handshake: Duration,
    pub conn_idle: Duration,
    pub uplink_only: Duration,
    pub downlink_only: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(60),
            conn_idle: Duration::from_secs(300),
            uplink_only: Duration::from_secs(1),
            downlink_only: Duration::from_secs(1),
        }
    }
}

static LEVELS: OnceLock<HashMap<u32, Timeouts>> = OnceLock::new();

/// 启动时按配置装一层（`boot` 里调用；没装之前一律取默认值）。
pub(crate) fn install(cfg: &crate::Config) {
    let _ = LEVELS.set(parse_levels(cfg));
}

/// 把 `policy.levels` 解析成 `level -> Timeouts`（未写的字段取官方默认）。
fn parse_levels(cfg: &crate::Config) -> HashMap<u32, Timeouts> {
    let mut map = HashMap::new();
    if let Some(policy) = cfg.policy.as_ref() {
        for (k, lv) in &policy.levels {
            let Ok(level) = k.trim().parse::<u32>() else {
                // 官方 `strconv.Atoi` 失败时该条被忽略。
                continue;
            };
            let d = Timeouts::default();
            map.insert(
                level,
                Timeouts {
                    handshake: lv
                        .handshake
                        .map_or(d.handshake, |s| Duration::from_secs(s.into())),
                    conn_idle: lv
                        .conn_idle
                        .map_or(d.conn_idle, |s| Duration::from_secs(s.into())),
                    uplink_only: lv
                        .uplink_only
                        .map_or(d.uplink_only, |s| Duration::from_secs(s.into())),
                    downlink_only: lv
                        .downlink_only
                        .map_or(d.downlink_only, |s| Duration::from_secs(s.into())),
                },
            );
        }
    }
    map
}

/// 取某个 level 的超时；没配就退回官方默认。
pub(crate) fn timeouts(level: u32) -> Timeouts {
    LEVELS
        .get()
        .and_then(|m| m.get(&level).copied())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_of(raw: &str) -> crate::Config {
        serde_json::from_str(raw).expect("配置应能解析")
    }

    #[test]
    fn defaults_match_official_session_default() {
        let d = Timeouts::default();
        assert_eq!(d.handshake, Duration::from_secs(60));
        assert_eq!(d.conn_idle, Duration::from_secs(300));
        assert_eq!(d.uplink_only, Duration::from_secs(1));
        assert_eq!(d.downlink_only, Duration::from_secs(1));
    }

    #[test]
    fn levels_override_one_by_one() {
        let cfg = cfg_of(
            r#"{"policy":{"levels":{"0":{"connIdle":7},"1":{"handshake":3,"uplinkOnly":9,"downlinkOnly":9,"bufferSize":16}}}}"#,
        );
        let m = parse_levels(&cfg);
        let l0 = m[&0];
        assert_eq!(l0.conn_idle, Duration::from_secs(7));
        assert_eq!(l0.handshake, Duration::from_secs(60));
        assert_eq!(l0.uplink_only, Duration::from_secs(1));
        let l1 = m[&1];
        assert_eq!(l1.handshake, Duration::from_secs(3));
        assert_eq!(l1.conn_idle, Duration::from_secs(300));
        assert_eq!(l1.uplink_only, Duration::from_secs(9));
    }

    #[test]
    fn non_numeric_level_key_is_ignored() {
        let cfg = cfg_of(r#"{"policy":{"levels":{"abc":{"connIdle":7}}}}"#);
        assert!(parse_levels(&cfg).is_empty());
    }

    #[test]
    fn no_policy_means_no_override() {
        assert!(parse_levels(&cfg_of(r#"{}"#)).is_empty());
        assert!(parse_levels(&cfg_of(r#"{"policy":{"levels":null}}"#)).is_empty());
    }
}
