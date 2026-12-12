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
//! 数据面接入了 `connIdle`（socks 出站 UDP 关联的空闲回收）与 `handshake`
//! （vless / trojan / http / shadowsocks 入站读请求头的读超时，见 `handshake_read`）。
//! `uplinkOnly` / `downlinkOnly` 还没接。入站/出站 TCP 隧道**不做** connIdle 超时：官方虽把这些值交给 `signal.CancelAfterInactivity`，但取消的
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
    let _ = BUFFERS.set(parse_buffers(cfg));
    if buf_readv_enabled() {
        // 官方只是换 readv 读法，线上字节不变；rxray 侧无对应开关，记一行说明。
        crate::log_line(
            crate::LogLevel::Info,
            "common/buf: XRAY_BUF_READV is set but rxray uses tokio buffered reads (no readv path)",
        );
    }
}

fn parse_buffers(cfg: &crate::Config) -> HashMap<u32, i32> {
    let mut map = HashMap::new();
    if let Some(policy) = cfg.policy.as_ref() {
        for (k, lv) in &policy.levels {
            let Ok(level) = k.trim().parse::<u32>() else {
                continue;
            };
            if let Some(b) = lv.buffer_size {
                map.insert(level, b);
            }
        }
    }
    map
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

/// 官方 `proxy/vless/inbound`、`proxy/trojan/server`、`proxy/shadowsocks`、
/// `proxy/http` 在读请求头之前都会 `conn.SetReadDeadline(now + Handshake)`，
/// 也就是「握手阶段的总时长」（超时后连接直接断，access log 记 `i/o timeout`）。
///
/// 实测官方 26.11.9：`policy.levels.0.handshake: 1` 时，vless / trojan / http /
/// shadowsocks 的入站「连上不发字节」都会在 1.0s 后被服务端关闭；socks 入站不受
/// 影响（官方 socks 服务端没有这道 deadline），rxray 照此只给前四个协议加。
/// 另外用 `handshake: 60` + `levels.1.handshake: 1` + 用户 `level: 1` 实测，
/// 官方仍是 60s 才断 —— 说明握手期用的是 **level 0**（认证前还拿不到用户 level），
/// 所以这里固定取 `timeouts(0).handshake`。
pub(crate) fn handshake_timeout() -> Duration {
    timeouts(0).handshake
}

/// 把「握手阶段的一次读」套上 `handshake` 预算：超时返回与 Go `SetReadDeadline`
/// 同文案的 `i/o timeout`。
pub(crate) async fn handshake_read<F, T>(fut: F) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    handshake_read_until(tokio::time::Instant::now() + handshake_timeout(), fut).await
}

/// 同一次握手的绝对截止时间。不能在每个字段/每次 read 后重新 `timeout(handshake)`，
/// 否则对端持续低速发送一个字节就能让握手无限期继续。
pub(crate) async fn handshake_read_until<F, T>(
    deadline: tokio::time::Instant,
    fut: F,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "i/o timeout",
        )),
    }
}

/// 官方 `proxy/dns` 的 `Init`：
/// `h.timeout = policyManager.ForLevel(config.UserLevel).Timeouts.ConnectionIdle`。
/// `override_secs` 是本仓库扩展键 `settings.timeout`（官方忽略未知键）。
pub(crate) fn dns_idle_timeout(level: u32, override_secs: Option<u64>) -> Duration {
    dns_idle_timeout_with(timeouts(level), override_secs)
}

fn dns_idle_timeout_with(t: Timeouts, override_secs: Option<u64>) -> Duration {
    override_secs.map_or(t.conn_idle, Duration::from_secs)
}

/// 官方 `platform.BufferSize = "xray.ray.buffer.size"`（环境变量名
/// `XRAY_RAY_BUFFER_SIZE`）。未设置时返回 `None`。
fn env_buffer_size() -> Option<i64> {
    for name in ["xray.ray.buffer.size", "XRAY_RAY_BUFFER_SIZE"] {
        if let Ok(v) = std::env::var(name) {
            let t = v.trim();
            if t.is_empty() {
                continue;
            }
            return t.parse::<i64>().ok();
        }
    }
    None
}

/// 官方 `features/policy/policy.go` 的 `readDefaultBufferSize`：
///
/// - 环境变量设 0 → `-1`（pipe 不限）；
/// - 没设 → 按架构：arm/mips/mipsle `0`，arm64/mips64/mips64le `4*1024`，
///   其它 `512*1024`；
/// - 其它值按 MB 换算（`值 * 1024 * 1024` 字节，即 1 → 1MB）。
///
/// 返回值是**字节**：`512*1024` 正好等于 `policy.levels.*.bufferSize` 的 512（KB）。
pub(crate) fn default_buffer_size_bytes() -> i32 {
    match env_buffer_size() {
        Some(0) => -1,
        Some(v) => (v.saturating_mul(1024 * 1024)) as i32,
        None => platform_buffer_size_bytes(),
    }
}

fn platform_buffer_size_bytes() -> i32 {
    match std::env::consts::ARCH {
        "arm" | "mips" | "mipsle" => 0,
        "aarch64" | "mips64" | "mips64el" => 4 * 1024,
        _ => 512 * 1024,
    }
}

static BUFFERS: OnceLock<HashMap<u32, i32>> = OnceLock::new();

/// 某个 level 生效的 `bufferSize`（字节）：`policy.levels.*.bufferSize`（KB）换算后优先，
/// 否则取 `XRAY_RAY_BUFFER_SIZE` / 架构默认。
pub(crate) fn buffer_size(level: u32) -> i32 {
    BUFFERS
        .get()
        .and_then(|m| m.get(&level).copied())
        .map(|kb| kb.saturating_mul(1024))
        .unwrap_or_else(default_buffer_size_bytes)
}

/// 官方 `transport/pipe.OptionsFromContext`：`PerConnection >= 0` 时
/// `WithSizeLimit(n)`，`< 0`（`XRAY_RAY_BUFFER_SIZE=0` 那条路径）时
/// `WithoutSizeLimit()`。`tokio::io::duplex` 必须给正的容量，又不预分配，
/// 所以「不限」用一个足够大的上界近似，语义上只剩背压差异。
const PIPE_UNLIMITED: usize = 16 * 1024 * 1024;

fn capacity_of(bytes: i32) -> usize {
    match bytes {
        // 官方 0 表示上限 0：管道不缓冲，写要等读。duplex 至少给 1。
        0 => 1,
        n if n > 0 => n as usize,
        _ => PIPE_UNLIMITED,
    }
}

/// 链接管道的容量（字节），也就是官方 `pipe.WithSizeLimit` 的取值。
/// `policy.levels.*.bufferSize` 与 `XRAY_RAY_BUFFER_SIZE` 都从这里落到数据面。
pub(crate) fn pipe_capacity(level: u32) -> usize {
    capacity_of(buffer_size(level))
}

/// 另外四个只影响官方内部实现路径、线上行为不变的开关，这里留作对照记录
/// （不读取、不改变行为，官方侧也没有额外日志）：
/// - `XRAY_BUF_SPLICE`（`xray.buf.splice`，默认 auto）——只切换 freedom 出站的
///   `splice(2)` 零拷贝读法，字节不变；
/// - `XRAY_VMESS_PADDING`（`xray.vmess.padding`）——只在 `security: none` 这种
///   官方本来就不走 padding 的配置上有差别，正常 `auto/aes128-gcm/chacha20` 一律
///   已加填充；
/// - `XRAY_CONE_DISABLED`（`xray.cone.disabled`）——关掉 full-cone 复用；
///   rxray 的 mux xudp 本来就是「每会话一个 socket」，等价于 cone disabled；
/// - `XRAY_XUDP_SHOW`（`xray.xudp.show`）——只多打一行 globalID 日志。
///
/// `XRAY_BUF_READV`：官方仅用它切换 `common/buf` 的 readv 读法，
/// 不改变任何线上字节。rxray 的读侧是 tokio，没有对应的 readv 开关，
/// 这里只按官方口径读取值（`enable`/`true`）供启动日志与文档对齐。
pub(crate) fn buf_readv_enabled() -> bool {
    for name in ["xray.buf.readv", "XRAY_BUF_READV"] {
        if let Ok(v) = std::env::var(name) {
            let t = v.trim().to_ascii_lowercase();
            return t == "enable" || t == "true";
        }
    }
    false
}

/// `XRAY_XUDP_BASEKEY`：官方 `common/xudp.init.0` 在包初始化阶段解码
/// `RawURLEncoding` 的 32 字节 key，长度不对直接 panic（连子命令都起不来）。
///
/// rxray 的 mux xudp 没有「按入站源地址算 globalID」这层，key 用不到，
/// 但「坏值必须启动失败」这件事是与官方一致的行为，这里照样校验并给出
/// 官方原文 `xray.xudp.basekey: invalid value (BaseKey must be 32 bytes): <raw> len <n>`。
pub(crate) fn xudp_basekey_panic() -> Option<String> {
    let raw = env_flag_value("xray.xudp.basekey", "XRAY_XUDP_BASEKEY")?;
    use base64::Engine as _;
    let t = raw.trim();
    // Go 的 `RawURLEncoding.DecodeString` 遇到尾部残字时返回「已解出的前缀 + 错误」，
    // 官方 panic 里的 len 就是这个前缀长度（如 "short" → 3），这里按同样口径算。
    let (decoded_len, ok) = match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t) {
        Ok(k) => (k.len(), k.len() == 32),
        Err(_) => {
            let n = t.len();
            (
                n / 4 * 3
                    + if n % 4 == 2 {
                        1
                    } else if n % 4 == 3 {
                        2
                    } else {
                        0
                    },
                false,
            )
        }
    };
    if ok {
        return None;
    }
    Some(format!(
        "common/xudp: xray.xudp.basekey: invalid value (BaseKey must be 32 bytes): {raw} len {decoded_len}"
    ))
}

/// 官方 `platform.EnvFlag.GetValue`：先查带点名字，再查规范化的大写名字。
fn env_flag_value(dotted: &str, alt: &str) -> Option<String> {
    std::env::var(dotted)
        .ok()
        .or_else(|| std::env::var(alt).ok())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_of(raw: &str) -> crate::Config {
        serde_json::from_str(raw).expect("配置应能解析")
    }

    #[test]
    fn xudp_basekey_accepts_only_32_bytes() {
        std::env::remove_var("xray.xudp.basekey");
        std::env::remove_var("XRAY_XUDP_BASEKEY");
        assert!(xudp_basekey_panic().is_none());
        // 43 个字符的 RawURLEncoding 正好 32 字节。
        std::env::set_var(
            "XRAY_XUDP_BASEKEY",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        assert!(xudp_basekey_panic().is_none());
        std::env::set_var("XRAY_XUDP_BASEKEY", "short");
        let e = xudp_basekey_panic().unwrap();
        // 官方 `RawURLEncoding.DecodeString("short")` 只解出前 4 个字符的 3 字节。
        assert!(e.starts_with("common/xudp: xray.xudp.basekey:"));
        assert!(e.ends_with("invalid value (BaseKey must be 32 bytes): short len 3"));
        std::env::remove_var("XRAY_XUDP_BASEKEY");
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
    fn buffer_size_defaults_follow_official_rules() {
        // 未设环境变量时按架构：本机是 x86_64/aarch64 之外的常见桌面架构。
        std::env::remove_var("XRAY_RAY_BUFFER_SIZE");
        std::env::remove_var("xray.ray.buffer.size");
        let arch_default = match std::env::consts::ARCH {
            "arm" | "mips" | "mipsle" => 0,
            "aarch64" | "mips64" | "mips64el" => 4 * 1024,
            _ => 512 * 1024,
        };
        assert_eq!(default_buffer_size_bytes(), arch_default);

        // 环境变量单位是 MB：1 → 1024KB，0 → -1（pipe 不限）。
        std::env::set_var("XRAY_RAY_BUFFER_SIZE", "1");
        assert_eq!(default_buffer_size_bytes(), 1024 * 1024);
        std::env::set_var("XRAY_RAY_BUFFER_SIZE", "0");
        assert_eq!(default_buffer_size_bytes(), -1);
        std::env::remove_var("XRAY_RAY_BUFFER_SIZE");
    }

    #[test]
    fn pipe_capacity_maps_official_size_limit() {
        // 正数原样作为上限；0 是「不缓冲」（duplex 至少 1）；-1 是官方的不限。
        assert_eq!(capacity_of(512 * 1024), 512 * 1024);
        assert_eq!(capacity_of(1024 * 1024), 1024 * 1024);
        assert_eq!(capacity_of(0), 1);
        assert_eq!(capacity_of(-1), PIPE_UNLIMITED);
        // 负数一律当「不限」，与官方 `PerConnection < 0` 一致。
        assert_eq!(capacity_of(-17), PIPE_UNLIMITED);
    }

    #[test]
    fn readv_flag_accepts_enable_and_true() {
        std::env::remove_var("XRAY_BUF_READV");
        std::env::remove_var("xray.buf.readv");
        assert!(!buf_readv_enabled());
        std::env::set_var("XRAY_BUF_READV", "enable");
        assert!(buf_readv_enabled());
        std::env::set_var("XRAY_BUF_READV", "true");
        assert!(buf_readv_enabled());
        std::env::set_var("XRAY_BUF_READV", "off");
        assert!(!buf_readv_enabled());
        std::env::remove_var("XRAY_BUF_READV");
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
    fn dns_out_idle_timeout_comes_from_policy_conn_idle() {
        // 官方 `proxy/dns` 取 `policyManager.ForLevel(userLevel).Timeouts.ConnectionIdle`。
        let d = Timeouts::default();
        assert_eq!(dns_idle_timeout_with(d, None), Duration::from_secs(300));
        let l7 = Timeouts {
            conn_idle: Duration::from_secs(7),
            ..Timeouts::default()
        };
        assert_eq!(dns_idle_timeout_with(l7, None), Duration::from_secs(7));
        // 扩展键 `settings.timeout` 优先。
        assert_eq!(dns_idle_timeout_with(l7, Some(11)), Duration::from_secs(11));
        assert_eq!(dns_idle_timeout_with(d, Some(0)), Duration::from_secs(0));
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

#[cfg(test)]
mod policy_parse_buffers_gap_tests {
    use super::*;

    fn cfg_of(raw: &str) -> crate::Config {
        serde_json::from_str(raw).expect("配置应能解析")
    }

    #[test]
    fn parse_buffers_extracts_levels_trims_keys_and_keeps_zero() {
        let cfg = cfg_of(
            r#"{"policy":{"levels":{
            "0":{"bufferSize":16},
            "2":{"bufferSize":32},
            " 3 ":{"bufferSize":64},
            "1":{"connIdle":7},
            "abc":{"bufferSize":99},
            "4":{"bufferSize":0}
        }}}"#,
        );
        let m = parse_buffers(&cfg);
        assert_eq!(m.get(&0), Some(&16));
        assert_eq!(m.get(&2), Some(&32));
        assert_eq!(m.get(&3), Some(&64)); // key 带空白被 trim 后解析
        assert_eq!(m.get(&4), Some(&0)); // 0 也是有效 bufferSize，不应被过滤
        assert_eq!(m.get(&1), None); // 缺 bufferSize 字段的 level 跳过
        assert_eq!(m.len(), 4); // 非法 key 与缺字段条目均不入库
    }

    #[test]
    fn parse_buffers_empty_without_policy_or_levels() {
        assert!(parse_buffers(&cfg_of(r#"{}"#)).is_empty());
        assert!(parse_buffers(&cfg_of(r#"{"policy":{}}"#)).is_empty());
        assert!(parse_buffers(&cfg_of(r#"{"policy":{"levels":null}}"#)).is_empty());
    }
}
