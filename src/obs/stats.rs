//! 流量计数器，沿用 xray 的命名方式
//! （`inbound>>>tag>>>traffic>>>uplink` / `outbound>>>tag>>>traffic>>>downlink`）。

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// `policy.system.stats*` 开关。默认开启：除非配置显式关掉某个方向，
/// rxray 一直计数（官方只在写了 `stats` 时才建计数器，
/// 而真实配置以及 v2rayN 都会写）。
static IN_UP: AtomicBool = AtomicBool::new(true);
static IN_DOWN: AtomicBool = AtomicBool::new(true);
static OUT_UP: AtomicBool = AtomicBool::new(true);
static OUT_DOWN: AtomicBool = AtomicBool::new(true);

/// 应用 `policy.system.{statsInbound,statsOutbound}{Uplink,Downlink}`。
pub fn configure(cfg: &crate::config::Config) {
    let sys = cfg.policy.as_ref().and_then(|p| p.system.as_ref());
    let flag = |v: Option<bool>| v.unwrap_or(true);
    IN_UP.store(
        flag(sys.and_then(|s| s.stats_inbound_uplink)),
        Ordering::Relaxed,
    );
    IN_DOWN.store(
        flag(sys.and_then(|s| s.stats_inbound_downlink)),
        Ordering::Relaxed,
    );
    OUT_UP.store(
        flag(sys.and_then(|s| s.stats_outbound_uplink)),
        Ordering::Relaxed,
    );
    OUT_DOWN.store(
        flag(sys.and_then(|s| s.stats_outbound_downlink)),
        Ordering::Relaxed,
    );
    configure_levels(cfg);
}

#[derive(Default)]
struct Counter {
    uplink: AtomicU64,
    downlink: AtomicU64,
}

static STATS: OnceLock<Mutex<HashMap<String, Counter>>> = OnceLock::new();

fn map() -> &'static Mutex<HashMap<String, Counter>> {
    STATS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn record(scope: &str, tag: &str, up: u64, down: u64) {
    let (allow_up, allow_down) = match scope {
        "inbound" => (
            IN_UP.load(Ordering::Relaxed),
            IN_DOWN.load(Ordering::Relaxed),
        ),
        "outbound" => (
            OUT_UP.load(Ordering::Relaxed),
            OUT_DOWN.load(Ordering::Relaxed),
        ),
        _ => (true, true),
    };
    if (up == 0 || !allow_up) && (down == 0 || !allow_down) {
        return;
    }
    let key = format!("{scope}>>>{tag}");
    let mut m = map().lock_ok();
    let c = m.entry(key).or_default();
    if up > 0 && allow_up {
        c.uplink.fetch_add(up, Ordering::Relaxed);
    }
    if down > 0 && allow_down {
        c.downlink.fetch_add(down, Ordering::Relaxed);
    }
}

/// 启动期官方 `app/stats: create new counter inbound>>><tag>>>traffic>>><dir>`（Debug）。
pub fn announce_inbound(tag: &str) {
    // 官方 `app/stats` 的 `RegisterCounter` 真的把计数器放进内存统计表，
    // 所以 `api statsquery` 在零流量时也能列出这两条（value 缺省即 0）。
    {
        let mut m = map().lock_ok();
        m.entry(format!("inbound>>>{tag}")).or_default();
    }
    for (dir, on) in [
        ("uplink", IN_UP.load(Ordering::Relaxed)),
        ("downlink", IN_DOWN.load(Ordering::Relaxed)),
    ] {
        if on {
            crate::log_line(
                crate::LogLevel::Debug,
                &format!("app/stats: create new counter inbound>>>{tag}>>>traffic>>>{dir}"),
            );
        }
    }
}

/// 启动期官方 `app/stats: create new counter outbound>>><tag>>>traffic>>><dir>`（Debug）。
pub fn announce_outbound(tag: &str) {
    // 官方启动期就把 outbound 的 counter 也注册进统计表：零流量时
    // `api statsquery` 同样能列出 `outbound>>><tag>>>traffic>>>{uplink,downlink}`
    // （实测 26.11.9，value 缺省）。
    {
        let mut m = map().lock_ok();
        m.entry(format!("outbound>>>{tag}")).or_default();
    }
    for (dir, on) in [
        ("uplink", OUT_UP.load(Ordering::Relaxed)),
        ("downlink", OUT_DOWN.load(Ordering::Relaxed)),
    ] {
        if on {
            crate::log_line(
                crate::LogLevel::Debug,
                &format!("app/stats: create new counter outbound>>>{tag}>>>traffic>>>{dir}"),
            );
        }
    }
}

/// 由 transport 层自记账的入站 tag（见 [`mark_inbound_transport_metered`]）。
static TRANSPORT_METERED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

fn transport_metered() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    TRANSPORT_METERED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// 声明某个入站的流量由 transport 层自己记账。
///
/// 官方 `stat.CounterConnection` 包在 transport 连接上，所以
/// `inbound>>>tag>>>traffic>>>uplink/downlink` 记的是 socket 上的**原始字节**。
/// socks/http/vless/vmess/trojan 的协议头是明文，dispatcher 按「头 + payload」
/// 记账与之一致；shadowsocks 是加密协议，原始字节里有 salt、AEAD tag 和随机
/// padding，解密后的 payload 层还原不出来，只能回到 socket 层计数。
pub fn mark_inbound_transport_metered(tag: &str) {
    transport_metered().lock_ok().insert(tag.to_string());
}

pub fn add_inbound(tag: &str, up: u64, down: u64) {
    if transport_metered().lock_ok().contains(tag) {
        return;
    }
    record("inbound", tag, up, down);
}

/// 跳过「是否 transport 层记账」那层判断直接累加，给 transport 层的计数器用。
pub fn add_inbound_raw(tag: &str, up: u64, down: u64) {
    record("inbound", tag, up, down);
}

/// 出站连接的实时计量：包在 transport 连接上，写=上行、读=下行，每块立即入库。
///
/// 官方在 `app/dispatcher` 的 `getLink` 上给 link 套 `SizeStatWriter`，所以数值是
/// 实时的（长连接期间 `api statsquery` 就能看到）。vmess / shadowsocks 这类加密
/// 出站的协议开销（长度字段、AEAD tag、随机 padding）在 payload 层算不出来，
/// 只能包在 socket 上数。包完记得别再在连接结束时补一遍，否则双计。
pub struct OutMetered<S> {
    inner: S,
    tag: String,
}

pub fn outbound_meter<S>(inner: S, tag: &str) -> OutMetered<S> {
    OutMetered {
        inner,
        tag: tag.to_string(),
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for OutMetered<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                add_outbound(&this.tag, 0, n as u64);
            }
        }
        r
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for OutMetered<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let r = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            if *n > 0 {
                add_outbound(&this.tag, *n as u64, 0);
            }
        }
        r
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub fn add_outbound(tag: &str, up: u64, down: u64) {
    record("outbound", tag, up, down);
}

/// 匹配 xray 风格模式的 `(name, value)` 列表；空模式匹配全部。
pub fn query(pattern: &str, reset: bool) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut m = map().lock_ok();
    for (key, c) in m.iter_mut() {
        let up_name = format!("{key}>>>traffic>>>uplink");
        let down_name = format!("{key}>>>traffic>>>downlink");
        if !pattern.is_empty() && !up_name.contains(pattern) {
            continue;
        }
        if reset {
            out.push((up_name, c.uplink.swap(0, Ordering::Relaxed)));
            out.push((down_name, c.downlink.swap(0, Ordering::Relaxed)));
        } else {
            out.push((up_name, c.uplink.load(Ordering::Relaxed)));
            out.push((down_name, c.downlink.load(Ordering::Relaxed)));
        }
    }
    out.sort();
    out
}

/// 每个计数器的 `(scope, tag, uplink, downlink)`，供 `/debug/vars` 使用。
pub fn visit() -> Vec<(String, String, u64, u64)> {
    let m = map().lock_ok();
    let mut out = Vec::new();
    for (key, c) in m.iter() {
        let Some((scope, tag)) = key.split_once(">>>") else {
            continue;
        };
        out.push((
            scope.to_string(),
            tag.to_string(),
            c.uplink.load(Ordering::Relaxed),
            c.downlink.load(Ordering::Relaxed),
        ));
    }
    out.sort();
    out
}

pub fn get(name: &str, reset: bool) -> Option<u64> {
    if name.is_empty() {
        return None;
    }
    let mut m = map().lock_ok();
    for (key, c) in m.iter_mut() {
        // 必须以 `key>>>traffic>>>` 为边界，避免 tag 前缀冲突
        // （如 `web` 误匹配 `web2` 的统计名；旧写法还会让命中结果随 HashMap
        // 遍历顺序不确定）。
        let traffic_prefix = format!("{key}>>>traffic>>>");
        if !name.starts_with(&traffic_prefix) {
            continue;
        }
        if name.contains("uplink") {
            return Some(if reset {
                c.uplink.swap(0, Ordering::Relaxed)
            } else {
                c.uplink.load(Ordering::Relaxed)
            });
        }
        if name.contains("downlink") {
            return Some(if reset {
                c.downlink.swap(0, Ordering::Relaxed)
            } else {
                c.downlink.load(Ordering::Relaxed)
            });
        }
    }
    Some(0)
}

// ---------------------------------------------------------------------------
// 内层字节计量（user 流量）
//
// 官方在 `dispatcher::getLink` 处给 inbound/outbound link 套 `SizeStatWriter`
// / `TimeoutWrapperReader`，统计的是**解密后**的内层字节。我们在协议头解析
// 完之后、真正转发之前包一层 `Metered`，读=下行、写=上行；由 `MeterGuard`
// 在连接结束时一次性入库（Drop 覆盖 udp / mux / tcp 所有分支）。
// ---------------------------------------------------------------------------

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct MeterInner {
    /// `user>>>email`
    key: String,
    up_on: bool,
    down_on: bool,
}

pub struct Metered<S> {
    inner: S,
    meter: Arc<MeterInner>,
}

/// 包一层计数流。计数是**实时**的（官方 `SizeStatWriter` 每写一次就累加），
/// 所以下载过程中 `statsquery` 就能看到数值，而不是等连接结束。
pub fn meter<S>(inner: S, email: String, level: u32) -> Metered<S> {
    let f = flags_of(level);
    let meter = Arc::new(MeterInner {
        key: format!("user>>>{email}"),
        up_on: f.uplink && !email.is_empty(),
        down_on: f.downlink && !email.is_empty(),
    });
    Metered { inner, meter }
}

/// 直接给某个 counter 键累加（已判断过开关，避免每块再次加锁查 level）。
fn bump_key(key: &str, up: u64, down: u64) {
    let mut m = map().lock_ok();
    let c = m.entry(key.to_string()).or_default();
    if up > 0 {
        c.uplink.fetch_add(up, Ordering::Relaxed);
    }
    if down > 0 {
        c.downlink.fetch_add(down, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len().saturating_sub(before);
            // 从对端读到的字节 = 客户端上行（uplink）。
            if n > 0 && this.meter.up_on {
                bump_key(&this.meter.key, n as u64, 0);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            // 写给对端的字节 = 客户端下行（downlink）。
            if *n > 0 && this.meter.down_on {
                bump_key(&this.meter.key, 0, *n as u64);
            }
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// user 级统计（官方 `app/dispatcher/default.go::getLink` 口径）
//
// 只有 `policy.levels.<level>.statsUserUplink/Downlink/Online` 打开时才会
// 注册对应的计数器/在线表；默认全关（Go 的 bool 零值）。名字固定为
// `user>>>email>>>traffic>>>uplink|downlink` 与 `user>>>email>>>online`。
// ---------------------------------------------------------------------------

/// 入站账号（官方 `protocol.MemoryUser`）：uuid + email + level。
#[derive(Clone, Debug)]
pub struct InboundUser {
    pub uuid: [u8; 16],
    pub email: String,
    pub level: u32,
    /// vmess 用户 `security` 的原始配置值（小写）：`auto`/`none`/`zero`/`aes-128-gcm`/
    /// `chacha20-poly1305`；vless 用户为 `None`。官方在 `AsAccount()` 里就把它归一成
    /// 具体枚举（`GetSecurityType`），所以 `inbounduser` 输出的是归一后的值。
    pub security: Option<String>,
    /// vmess 用户 `experiments`（官方 `Account.TestsEnabled`）。
    pub experiments: Option<String>,
    /// vless 入站用户的 `reverse.tag`（官方 `xray.proxy.vless.Reverse.Tag`）：
    /// 只有非空才允许用 `rvs` 命令建反向通道，否则 `GetReverse` 直接拒。
    pub reverse: Option<String>,
}

#[derive(Debug, Clone, Copy, Default)]
struct UserFlags {
    uplink: bool,
    downlink: bool,
    online: bool,
}

static LEVELS: OnceLock<Mutex<HashMap<u32, UserFlags>>> = OnceLock::new();

fn levels() -> &'static Mutex<HashMap<u32, UserFlags>> {
    LEVELS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 解析 `policy.levels`；level 键非法时静默跳过（官方 conf 层报错，但服务器
/// 已经成功起来了，不值得为统计开关把进程拉挂）。
fn configure_levels(cfg: &crate::config::Config) {
    let mut m = levels().lock_ok();
    m.clear();
    let Some(policy) = cfg.policy.as_ref() else {
        return;
    };
    for (k, v) in policy.levels.iter() {
        let Ok(level) = k.parse::<u32>() else {
            continue;
        };
        m.insert(
            level,
            UserFlags {
                uplink: v.stats_user_uplink,
                downlink: v.stats_user_downlink,
                online: v.stats_user_online,
            },
        );
    }
}

fn flags_of(level: u32) -> UserFlags {
    levels()
        .lock()
        .unwrap()
        .get(&level)
        .copied()
        .unwrap_or_default()
}

/// 用户数据面计数；`level` 取自入站用户的 `level`（缺省 0）。
pub fn add_user(email: &str, level: u32, up: u64, down: u64) {
    if email.is_empty() {
        return;
    }
    let f = flags_of(level);
    if (up == 0 || !f.uplink) && (down == 0 || !f.downlink) {
        return;
    }
    let key = format!("user>>>{email}");
    let mut m = map().lock_ok();
    let c = m.entry(key).or_default();
    if up > 0 && f.uplink {
        c.uplink.fetch_add(up, Ordering::Relaxed);
    }
    if down > 0 && f.downlink {
        c.downlink.fetch_add(down, Ordering::Relaxed);
    }
}

type OnlineTable = HashMap<String, HashMap<String, i64>>;

static ONLINE: OnceLock<Mutex<OnlineTable>> = OnceLock::new();

fn online_table() -> &'static Mutex<OnlineTable> {
    ONLINE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 连接建立时登记在线 IP 并返回守卫；Drop 时按官方 `context.AfterFunc`
/// 的口径移除该 IP。
pub struct OnlineGuard {
    email: String,
    ip: String,
    active: bool,
}

impl OnlineGuard {
    pub fn new(email: &str, ip: &str) -> Self {
        if !email.is_empty() {
            online_table()
                .lock()
                .unwrap()
                .entry(email.to_string())
                .or_default()
                .insert(ip.to_string(), now_secs());
        }
        Self {
            email: email.to_string(),
            ip: ip.to_string(),
            active: true,
        }
    }

    pub fn disabled() -> Self {
        Self {
            email: String::new(),
            ip: String::new(),
            active: false,
        }
    }
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        if !self.active || self.email.is_empty() {
            return;
        }
        let mut m = online_table().lock_ok();
        if let Some(ips) = m.get_mut(&self.email) {
            ips.remove(&self.ip);
            if ips.is_empty() {
                m.remove(&self.email);
            }
        }
    }
}

/// 该用户 level 是否开启 `statsUserOnline`。
pub fn tracks_online(level: u32) -> bool {
    flags_of(level).online
}

/// `GetStatsOnline` 的 value：在线 IP 数；没有这张表时返回 `None`（官方 NotFound）。
pub fn online_count(email: &str) -> Option<usize> {
    online_table()
        .lock()
        .unwrap()
        .get(email)
        .map(|ips| ips.len())
}

/// `GetStatsOnlineIpList`：`ip -> lastSeen`（Unix 秒）。
pub fn online_ips(email: &str) -> Option<Vec<(String, i64)>> {
    online_table().lock_ok().get(email).map(|ips| {
        let mut v: Vec<(String, i64)> = ips.iter().map(|(k, v)| (k.clone(), *v)).collect();
        v.sort();
        v
    })
}

/// `GetAllOnlineUsers`：当前有在线 IP 的邮箱列表（按字典序）。
pub fn all_online_users() -> Vec<String> {
    let m = online_table().lock_ok();
    let mut v: Vec<String> = m
        .iter()
        .filter(|(_, ips)| !ips.is_empty())
        .map(|(e, _)| e.clone())
        .collect();
    v.sort();
    v
}

/// `GetUsersStats` 的一行：email + 在线 IP 明细 + 可选流量。
pub struct UserStat {
    pub email: String,
    pub ips: Vec<(String, i64)>,
    pub uplink: u64,
    pub downlink: u64,
}

pub fn users_stats(include_traffic: bool) -> Vec<UserStat> {
    let mut out: Vec<UserStat> = {
        let m = online_table().lock_ok();
        m.iter()
            .filter(|(_, ips)| !ips.is_empty())
            .map(|(email, ips)| {
                let mut v: Vec<(String, i64)> = ips.iter().map(|(k, v)| (k.clone(), *v)).collect();
                v.sort();
                UserStat {
                    email: email.clone(),
                    ips: v,
                    uplink: 0,
                    downlink: 0,
                }
            })
            .collect()
    };
    out.sort_by(|a, b| a.email.cmp(&b.email));
    if include_traffic {
        let m = map().lock_ok();
        for u in out.iter_mut() {
            let key = format!("user>>>{}", u.email);
            if let Some(c) = m.get(&key) {
                u.uplink = c.uplink.load(Ordering::Relaxed);
                u.downlink = c.downlink.load(Ordering::Relaxed);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 串行化会写全局 LEVELS 的测试（configure 会 clear，直接 insert 的用例也依赖它）。
    static LEVEL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[tokio::test]
    async fn outbound_meter_counts_on_socket_io() {
        // 出站统计必须包在 transport 上实时累加：写一次记 uplink、读一次记 downlink，
        // 不等连接结束，也不受 payload 层协议开销影响。
        let (mut peer, link) = tokio::io::duplex(64);
        let mut metered = outbound_meter(link, "meter-probe");
        {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            metered.write_all(b"abcde").await.unwrap();
            metered.flush().await.unwrap();
            let mut back = [0u8; 3];
            peer.write_all(b"xyz").await.unwrap();
            metered.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"xyz");
        }
        let got = query("outbound>>>meter-probe", false);
        assert!(
            got.iter().any(|(n, v)| n.ends_with("uplink") && *v == 5),
            "{got:?}"
        );
        assert!(
            got.iter().any(|(n, v)| n.ends_with("downlink") && *v == 3),
            "{got:?}"
        );
    }

    #[test]
    fn plain_header_len_matches_wire_header() {
        // IPv4 目标：trojan 请求头 68 字节、vless 26 字节（与 proto 层写出的头一致）。
        assert_eq!(crate::app::serve::plain_header_len(true, "127.0.0.1"), 68);
        assert_eq!(crate::app::serve::plain_header_len(false, "127.0.0.1"), 26);
        // 域名目标：trojan 56+2+1+1+(1+len)+2+2、vless 22+(1+len)。
        assert_eq!(crate::app::serve::plain_header_len(true, "example.com"), 76);
        assert_eq!(
            crate::app::serve::plain_header_len(false, "example.com"),
            34
        );
    }

    #[test]
    fn user_stats_follow_policy_levels() {
        let _level_guard = LEVEL_TEST_LOCK.lock().unwrap();
        // 官方口径：`policy.levels.<level>.statsUser*` 全关时不注册计数器。
        let cfg: crate::config::Config = serde_json::from_str(
            r#"{"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true,"statsUserOnline":true}}}}"#,
        )
        .unwrap();
        configure(&cfg);
        add_user("level0-user", 0, 7, 9);
        let got = query("user>>>level0-user", false);
        assert!(
            got.iter().any(|(n, v)| n.ends_with("uplink") && *v == 7),
            "{got:?}"
        );
        assert!(
            got.iter().any(|(n, v)| n.ends_with("downlink") && *v == 9),
            "{got:?}"
        );
        // 未配置的 level：写入被丢弃。
        add_user("level1-user", 1, 7, 9);
        assert!(query("user>>>level1-user", false).is_empty());
        // email 为空不统计（官方 `len(user.Email) > 0`）。
        add_user("", 0, 7, 9);
        assert!(tracks_online(0));
        assert!(!tracks_online(1));
    }

    #[test]
    fn counts_and_pattern() {
        add_inbound("stats-test-in", 10, 20);
        add_outbound("stats-test-out", 10, 20);
        let all = query("outbound>>>stats-test-out", false);
        assert!(all.iter().any(|(n, v)| n.ends_with("uplink") && *v == 10));
        assert!(query("nope", false).is_empty());
    }

    // 第 10 批：用唯一 b10 前缀隔离全局静态表；不调用 configure，避免并行测试互相清空 LEVELS。

    #[test]
    fn query_pattern_filters_and_reset_swaps_to_zero() {
        let tag = "b10-query";
        add_inbound_raw(tag, 11, 22);
        let got = query(&format!("inbound>>>{tag}"), false);
        assert!(
            got.iter().any(|(n, v)| n.ends_with("uplink") && *v == 11),
            "{got:?}"
        );
        assert!(
            got.iter().any(|(n, v)| n.ends_with("downlink") && *v == 22),
            "{got:?}"
        );
        // reset=true 取出旧值并把计数器清零。
        let reset = query(&format!("inbound>>>{tag}"), true);
        assert!(reset.iter().any(|(n, v)| n.ends_with("uplink") && *v == 11));
        assert!(reset
            .iter()
            .any(|(n, v)| n.ends_with("downlink") && *v == 22));
        let after = query(&format!("inbound>>>{tag}"), false);
        assert!(after.iter().all(|(_, v)| *v == 0), "{after:?}");
        // 不匹配模式返回空。
        assert!(query("inbound>>>b10-no-such-tag-xyz", false).is_empty());
    }

    #[test]
    fn query_empty_pattern_returns_sorted_all() {
        let tag = "b10-empty";
        add_outbound(tag, 3, 4);
        let all = query("", false);
        assert!(
            all.iter()
                .any(|(n, v)| n.contains(tag) && n.ends_with("uplink") && *v == 3),
            "{all:?}"
        );
        // query 结果按名字字典序排序。
        let names: Vec<&String> = all.iter().map(|(n, _)| n).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[test]
    fn get_reads_uplink_downlink_and_missing_returns_zero() {
        let tag = "b10-get";
        add_inbound_raw(tag, 5, 7);
        assert_eq!(
            get(&format!("inbound>>>{tag}>>>traffic>>>uplink"), false),
            Some(5)
        );
        assert_eq!(
            get(&format!("inbound>>>{tag}>>>traffic>>>downlink"), false),
            Some(7)
        );
        // 无匹配计数器时官方 GetStats 也返回 0（Some(0)）。
        assert_eq!(
            get("inbound>>>b10-missing>>>traffic>>>uplink", false),
            Some(0)
        );
        // 空名字直接 None。
        assert_eq!(get("", false), None);
    }

    #[test]
    fn get_reset_returns_old_then_zero() {
        let tag = "b10-get-reset";
        add_inbound_raw(tag, 9, 0);
        let name = format!("inbound>>>{tag}>>>traffic>>>uplink");
        assert_eq!(get(&name, true), Some(9));
        assert_eq!(get(&name, false), Some(0));
    }

    #[test]
    fn visit_splits_scope_and_tag() {
        let tag = "b10-visit";
        add_inbound_raw(tag, 1, 2);
        let row = visit()
            .into_iter()
            .find(|(s, t, _, _)| s == "inbound" && t == tag);
        assert_eq!(row, Some(("inbound".to_string(), tag.to_string(), 1, 2)));
    }

    #[test]
    fn announce_registers_zero_traffic_counters() {
        let tag = "b10-ann-in";
        announce_inbound(tag);
        let got = query(&format!("inbound>>>{tag}"), false);
        assert!(
            got.iter().any(|(n, v)| n.ends_with("uplink") && *v == 0),
            "{got:?}"
        );
        assert!(
            got.iter().any(|(n, v)| n.ends_with("downlink") && *v == 0),
            "{got:?}"
        );
        let tag2 = "b10-ann-out";
        announce_outbound(tag2);
        let got2 = query(&format!("outbound>>>{tag2}"), false);
        assert!(got2.iter().any(|(n, _)| n.ends_with("uplink")));
        assert!(got2.iter().any(|(n, _)| n.ends_with("downlink")));
    }

    #[test]
    fn transport_metered_tag_skips_payload_layer_add() {
        let tag = "b10-metered";
        mark_inbound_transport_metered(tag);
        add_inbound(tag, 100, 200); // 已声明 transport 层自记账，payload 层跳过。
        assert!(query(&format!("inbound>>>{tag}"), false).is_empty());
        // raw 入口不受标记影响，供 transport 层自己累加。
        add_inbound_raw(tag, 100, 200);
        let got = query(&format!("inbound>>>{tag}"), false);
        assert!(got.iter().any(|(n, v)| n.ends_with("uplink") && *v == 100));
    }

    #[test]
    fn online_guard_registers_and_removes_ips() {
        let email = "b10-online@example.com";
        assert_eq!(online_count(email), None);
        let g1 = OnlineGuard::new(email, "10.0.0.1");
        assert_eq!(online_count(email), Some(1));
        let g2 = OnlineGuard::new(email, "10.0.0.2");
        assert_eq!(online_count(email), Some(2));
        let ips = online_ips(email).expect("在线表应存在");
        assert_eq!(ips.len(), 2);
        assert!(ips.iter().any(|(ip, _)| ip == "10.0.0.1"));
        assert!(ips.iter().any(|(ip, _)| ip == "10.0.0.2"));
        assert!(all_online_users().iter().any(|e| e == email));
        drop(g1);
        assert_eq!(online_count(email), Some(1));
        drop(g2);
        assert_eq!(online_count(email), None);
        assert!(!all_online_users().iter().any(|e| e == email));
        // disabled 守卫不登记，Drop 也不影响在线表。
        let disabled = OnlineGuard::disabled();
        drop(disabled);
        assert_eq!(online_count(email), None);
        // 空 email 不登记。
        let g0 = OnlineGuard::new("", "1.1.1.1");
        drop(g0);
        assert_eq!(online_count(""), None);
    }

    #[test]
    fn user_level_flags_gate_online_and_traffic() {
        let _level_guard = LEVEL_TEST_LOCK.lock().unwrap();
        // 直接写 LEVELS，避免 configure 清空并行测试依赖的 level0。
        levels().lock().unwrap().insert(
            77,
            UserFlags {
                uplink: false,
                downlink: false,
                online: true,
            },
        );
        assert!(tracks_online(77));
        let email = "b10-lvl77@example.com";
        add_user(email, 77, 5, 5); // 双向统计关闭 → 丢弃。
        assert!(query(&format!("user>>>{email}"), false).is_empty());
        levels().lock().unwrap().insert(
            78,
            UserFlags {
                uplink: true,
                downlink: true,
                online: false,
            },
        );
        assert!(!tracks_online(78));
        let email2 = "b10-lvl78@example.com";
        add_user(email2, 78, 3, 4);
        let got = query(&format!("user>>>{email2}"), false);
        assert!(got.iter().any(|(n, v)| n.ends_with("uplink") && *v == 3));
        assert!(got.iter().any(|(n, v)| n.ends_with("downlink") && *v == 4));
    }

    #[test]
    fn users_stats_lists_ips_and_optional_traffic() {
        let _level_guard = LEVEL_TEST_LOCK.lock().unwrap();
        let email = "b10-users@example.com";
        levels().lock().unwrap().insert(
            88,
            UserFlags {
                uplink: true,
                downlink: true,
                online: true,
            },
        );
        let _guard = OnlineGuard::new(email, "10.0.0.9");
        add_user(email, 88, 30, 40);
        let with = users_stats(true)
            .into_iter()
            .find(|u| u.email == email)
            .expect("用户行应存在");
        assert_eq!(with.ips.len(), 1);
        assert_eq!(with.ips[0].0, "10.0.0.9");
        assert_eq!(with.uplink, 30);
        assert_eq!(with.downlink, 40);
        let without = users_stats(false)
            .into_iter()
            .find(|u| u.email == email)
            .expect("用户行应存在");
        assert_eq!(without.uplink, 0);
        assert_eq!(without.downlink, 0);
        assert_eq!(without.ips.len(), 1);
    }

    #[test]
    fn get_does_not_match_prefix_tag() {
        // 回归：tag `b10-prefix` 不得误匹配 `b10-prefix-extra` 的统计名。
        add_inbound_raw("b10-prefix", 1, 0);
        add_inbound_raw("b10-prefix-extra", 2, 0);
        assert_eq!(
            get("inbound>>>b10-prefix-extra>>>traffic>>>uplink", false),
            Some(2)
        );
        assert_eq!(
            get("inbound>>>b10-prefix>>>traffic>>>uplink", false),
            Some(1)
        );
        // 更长 tag 的 downlink 也精确命中自己。
        add_inbound_raw("b10-prefix-extra", 0, 3);
        assert_eq!(
            get("inbound>>>b10-prefix-extra>>>traffic>>>downlink", false),
            Some(3)
        );
    }
}

#[cfg(test)]
mod bump_key_gap_tests {
    use super::*;

    #[test]
    fn bump_key_accumulates_uplink_and_downlink() {
        let key = "test>>>bump-key-direct";
        bump_key(key, 10, 20);
        bump_key(key, 5, 7);
        let m = map().lock().unwrap();
        let c = m.get(key).expect("计数器已创建");
        assert_eq!(c.uplink.load(Ordering::Relaxed), 15);
        assert_eq!(c.downlink.load(Ordering::Relaxed), 27);
    }

    #[test]
    fn bump_key_zero_side_does_not_add() {
        let key = "test>>>bump-key-zero-side";
        bump_key(key, 11, 0);
        bump_key(key, 0, 3);
        let m = map().lock().unwrap();
        let c = m.get(key).expect("entry 仍创建");
        assert_eq!(c.uplink.load(Ordering::Relaxed), 11);
        assert_eq!(c.downlink.load(Ordering::Relaxed), 3);
    }
}
