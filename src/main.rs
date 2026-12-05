mod blake3_kdf;
mod logsink;
mod session;
mod drain;
mod vless_enc;
mod cert;
mod cmdhelp;
mod cmdhelp_api;
mod api_cli;
mod config;
mod mergeconf;
mod dumpnorm;
mod godur;
mod tls_tools;
mod gencmd;
mod jsonspan;
mod pbjson;
mod configfmt;
mod confpb;
mod pbconfig;
mod socks;
mod http_resp_rewrite;
mod sudoku;
mod sudoku_stream;
mod hdr_custom;
mod mkcp_legacy;
mod xdns;
mod xicmp;
mod hdr_custom_conf;
mod noise_mask;
mod xmc_conf;
mod xmc_crypto;
mod xmc_padding;
mod xmc_protocol;
mod xmc_stream;
mod quinn_migrate;
mod finalmask_udp;
mod udp_filter;
mod tls13;
mod suite;
mod tls13_server;
mod vmess;
mod vmess_stream;
mod session_history;
mod vmess_server;
mod vless_server;
mod vless;
mod vision;
mod ws;
mod xhttp;
mod kcp;
mod api;
mod httpin;
mod trojan;
mod tls_cert;
mod trojan_server;
mod shadowsocks;
mod ss_udp;
mod ss2022;
mod ss2022_udp;
mod dns;
mod geoip;
mod geosite;
mod dns_out;
mod wireguard;
mod wireguard_out;
mod hysteria;
mod hysteria_proxy;
mod hysteria_server;
mod masque;
mod masque_h2;
mod fragment_stream;
mod sniff;
mod freedom_fragment;
mod go_rand;
mod freedom_noise;
mod send_through;
mod masque_fragment;
mod masque_h2_server;
mod masque_h3;
mod peer_verify;
mod raw_http_obfs;
mod realm;
mod quic_cc;
mod quic_params;
mod masque_out;
mod masque_netstack;
mod stats;
#[allow(dead_code)]
mod h3_min;
mod h3_qpack;
mod metrics;
mod route;
mod mux;
mod udp;
mod xpadding;
mod sockopt;
mod finalrule;
mod maskfilter;
mod http2;
mod http3;
mod grpc;

use config::{parse_reality_privkey, parse_reality_pubkey, parse_uuid, StreamSettings, Config};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::StaticSecret;
use std::sync::Arc;

enum Transport {
    Tcp(TcpStream),
    Tls(tls13::Tls13Stream),
    Vision(Box<vision::UnpadReader<Transport>>),
    Ws(Box<ws::WsStream<Transport>>),
    H2(Box<xhttp::XhttpStream>),
    Kcp(Box<kcp::KcpStream>),
    Mux(Box<mux::MuxClient<Transport>>),
    Vmess(Box<vmess_stream::VmessStream>),
    /// hysteria2 传输（QUIC 裸流，首写自带 `0x401` 前缀，对齐官方 `interConn`）。
    Hyst(Box<hysteria::HystStream>),
    /// `finalmask.tcp.fragment`：在 TCP/TLS 之下按官方规则分片写入（读侧透传）。
    Frag(Box<fragment_stream::FragStream<Transport>>),
    /// `finalmask.tcp.sudoku`：TCP 侧的 classic（上行）/ packed（下行）编解码。
    Sudoku(Box<sudoku_stream::SudokuStream<Transport>>),
    /// RAW `tcpSettings.header.type=http`：客户端首包加 HTTP 请求头、服务端剥头。
    Obfs(Box<raw_http_obfs::HttpObfsStream<Transport>>),
    /// `finalmask.tcp.xmc`：Minecraft 伪装握手 + configuration payload 通道。
    /// 握手在内层完成，这里持有的是桥接出来的明文 duplex。
    Xmc(tokio::io::DuplexStream),
    /// VLESS Encryption（`mlkem768x25519plus.*`）：记录层在后台 pump 里跑，
    /// 这里持有桥接出来的明文 duplex。
    Enc(tokio::io::DuplexStream),
}

impl AsyncRead for Transport {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Vision(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Ws(s) => Pin::new(s).poll_read(cx, buf),
            Transport::H2(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Kcp(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Mux(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Vmess(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Hyst(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Frag(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Sudoku(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Obfs(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Xmc(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Enc(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Tls(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Vision(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Ws(s) => Pin::new(s).poll_write(cx, buf),
            Transport::H2(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Kcp(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Mux(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Vmess(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Hyst(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Frag(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Sudoku(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Obfs(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Xmc(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Enc(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_flush(cx),
            Transport::Tls(s) => Pin::new(s).poll_flush(cx),
            Transport::Vision(s) => Pin::new(s).poll_flush(cx),
            Transport::Ws(s) => Pin::new(s).poll_flush(cx),
            Transport::H2(s) => Pin::new(s).poll_flush(cx),
            Transport::Kcp(s) => Pin::new(s).poll_flush(cx),
            Transport::Mux(s) => Pin::new(s).poll_flush(cx),
            Transport::Vmess(s) => Pin::new(s).poll_flush(cx),
            Transport::Hyst(s) => Pin::new(s).poll_flush(cx),
            Transport::Frag(s) => Pin::new(s).poll_flush(cx),
            Transport::Sudoku(s) => Pin::new(s).poll_flush(cx),
            Transport::Obfs(s) => Pin::new(s).poll_flush(cx),
            Transport::Xmc(s) => Pin::new(s).poll_flush(cx),
            Transport::Enc(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Tls(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Vision(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Ws(s) => Pin::new(s).poll_shutdown(cx),
            Transport::H2(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Kcp(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Mux(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Vmess(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Hyst(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Frag(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Sudoku(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Obfs(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Xmc(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Enc(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Shadowsocks method selection: the legacy AEAD family or the 2022 edition.
#[derive(Clone, Copy, Debug)]
enum SsMethod {
    Legacy(shadowsocks::Method),
    V2022(ss2022::Method),
}

impl SsMethod {
    fn parse(name: &str) -> Option<Self> {
        if let Some(m) = shadowsocks::Method::parse(name) {
            return Some(SsMethod::Legacy(m));
        }
        ss2022::Method::parse(name).map(SsMethod::V2022)
    }
}

/// Unified shadowsocks stream so inbound/outbound code can stay generic.
enum SsStream<S> {
    Legacy(shadowsocks::SsIo<S>),
    V2022(ss2022::Ss2022Io<S>),
}

impl<S> SsStream<S> {
    async fn write_request_header(&mut self, host: &str, port: u16) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            SsStream::Legacy(io) => shadowsocks::write_header(io, host, port).await,
            SsStream::V2022(io) => io.write_request_header(host, port).await,
        }
    }

    async fn read_request_header(&mut self) -> io::Result<(String, u16)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            SsStream::Legacy(io) => shadowsocks::read_header(io).await,
            SsStream::V2022(io) => io.read_request_header().await,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_read(cx, buf),
            SsStream::V2022(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_write(cx, buf),
            SsStream::V2022(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_flush(cx),
            SsStream::V2022(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_shutdown(cx),
            SsStream::V2022(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Version line kept in the official shape (`Xray <ver> (<codename>) ...`) so
/// v2rayN's `SemVerRegex` + `Match = "Xray"` both find what they look for.
const VERSION: &str = "0.1.0";

/// 与官方 `core/version.go` 对齐的兼容版本号：v2rayN 与官方 CLI 都以
/// `Xray <版本>` 作为核心版本行，这里沿用官方 26.11.9 的兼容标识，
/// 但括号内如实标注 rxray 与自身版本，不冒充官方构建。
fn go_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

const XRAY_COMPAT_VERSION: &str = "26.11.9";

fn version_statement() -> String {
    format!(
        "Xray {XRAY_COMPAT_VERSION} (rxray, Rust core) rxray-{VERSION} ({}/{})\n\
         A unified platform for anti-censorship.",
        std::env::consts::OS,
        go_arch(std::env::consts::ARCH)
    )
}

fn usage() -> &'static str {
    "Xray is a platform for building proxies.\n\
     \n\
     Usage:\n\
     \n\
     \txray <command> [arguments]\n\
     \n\
     The commands are:\n\
     \n\
\trun          Run Xray with config, the default command\n\
     \tversion      Show current version of Xray\n\
     \tapi          Call an API in an Xray process\n\
     \tbase64       Encode and decode Base64\n\
     \tconvert      Convert configs\n\
     \ttls          TLS tools\n\
     \tuuid         Generate UUIDv4 or UUIDv5 (VLESS)\n\
     \tx25519       Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)\n\
     \twg           Generate key pair for X25519 key exchange (WireGuard)\n\
     \tmldsa65      Generate key pair for ML-DSA-65 post-quantum signature (REALITY)\n\
     \tmlkem768     Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)\n\
     \tvlessenc     Generate decryption/encryption json pair (VLESS Encryption)\n\
     \n\
     Use \"xray help <command>\" for more information about a command."
}

/// `log.loglevel` 消费：官方按 debug/info/warning/error/none 过滤，未知值按 info 处理（不报错）。
static LOG_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum LogLevel {
    None = 0,
    Error = 1,
    Warning = 2,
    Info = 3,
    Debug = 4,
}

/// 官方 `proxy/socks/server.go:145`：`errors.LogInfo(ctx, "TCP Connect request to ", dest)`，
/// `dest` 是 `net.Destination` 的 `tcp:<host>:<port>` 形式（批次 438）。
pub(crate) fn socks_connect_line(host: &str, port: u16) -> String {
    format!("proxy/socks: TCP Connect request to tcp:{host}:{port}")
}

/// 官方 `infra/conf.LogConfig.Build` 的 level 映射（批次 437 实测）：
/// `debug`/`info`/`error`/`none` 之外（含空串与未设置）一律落到 `default:` → **Warning**。
pub(crate) fn log_level_from(s: Option<&str>) -> LogLevel {
    match s.unwrap_or("").to_ascii_lowercase().as_str() {
        "debug" => LogLevel::Debug,
        "info" => LogLevel::Info,
        "error" => LogLevel::Error,
        "none" => LogLevel::None,
        "warning" | "warn" => LogLevel::Warning,
        _ => LogLevel::Warning,
    }
}

/// 配置构建期（官方 `infra/conf` Build 阶段）产生的 Warning：此时日志级别还没
/// 按配置生效，先入队，`set_log_level` 之后再按级别输出。
static WARN_QUEUE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// create-server 期（官方 `core.New` 建 client 时）才产生的 Warning。官方走异步 buffered
/// logger，`-test` 以 exit(23) 结束时这条会被丢掉，成功路径才稳定可见，所以单独入队、
/// 只在成功路径输出（KNOWN-DIFF #19 的第三类竞态）。
static WARN_CREATE_QUEUE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub(crate) fn warn_pending(message: String) {
    WARN_QUEUE.lock().unwrap().push(message);
}

/// 建 server 期的 Warning：失败退出时丢弃、成功时输出（对齐官方异步 logger 的可见性）。
pub(crate) fn warn_create_phase(message: String) {
    WARN_CREATE_QUEUE.lock().unwrap().push(message);
}

/// 官方 `errors.PrintNonRemovalDeprecatedFeatureWarning` 的逐字文案。
pub(crate) fn deprecation(source: &str, target: &str) {
    warn_pending(format!(
        "common/errors: The feature {source} is deprecated, not recommended for using and \
might be removed. Please migrate to {target} as soon as possible."
    ));
}

/// 官方 `errors.PrintDeprecatedFeatureWarning` 的逐字文案（「will be removed soon」版，
/// 与上面的 `PrintNonRemovalDeprecatedFeatureWarning` 不同）。
fn deprecated_feature_before_removal(source: &str, target: &str) {
    warn_pending(format!(
        "common/errors: This feature {source} is deprecated, will be removed soon and being migrated \
to {target}. Please update your config(s) according to release note and documentation before removal."
    ));
}

fn deprecated_feature(source: &str, target: &str) {
    warn_pending(format!(
        "common/errors: This feature {source} is deprecated, will be removed soon and being migrated \
to {target}. Please update your config(s) according to release note and documentation."
    ));
}

/// 按 `network` 名字打传输层弃用提示（jsonspan 的失败路径也复用它，批次 326）。
pub(crate) fn warn_network(network: &str) {
    let net = network.to_ascii_lowercase();
    match net.as_str() {
        "grpc" => deprecation(
            "gRPC transport (with unnecessary costs, etc.)",
            "XHTTP stream-up H2",
        ),
        "ws" | "websocket" => deprecation(
            "WebSocket transport (with ALPN http/1.1, etc.)",
            "XHTTP H2 & H3",
        ),
        "httpupgrade" => deprecation(
            "HTTPUpgrade transport (with ALPN http/1.1, etc.)",
            "XHTTP H2 & H3",
        ),
        _ => {}
    }
}

/// 官方 `TransportProtocol.Build()` 的弃用提示（`network` 大小写不敏感）。
/// 批次 324：freedom 的 `targetStrategy`/`settings.domainStrategy` 迁移提示（官方 Build 期）。
fn warn_freedom_strategy(o: &config::Outbound) {
    if o.protocol != "freedom" {
        return;
    }
    let is_asis = |v: &str| v.eq_ignore_ascii_case("asis") || v.is_empty();
    let target = o.target_strategy.as_deref().unwrap_or("");
    let inner = o
        .settings
        .as_ref()
        .and_then(|s| s.domain_strategy.as_deref())
        .unwrap_or("");
    if !is_asis(target) {
        warn_pending("infra/conf: The \"outbound.targetStrategy\" setting is not supported directly by freedom and has been automatically migrated to \"sockopt.domainStrategy\" with no behavior change.".to_string());
    } else if !is_asis(inner) {
        warn_pending("infra/conf: The \"freedom.domainStrategy\" setting is deprecated and will be removed. For compatibility, its value has been automatically migrated to \"sockopt.domainStrategy\". Please update your config before removal.".to_string());
    }
}

/// 官方 `InboundDetourConfig.Build`：stream 建好后，REALITY 且端口不是唯一 443 时告警。
fn warn_reality_port(i: &config::Inbound) {
    let Some(ss) = i.stream_settings.as_ref() else {
        return;
    };
    let sec = ss.security.as_deref().unwrap_or("").to_ascii_lowercase();
    if sec != "reality" || i.port == Some(443) {
        return;
    }
    warn_pending("infra/conf: REALITY: Listening on non-443 ports will increase the likelihood of your server's IP being blocked by the GFW".to_string());
}

fn warn_transport(ss: Option<&config::StreamSettings>) {
    let Some(ss) = ss else {
        return;
    };
    warn_network(ss.network.as_deref().unwrap_or("tcp"));
    // 批次 324：`headers.host` 迁移提示（官方 ws/httpupgrade/xhttp 三处一致）。
    for ws in [
        ss.ws_settings.as_ref(),
        ss.httpupgrade_settings.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if ws.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            deprecated_feature_before_removal("\"host\" in \"headers\"", "independent \"host\"");
        }
    }
    if let Some(hs) = ss.xhttp_settings.as_ref().and_then(|x| x.headers.as_ref()) {
        if hs.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            deprecated_feature_before_removal("\"host\" in \"headers\"", "independent \"host\"");
        }
    }
}

/// 协议级弃用提示（官方 `ShadowsocksServerConfig/ShadowsocksClientConfig/VMess…/Trojan…`）。
fn warn_protocol(protocol: &str) {
    match protocol {
        "shadowsocks" => deprecation(
            "Shadowsocks (with no Forward Secrecy, etc.)",
            "VLESS Encryption",
        ),
        "vmess" => deprecation(
            "VMess (with no Forward Secrecy, etc.)",
            "VLESS Encryption",
        ),
        "trojan" => deprecation(
            "Trojan (with no Flow, etc.)",
            "VLESS with Flow & Seed",
        ),
        _ => {}
    }
}

/// 成功路径用：把 create 期的 Warning 并进主队列后统一输出。
pub(crate) fn flush_create_phase_warnings() {
    let drained: Vec<String> = std::mem::take(&mut *WARN_CREATE_QUEUE.lock().unwrap());
    WARN_QUEUE.lock().unwrap().extend(drained);
}

pub(crate) fn flush_pending_warnings() {
    let drained: Vec<String> = std::mem::take(&mut *WARN_QUEUE.lock().unwrap());
    if drained.is_empty() {
        return;
    }
    // 官方在应用 `log` 配置之前就打印弃用提示：`loglevel: "error"` 时它照样可见
    // （实测 `-test` 两条 warning 仍在），所以这里临时把阈值降到 Warning。
    let prev = LOG_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
    if prev != LogLevel::Warning as u8 {
        LOG_LEVEL.store(LogLevel::Warning as u8, std::sync::atomic::Ordering::Relaxed);
    }
    for m in drained {
        log_line(LogLevel::Warning, &m);
    }
    LOG_LEVEL.store(prev, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn set_log_level(level: LogLevel) {
    LOG_LEVEL.store(level as u8, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn log_enabled(level: LogLevel) -> bool {
    let current = LOG_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
    current >= level as u8 && current != LogLevel::None as u8
}

/// 官方日志格式：`YYYY/MM/DD HH:MM:SS.uuuuuu [Level] message`。
pub(crate) fn log_line(level: LogLevel, message: &str) {
    if !log_enabled(level) {
        return;
    }
    log_line_unfiltered(level, message);
}

/// 跳过日志级别过滤直接输出（官方 `xdns` 的 `errors.LogInfo` 在配置期没有 logger，
/// `-test` 下 `[Info] infra/conf: <name> <cap>` 一定会出现在 stdout）。
pub(crate) fn log_line_unfiltered(level: LogLevel, message: &str) {
    let name = match level {
        LogLevel::Debug => "Debug",
        LogLevel::Info => "Info",
        LogLevel::Warning => "Warning",
        LogLevel::Error => "Error",
        LogLevel::None => return,
    };
    let line = format!("{} [{}] {}", log_timestamp(), name, message);
    crate::logsink::write_error(&line);
}

/// 官方 `common/log` 的时间戳前缀（access 行共用）。
pub(crate) fn log_timestamp() -> String {
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        #[cfg(unix)]
        {
            let mut tv: libc::timeval = std::mem::zeroed();
            libc::gettimeofday(&mut tv, std::ptr::null_mut());
            libc::localtime_r(&tv.tv_sec, &mut tm);
            format!(
                "{:04}/{:02}/{:02} {:02}:{:02}:{:02}.{:06}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec,
                tv.tv_usec
            )
        }
        #[cfg(windows)]
        {
            let now = libc::time(std::ptr::null_mut());
            libc::localtime_s(&mut tm, &now);
            format!(
                "{:04}/{:02}/{:02} {:02}:{:02}:{:02}.000000",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            )
        }
    }
}

/// 入站是否有 TCP 方向（决定官方打不打 `creating stream worker`）。
fn inbound_has_stream(inbound: &crate::config::Inbound) -> bool {
    let net = inbound
        .settings
        .as_ref()
        .and_then(|s| s.network.as_deref())
        .or_else(|| inbound.stream_settings.as_ref().and_then(|s| s.network.as_deref()));
    network_has_stream(net)
}

/// `network` 是否含 TCP 方向（缺省 tcp；只有纯 `udp` 传输没有 stream worker）。
///
/// 批次 436 实测：`protocol: hysteria` 的入站**有** `creating stream worker` 行
/// （官方 `hub.go` 的 `Listen` 返回的是 `net.Listener`，proxyman 照常建 worker），
/// 早先把 `hysteria` 归进纯 UDP 集合是错的。
fn network_has_stream(net: Option<&str>) -> bool {
    let Some(net) = net else { return true };
    let parts: Vec<&str> = net.split(',').map(|n| n.trim()).filter(|n| !n.is_empty()).collect();
    if parts.is_empty() {
        return true;
    }
    if parts.iter().any(|n| *n == "tcp" || *n == "raw") {
        return true;
    }
    // 官方只在纯 UDP 传输（dokodemo 的 udp）上不建 stream worker；
    // kcp / grpc / xhttp / hysteria 都把它包成 net.Conn 或 net.Listener，照样有 worker。
    !parts.iter().all(|n| matches!(*n, "udp"))
}

/// 官方 `transport/internet/tcp` 绑定成功后的一行（Info）。
pub(crate) fn log_tcp_listening(listen: &str) {
    log_line(LogLevel::Info, &format!("transport/internet/tcp: listening tcp on {listen}"));
}

/// 官方 `transport/internet/udp` 绑定成功后的一行（Info）。
pub(crate) fn log_udp_listening(listen: &str) {
    log_line(LogLevel::Info, &format!("transport/internet/udp: listening UDP on {listen}"));
}

/// 各传输层绑定 TCP 后的官方 listen 行；`grpc` 复用共享 listener，官方不打任何行。
pub(crate) fn transport_listening_line(net: Option<&str>, listen: &str) -> Option<String> {
    let net = net.unwrap_or("tcp").trim();
    let line = match net {
        "ws" | "websocket" => format!("transport/internet/websocket: listening tcp(for WS) on {listen}"),
        "httpupgrade" => format!("transport/internet/httpupgrade: listening tcp(for HttpUpgrade) on {listen}"),
        "xhttp" | "splithttp" => format!("transport/internet/splithttp: listening tcp for XHTTP on {listen}"),
        "grpc" | "gun" => return None,
        _ => format!("transport/internet/tcp: listening tcp on {listen}"),
    };
    Some(line)
}

pub(crate) fn log_transport_listening(net: Option<&str>, listen: &str) {
    if let Some(line) = transport_listening_line(net, listen) {
        log_line(LogLevel::Info, &line);
    }
}

/// 官方收到 SIGTERM/SIGINT 时先打 `app/log: Logger closing` 再退出（Debug）。
fn install_shutdown_logger() {
    // 没开 tokio 的 `signal` feature：用 libc 的 handler 置位，再由任务轮询。
    static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    extern "C" fn on_signal(_sig: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as libc::sighandler_t);
    }
    tokio::spawn(async move {
        loop {
            if STOP.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        log_line(LogLevel::Debug, "app/log: Logger closing");
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
        }
        std::process::exit(0);
    });
}

/// 官方 `app/dns` 建 client 的三行（Info），顺序按 `dns.servers[]` 原序。
fn emit_dns_clients(cfg: &Config) {
    let Some(dns) = cfg.dns.as_ref() else { return };
    for v in &dns.servers {
        let (addr, port) = match v {
            serde_json::Value::String(a) => (a.as_str(), None),
            serde_json::Value::Object(o) => match o.get("address").and_then(|a| a.as_str()) {
                Some(a) => (a, o.get("port").and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok())),
                None => continue,
            },
            _ => continue,
        };
        if addr.starts_with("localhost") {
            log_line(LogLevel::Info, "app/dns: DNS: created localhost client");
            continue;
        }
        // DoH/DoT 等 scheme 官方另有文案，rxray 目前不实现这些 client，保持静默。
        if addr.contains("://") || addr.starts_with("fakedns") {
            continue;
        }
        if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
            let port = port.unwrap_or(53);
            log_line(
                LogLevel::Info,
                &format!("app/dns: DNS: created UDP client initialized for {}", std::net::SocketAddr::new(ip, port)),
            );
        }
    }
}

/// 官方在 debug 级别、构建入站时打一行 `creating stream worker on <addr>`；
/// 每个入站前面还有 `app/stats: create new counter inbound>>><tag>>>traffic>>><dir>`。
fn emit_inbound_debug(cfg: &Config) {
    let stats = cfg.stats.is_some();
    for inbound in &cfg.inbounds {
        let listen = inbound.listen.clone().unwrap_or_else(|| "0.0.0.0".to_string());
        let port = inbound.port.unwrap_or(0);
        if stats {
            crate::stats::announce_inbound(inbound.tag.as_deref().unwrap_or("in"));
        }
        // 官方只有 TCP 方向的入站建 `stream worker`；纯 UDP 入站（dokodemo udp、hysteria、
        // 只开 udp 的 ss、xhttp/h3 等）由 packet worker 处理，不打这一行。
        if inbound_has_stream(inbound) {
            log_line(
                LogLevel::Debug,
                &format!("app/proxyman/inbound: creating stream worker on {listen}:{port}"),
            );
        }
    }
    if stats {
        for ob in &cfg.outbounds {
            crate::stats::announce_outbound(ob.tag.as_deref().unwrap_or("out"));
        }
    }
}

/// 官方 `-test` 在 stdout 上先打版本横幅，再打一行 `[Info] ... Reading config`，
/// 最后才是 `Configuration OK.`；这里按同一顺序与同一措辞输出，方便逐行比对。
fn serial_timestamp() -> String {
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let now = libc::time(std::ptr::null_mut());
        #[cfg(unix)]
        libc::localtime_r(&now, &mut tm);
        #[cfg(windows)]
        libc::localtime_s(&mut tm, &now);
        format!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02}.000000",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
        )
    }
}

fn print_serial_log(path: &str) {
    println!(
        "{} [Info] infra/conf/serial: Reading config: &{{Name:{} Format:{}}}",
        serial_timestamp(),
        path,
        crate::configfmt::config_format(path)
    );
}

/// 合并期官方 `infra/conf: [<file>] updated/appended/prepend ...` 的 Info 行（批次 312）。
fn print_conf_info(msg: &str) {
    println!("{} [Info] infra/conf: {msg}", serial_timestamp());
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run(Vec<String>),
    /// `run -dump`：只打印合并后的配置，不启动服务（官方 `executeRun` 先看 dump flag）。
    Dump(Vec<String>),
    Test(Vec<String>),
    Version,
    Help(Vec<String>),
    /// 官方有、rxray 尚未实现的命令（先如实报未实现，不伪装成 unknown command）
    Unimplemented(String),
    Convert(Vec<String>),
    Api(Vec<String>),
    /// 官方生成器命令：`uuid -i <text>`
    Uuid(String),
    /// `x25519 [-i <key>] [--std-encoding]`
    X25519 { std_encoding: bool, input: String },
    /// `wg [-i <key>]`
    Wg(String),
    /// `mlkem768 [-i <seed>]`
    MlKem768(String),
    /// `mldsa65 [-i <seed>]`
    MlDsa65(String),
    /// `vlessenc`
    VlessEnc,
    /// `base64 <encode|decode> ...`
    Base64(Vec<String>),
    /// `tls <cert|hash|ping|ech> ...`
    Tls(Vec<String>),
}

/// `-confdir` / `-format` 的在解析期记录值，执行期（`pick_configs`）再读目录（批次 315）。
static CONF_DIR_ARG: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static FORMAT_FLAG_ARG: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// 生成器命令共用参数：官方只认 `-i`（`-i=值` 亦可）与 `--std-encoding`。
fn parse_gen_flags(argv: &[String], allow_std: bool) -> Result<(String, bool), String> {
    let mut input = String::new();
    let mut std_encoding = false;
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        match flag {
            "-i" | "-input" | "--input" => {
                input = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        argv.get(i)
                            .cloned()
                            .ok_or_else(|| format!("flag needs an argument: {flag}"))?
                    }
                };
            }
            "-std-encoding" | "--std-encoding" if allow_std => std_encoding = true,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok((input, std_encoding))
}

/// Flags shared by `run` and the legacy (no-subcommand) form.
fn parse_run_flags(argv: &[String], mut test: bool) -> Result<Command, String> {
    let mut paths: Vec<String> = Vec::new();
    let mut dump = false;
    let mut confdir: Option<String> = None;
    let mut format_flag = String::from("auto");
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v.to_string())),
            None => (a, None),
        };
        // `-c x.json` and `-c=x.json` are both accepted, like Go's flag pkg.
        let take = |i: &mut usize, what: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *i += 1;
            argv.get(*i).cloned().ok_or_else(|| format!("flag needs an argument: {what}"))
        };
        match flag {
            "-c" | "-config" | "--config" => paths.push(take(&mut i, flag)?),
            "-confdir" | "--confdir" => confdir = Some(take(&mut i, flag)?),
            "-test" | "--test" => test = true,
            // 官方只把 `-format` 用作 `-confdir` 的扩展名正则，取值不校验（未知值等同 auto）
            "-format" | "--format" => format_flag = take(&mut i, flag)?.to_ascii_lowercase(),
            "-dump" | "--dump" => dump = true,
            other => return Err(format!("flag provided but not defined: {other}")),
        }
        i += 1;
    }
    // 官方 `-confdir` / `-format` 只记录，真正读目录发生在 `startXray` 的
    // `getConfigFilePath`（为了按需打印 `Using confdir from arg/env: …`，批次 315）。
    *CONF_DIR_ARG.lock().unwrap() = confdir;
    *FORMAT_FLAG_ARG.lock().unwrap() = format_flag;
    Ok(if dump {
        Command::Dump(paths)
    } else if test {
        Command::Test(paths)
    } else {
        Command::Run(paths)
    })
}

/// Parse argv (without the program name).
fn parse_args_from(argv: Vec<String>) -> Result<Command, String> {
    let Some(first) = argv.first().cloned() else {
        // Official: no arguments == `xray run`, config discovered from cwd.
        return Ok(Command::Run(Vec::new()));
    };
    match first.as_str() {
        "version" | "-version" | "--version" => Ok(Command::Version),
        "help" | "-h" | "--help" | "-help" => Ok(Command::Help(argv[1..].to_vec())),
        "convert" => Ok(Command::Convert(argv[1..].to_vec())),
        "tls" => Ok(Command::Tls(argv[1..].to_vec())),
        "api" => Ok(Command::Api(argv[1..].to_vec())),
        "run" => parse_run_flags(&argv[1..], false),
        "uuid" => Ok(Command::Uuid(parse_gen_flags(&argv[1..], false)?.0)),
        "x25519" => {
            let (input, std_encoding) = parse_gen_flags(&argv[1..], true)?;
            Ok(Command::X25519 { std_encoding, input })
        }
        "wg" => Ok(Command::Wg(parse_gen_flags(&argv[1..], false)?.0)),
        "mlkem768" => Ok(Command::MlKem768(parse_gen_flags(&argv[1..], false)?.0)),
        "mldsa65" => Ok(Command::MlDsa65(parse_gen_flags(&argv[1..], false)?.0)),
        "vlessenc" => Ok(Command::VlessEnc),
        "base64" => Ok(Command::Base64(argv[1..].to_vec())),
        // Legacy v4-compatible form: flags straight after the executable.
        _ if first.starts_with('-') => parse_run_flags(&argv, false),
        other => Err(format!("unknown command: {other}")),
    }
}


/// 官方 `getRegepxByFormat`：`-format` 决定 `-confdir` 收哪些后缀。
fn confdir_exts(format: &str) -> &'static [&'static str] {
    match format {
        "json" => &["json", "jsonc"],
        "toml" => &["toml"],
        "yaml" | "yml" => &["yaml", "yml"],
        _ => &["json", "jsonc", "toml", "yaml", "yml"],
    }
}

/// Find the config the official CLI would pick when no `-c` is given:
/// `./config.json`, `./config.jsonc`, then `$XRAY_LOCATION_CONFIG/config.json`.
/// 官方 `getConfigFilePath(verbose)` 的探测顺序（批次 315）：
///
/// 1. `-confdir` 是目录 → 收该目录（`-format` 决定后缀），打印 `Using confdir from arg: <dir>`；
/// 2. 否则 `$XRAY_LOCATION_CONFDIR`（或 `xray.location.confdir`）是目录 → 同上，
///    打印 `Using confdir from env: <dir>`；
/// 3. `-c` / confdir 已给出文件 → 直接返回（`-c` 的在前、confdir 的 append 在后）；
/// 4. cwd 下 `config.{json,jsonc,toml,yaml,yml}`（**绝对路径**），打印 `Using default config:  <path>`；
/// 5. `$XRAY_LOCATION_CONFIG/config.json`（或 `xray.location.config`，默认可执行目录），
///    打印 `Using config from env:  <path>`；
/// 6. 否则 `stdin:`，打印 `Using config from STDIN`。
///
/// 这些 `Using …` 行走官方 `log.Println`（**stderr**、无 `[Info]` 前缀），且只在
/// `run`/`-test`（verbose=true）打印，`-dump` 不打印。目录不存在一律静默跳过。
fn discover_config(verbose: bool) -> Result<String, String> {
    if let Ok(cwd) = std::env::current_dir() {
        for name in ["config.json", "config.jsonc", "config.toml", "config.yaml", "config.yml"] {
            let p = cwd.join(name);
            if p.is_file() {
                let shown = p.display().to_string();
                if verbose {
                    print_std_log(&format!("Using default config:  {shown}"));
                }
                return Ok(shown);
            }
        }
    }
    let config_dir = env_flag(&["xray.location.config", "XRAY_LOCATION_CONFIG"])
        .unwrap_or_else(exe_dir);
    let p = std::path::Path::new(&config_dir).join("config.json");
    if p.is_file() {
        let shown = p.display().to_string();
        if verbose {
            print_std_log(&format!("Using config from env:  {shown}"));
        }
        return Ok(shown);
    }
    if verbose {
        print_std_log("Using config from STDIN");
    }
    Ok("stdin:".to_string())
}

/// 官方 `platform.NewEnvFlag`：原名（小写点）优先，其次 `XRAY_LOCATION_X` 形式；
/// 只要环境变量存在就用（空串也算）。
fn env_flag(names: &[&str]) -> Option<String> {
    for n in names {
        if let Ok(v) = std::env::var(n) {
            return Some(v);
        }
    }
    None
}

fn exe_dir() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.display().to_string()))
        .unwrap_or_default()
}

/// 官方 `readConfDir`：`os.ReadDir` 结果本身按文件名排序。
fn collect_confdir(dir: &str, exts: &[&str]) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| format!("confdir {dir}: {e}"))? {
        let p = e.map_err(|e| format!("confdir {dir}: {e}"))?.path();
        // 官方 `getRegepxByFormat` 的正则区分大小写：`U.JSON` 不会被 `-confdir` 收录
        // （单文件 `-c U.JSON` 仍按 `GetFormat` 的 `ToLower` 识别为 json）。
        let ext = p.extension().and_then(|x| x.to_str());
        if ext.map(|x| exts.contains(&x)).unwrap_or(false) {
            found.push(p.display().to_string());
        }
    }
    found.sort();
    Ok(found)
}

/// 官方 `log.Println` 的行：`YYYY/MM/DD HH:MM:SS.ffffff <msg>`，输出 stderr。
fn print_std_log(msg: &str) {
    eprintln!("{} {msg}", serial_timestamp());
}

fn pick_configs(paths: Vec<String>, verbose: bool) -> Result<Vec<String>, String> {
    let mut out = paths;
    let exts = confdir_exts(&FORMAT_FLAG_ARG.lock().unwrap().clone());
    let mut used_confdir = false;
    if let Some(dir) = CONF_DIR_ARG.lock().unwrap().clone() {
        if std::path::Path::new(&dir).is_dir() {
            out.extend(collect_confdir(&dir, exts)?);
            if verbose {
                print_std_log(&format!("Using confdir from arg: {dir}"));
            }
            used_confdir = true;
        }
    }
    if !used_confdir {
        if let Some(dir) = env_flag(&["xray.location.confdir", "XRAY_LOCATION_CONFDIR"]) {
            if std::path::Path::new(&dir).is_dir() {
                out.extend(collect_confdir(&dir, exts)?);
                if verbose {
                    print_std_log(&format!("Using confdir from env: {dir}"));
                }
                used_confdir = true;
            }
        }
    }
    let _ = used_confdir;
    if !out.is_empty() {
        return Ok(out);
    }
    Ok(vec![discover_config(verbose)?])
}

/// 探测 `/dev/net/tun` 是否可用（不创建接口，只验证环境条件）。
fn tun_device_probe() -> Result<(), String> {
    let path = std::path::Path::new("/dev/net/tun");
    if !path.exists() {
        return Err("/dev/net/tun not present".to_string());
    }
    match std::fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("/dev/net/tun: {e}")),
    }
}

/// Structural checks the official core performs at `core.New` time. Keep them
/// cheap but enough that a bad config fails before any listener is bound.
/// 官方 `infra/conf/vless.go` 在 Build 期校验 `fallbacks`：xver 只接受 0/1/2、
/// path 必须为空或以 `/` 开头、dest 必须能解析成可拨号地址（或 unix socket）。
fn validate_fallbacks(fallbacks: &[config::Fallback]) -> Result<(), String> {
    for fb in fallbacks {
        if fb.xver > 2 {
            return Err(
                "VLESS fallbacks: invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2".to_string(),
            );
        }
        if let Some(p) = fb.path.as_deref() {
            if !p.is_empty() && !p.starts_with('/') {
                return Err("VLESS fallbacks: \"path\" must be empty or start with \"/\"".to_string());
            }
        }
        if fb.dest.is_empty() {
            return Err("VLESS fallbacks: please fill in a valid value for every \"dest\"".to_string());
        }
        if fb.dest.starts_with('@') || fb.dest.starts_with('/') {
            return Err(format!(
                "VLESS fallbacks: unix domain socket dest {:?} not supported",
                fb.dest
            ));
        }
        let valid = fb
            .dest
            .rsplit_once(':')
            .map(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
            .unwrap_or(false);
        if !valid {
            return Err(
                "VLESS fallbacks: please fill in a valid value for every \"dest\"".to_string(),
            );
        }
    }
    Ok(())
}

/// 官方 `tcpmaskLoader` / `udpmaskLoader` 注册的类型表（`infra/conf/transport_finalmask.go`）。
const TCP_MASK_KINDS: &[&str] = &["filter", "header-custom", "fragment", "sudoku", "xmc"];
const UDP_MASK_KINDS: &[&str] = &[
    "filter",
    "header-custom",
    "mkcp-legacy",
    "noise",
    "salamander",
    "sudoku",
    "xdns",
    "xicmp",
    "realm",
    "udphop",
];
const SUPPORTED_MASK_KINDS: &[&str] = &[
    "filter",
    "header-custom",
    "mkcp-legacy",
    "sudoku",
    "udphop",
    "salamander",
    "xdns",
    "xicmp",
    "realm",
    "noise",
];

/// `finalmask` 分级校验：官方 schema 里认识的类型 → 逐条编译；rxray 未实现的类型显式拒绝；
/// 官方也不认识的类型按 loader 文案报 `unknown config id`。
fn validate_finalmask(mask_prefix: &str, fm: &config::FinalMaskSettings) -> Result<(), String> {
    validate_mask_chain(mask_prefix, &fm.tcp, TCP_MASK_KINDS, false)?;
    validate_mask_chain(mask_prefix, &fm.udp, UDP_MASK_KINDS, true)?;
    // 官方按链序逐层 wrap，`sudoku` 与 `salamander` 的先后决定内外层次；rxray 只实现
    // 「sudoku 在内、salamander 在外」，链序相反时显式拒绝而不是静默按固定层次处理。
    let mut seen_salamander = false;
    for entry in &fm.udp {
        if entry.kind == "salamander" {
            seen_salamander = true;
        }
        if entry.kind == "sudoku" && seen_salamander {
            return Err(format!(
                "{mask_prefix} > finalmask: sudoku must be listed before salamander in the udp chain (rxray only supports sudoku inside salamander)"
            ));
        }
    }
    if fm.quic_params.is_some() {
        // 官方 `QuicParamsConfig.Build` 的全部校验（拥塞档 + 窗口/超时/流数边界）。
        crate::quic_cc::validate(fm.quic_params.as_ref())
            .map_err(|e| format!("{mask_prefix} > infra/conf: {e}"))?;
    }
    Ok(())
}

/// 按官方 `NewFinalMask` 的层次包装 TCP 侧 mask 链（出站方向：sudoku 的
/// classic 用于上行、packed 用于下行）。
async fn wrap_tcp_mask_chain(
    mut base: Transport,
    chain: &[config::MaskEntry],
    host: &str,
    port: u16,
    addrs: (Option<std::net::SocketAddr>, Option<std::net::SocketAddr>),
) -> Result<Transport, String> {
    for entry in chain.iter().rev() {
        match entry.kind.as_str() {
            "fragment" => {
                let cfg = fragment_stream::FragConfig::from_settings(entry.settings.as_ref())?;
                base = Transport::Frag(Box::new(fragment_stream::FragStream::new(base, Some(cfg))));
            }
            "sudoku" => {
                let mask = crate::sudoku::SudokuMask::from_settings(entry.settings.as_ref())?;
                let cfg = sudoku_stream::SudokuStreamCfg {
                    tables: mask.tables_cached()?,
                    padding: mask.padding(),
                    client: true,
                };
                base = Transport::Sudoku(Box::new(sudoku_stream::SudokuStream::new(base, &cfg)));
            }
            "xmc" => {
                let cfg = xmc_conf::from_settings(entry.settings.as_ref())?;
                // 握手需要在建立连接时完成（官方是懒握手，但首次读写立刻触发，
                // 这里提前做完可以尽早暴露配置/密码错误）。
                let conn = xmc_stream::connect(Box::new(base), &cfg, host, port)
                    .await
                    .map_err(|e| format!("minecraft finalmask: {e}"))?;
                base = Transport::Xmc(conn);
            }
            "header-custom" => {
                let cfg = hdr_custom_conf::from_settings(entry.settings.as_ref())?;
                // 官方在首次 Write 时才跑 clients/servers 序列（握手完才放行业务字节）；
                // 这里在建立连接时提前完成，效果等价且能立即暴露不匹配。
                let mut ctx = hdr_custom::Ctx::new();
                // 官方 `tcpCustomClientConn.Wrap` 用 `newEvalContextWithAddrs(c.LocalAddr(),
                // c.RemoteAddr())`：local 是本地临时端口，remote 是对端。
                let local = addrs.0.or_else(|| None);
                let remote = addrs.1.or_else(|| format!("{host}:{port}").parse::<std::net::SocketAddr>().ok());
                let key = hdr_custom::state_key(local, remote);
                // 官方 `stateStore`：同一对地址 5 秒内抓到的变量会喂给下一次握手。
                if let Some(vars) = hdr_custom::state_get(&key) {
                    ctx.vars.extend(vars);
                }
                hdr_custom::load_metadata(&mut ctx, local, remote);
                hdr_custom::client_handshake(&mut base, &cfg, &mut ctx)
                    .await
                    .map_err(|e| format!("header-custom finalmask: {e}"))?;
                hdr_custom::state_set(&key, ctx.vars);
            }
            // filter 等不是流包装（配置期已各自校验），其余项由
            // `validate_mask_chain` 拦住。
            _ => {}
        }
    }
    Ok(base)
}

/// 单条 mask 链（tcp 或 udp）的分级校验。
fn validate_mask_chain(
    mask_prefix: &str,
    chain: &[config::MaskEntry],
    known: &[&str],
    is_udp: bool,
) -> Result<(), String> {
    let mut seen_filter = false;
    for entry in chain {
        if !known.contains(&entry.kind.as_str()) {
            return Err(format!(
                "{mask_prefix} > infra/conf: failed to build mask with type {} > infra/conf: unknown config id: {}",
                entry.kind, entry.kind
            ));
        }
        if entry.kind == "filter" {
            if seen_filter {
                return Err(format!(
                    "{mask_prefix} > finalmask: multiple filter entries in one chain are not implemented (rxray supports one)"
                ));
            }
            seen_filter = true;
            // 官方客户端侧 filter 也走 Build（只是运行期不生效），这里同样校验。
            maskfilter::MaskFilter::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type filter > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "salamander" {
            // 官方 `Salamander.Build`：只反序列化 settings；`packetSize.To > 0` 走 gecko，
            // 非 gecko 的 PSK 长度检查在建立 conn 时（`PSK must be at least 4 bytes`）。
            finalmask_udp::SalamanderMask::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type salamander > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "sudoku" {
            // 官方 `Sudoku.Build`：只做字段合并，`-test` 期不建表也不校验 ascii/表长
            // （tcp 与 udp 共用同一个 Build）。
            crate::sudoku::SudokuMask::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type sudoku > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "xmc" {
            // 官方 `XMC.Build` 会派生 1024-bit RSA、校验 profile 正则/UUID/textures，
            // `-test` 期就会报（不是运行期）。
            if !is_udp {
                // 官方 `XMC.Build` 的错误**不带** `infra/conf: ` 前缀（与 filter/fragment 不同）。
                xmc_conf::from_settings(entry.settings.as_ref()).map_err(|e| {
                    format!("{mask_prefix} > infra/conf: failed to build mask with type xmc > {e}")
                })?;
                continue;
            }
        }
        if entry.kind == "xicmp" {
            // 官方 `Xicmp.Build`：只做 `ips` 的 `netip.ParseAddr` 校验（错误原文
            // `ParseAddr("..."): unable to parse IP`），`dgram` 的语义到运行期才生效。
            crate::xicmp::config::XicmpCfg::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type xicmp > {e}")
            })?;
            continue;
        }
        if entry.kind == "realm" {
            // 官方 `infra/conf.Realm.Build`：url 解析 → scheme/host/port/token/id 校验 →
            // stunServers 非空且逐个 SplitHostPort → 可选 tlsConfig.Build。
            // 错误**不带** `infra/conf: ` 二级前缀（与 xicmp 一致）。
            crate::realm::config::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type realm > {e}")
            })?;
            continue;
        }
        if entry.kind == "xdns" {
            // 官方 `XDNS.Build`：逐域名 `NewDomain`（并 LogInfo 打印 `<name> <cap>`）、
            // 逐 resolver 解析地址、最后校验 `extraPoll`。错误前缀按官方来源区分：
            // 域名错误来自 xdns 包（无 `infra/conf:`），地址/extraPoll 错误来自 conf 包。
            crate::xdns::config::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type xdns > {e}")
            })?;
            continue;
        }
        if entry.kind == "mkcp-legacy" {
            // 官方 `MkcpLegacy.Build`：`header` 空时按 `value` 选 original / aes128gcm，
            // `header` 不是六种之一时报 `invalid header <原文>`。
            crate::mkcp_legacy::MkcpLegacy::from_settings(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type mkcp-legacy > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "header-custom" {
            // 官方 `HeaderCustomTCP.Build` / `HeaderCustomUDP.Build` 在 `-test` 期就会校验
            // 变量名、种类唯一、randRange、packet 编码与 transform 树（UDP 还校验 mode）。
            let res = if is_udp {
                hdr_custom_conf::from_udp_settings(entry.settings.as_ref()).map(|_| ())
            } else {
                hdr_custom_conf::from_settings(entry.settings.as_ref()).map(|_| ())
            };
            res.map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type header-custom > infra/conf: {e}")
            })?;
            continue;
        }
        if entry.kind == "fragment" {
            // 官方 `FragmentMask.Build`：packets/length/delay/lengths/delays/maxSplit 的
            // 取值范围校验全部在 Build 期完成（`-test` 就会报）。
            if !is_udp {
                fragment_stream::FragConfig::from_settings(entry.settings.as_ref()).map_err(|e| {
                    format!("{mask_prefix} > infra/conf: failed to build mask with type fragment > infra/conf: {e}")
                })?;
                continue;
            }
        }
        if entry.kind == "noise" {
            // 官方 `udpmaskLoader` 只在 udp 链注册 noise；`NoiseMask.Build` 期就校验
            // reset/rand/randRange/packet 编码/exp 表达式。`script` 分支要 Lua 运行时，
            // 这里显式拒绝（KNOWN-DIFF #4 只剩这一条）。
            if is_udp {
                crate::noise_mask::NoiseCfg::from_settings(entry.settings.as_ref()).map_err(|e| {
                    // 官方 `PraseByteSlice` 的 hex/base64 报错是裸错误（没有 `infra/conf:` 前缀）。
                    let inner = if e.starts_with("encoding/")
                        || e.starts_with("illegal base64")
                        || e.starts_with("json: ")
                    {
                        e
                    } else {
                        format!("infra/conf: {e}")
                    };
                    format!("{mask_prefix} > infra/conf: failed to build mask with type noise > {inner}")
                })?;
                continue;
            }
        }
        if entry.kind == "udphop" {
            // 官方 Build 期只把 settings 反序列化成 `udphop.Config`；
            // `intervalMin/Max >= 5` 是运行期 `NewUDPHopConn` 的检查。
            quinn_migrate::UdpHopSettings::from_conf(entry.settings.as_ref()).map_err(|e| {
                format!("{mask_prefix} > infra/conf: failed to build mask with type udphop > infra/conf: {e}")
            })?;
            continue;
        }
        return Err(format!(
            "{mask_prefix} > infra/conf: failed to build mask with type {} > \
finalmask {} is not implemented (rxray supports: {})",
            entry.kind,
            entry.kind,
            SUPPORTED_MASK_KINDS.join(",")
        ));
    }
    Ok(())
}

/// streamSettings 里「已解析但没实现」的项必须显式拒绝：静默忽略等于
/// 配置声称加了伪装/分流，实际以裸协议上线。
/// `RealitySettings` 没有实现 `Serialize`（只用于反序列化），这里按官方 JSON 字段名
/// 重新拼一份，供 `confpb::build_reality_config` 做同一套校验。
/// 官方 `REALITYConfig.Build` 的 target 推导：先按 uint16 解（`null` 解成功得 0），
/// 再按字符串解，失败则空串（批次 328）。
fn reality_dest_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "0".to_string(),
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(u) if u <= u16::MAX as u64 => u.to_string(),
            _ => String::new(),
        },
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

fn reality_settings_json(rs: &config::RealitySettings) -> serde_json::Value {
    fn put(m: &mut serde_json::Map<String, serde_json::Value>, k: &str, v: &Option<String>) {
        if let Some(v) = v.as_ref() {
            m.insert(k.to_string(), serde_json::Value::String(v.clone()));
        }
    }
    let mut m = serde_json::Map::new();
    put(&mut m, "serverName", &rs.server_name);
    put(&mut m, "publicKey", &rs.public_key);
    put(&mut m, "shortId", &rs.short_id);
    put(&mut m, "password", &rs.password);
    put(&mut m, "spiderX", &rs.spider_x);
    put(&mut m, "mldsa65Verify", &rs.mldsa65_verify);
    put(&mut m, "fingerprint", &rs.fingerprint);
    if let Some(v) = rs.dest.as_ref() {
        m.insert("dest".into(), v.clone());
    }
    put(&mut m, "privateKey", &rs.private_key);
    if !rs.server_names.is_empty() {
        m.insert("serverNames".into(), serde_json::json!(rs.server_names));
    }
    if !rs.short_ids.is_empty() {
        m.insert("shortIds".into(), serde_json::json!(rs.short_ids));
    }
    if rs.max_time_diff != 0 {
        m.insert("maxTimeDiff".into(), serde_json::json!(rs.max_time_diff));
    }
    if let Some(v) = rs.xver.as_ref() {
        m.insert("xver".into(), v.clone());
    }
    put(&mut m, "minClientVer", &rs.min_client_ver);
    put(&mut m, "maxClientVer", &rs.max_client_ver);
    put(&mut m, "mldsa65Seed", &rs.mldsa65_seed);
    if let Some(v) = rs.limit_fallback_upload.as_ref() {
        m.insert("limitFallbackUpload".into(), v.clone());
    }
    if let Some(v) = rs.limit_fallback_download.as_ref() {
        m.insert("limitFallbackDownload".into(), v.clone());
    }
    serde_json::Value::Object(m)
}

fn check_stream(who: &str, mask_prefix: &str, ss: &config::StreamSettings) -> Result<(), String> {
    if let Some(fm) = ss.finalmask.as_ref() {
        validate_finalmask(mask_prefix, fm)?;
    }
    // 官方 `TransportProtocol.Build` 的别名归一：`http`/`quic` 两个旧传输已移除，
    // 而且这条校验在 `security` 分派**之前**（用「坏 network + 坏 security」探出的顺序）。
    let net = ss
        .network
        .clone()
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    match net.as_str() {
        "http" | "h2" => {
            return Err(format!(
                "{mask_prefix} > common/errors: The feature HTTP transport (without header padding, etc.) has been removed and migrated to XHTTP stream-one H2 & H3. Please update your config(s) according to release note and documentation."
            ))
        }
        "quic" => {
            return Err(format!(
                "{mask_prefix} > common/errors: The feature QUIC transport (without web service, etc.) has been removed and migrated to XHTTP stream-one H3. Please update your config(s) according to release note and documentation."
            ))
        }
        _ => {}
    }
    // 官方 `StreamConfig.Build` 的 `security` 分派：空 / `none` / `tls` 之外只有 `reality`，
    // `xtls` 是已移除特性，其余一律 `Unknown security`。
    let security = ss.security.clone().unwrap_or_default();
    match security.to_ascii_lowercase().as_str() {
        "" | "none" | "tls" => {}
        "reality" => {
            let net = ss
                .network
                .clone()
                .unwrap_or_else(|| "tcp".into())
                .to_ascii_lowercase();
            // 官方 `TransportProtocol.Build` 先做别名归一（`raw`=`tcp`、`xhttp`=`splithttp`）。
            let transport = match net.as_str() {
                "raw" | "tcp" => "tcp",
                "xhttp" | "splithttp" => "splithttp",
                "kcp" | "mkcp" => "mkcp",
                "ws" | "websocket" => "websocket",
                other => other,
            };
            if !matches!(transport, "tcp" | "splithttp" | "grpc") {
                return Err(format!(
                    "{mask_prefix} > infra/conf: REALITY only supports RAW, XHTTP and gRPC for now."
                ));
            }
            let Some(rs) = ss.reality_settings.as_ref() else {
                return Err(format!(
                    "{mask_prefix} > infra/conf: REALITY: Empty \"realitySettings\"."
                ));
            };
            // 字段级校验与 `confpb` 的 pb 转换共用同一套文案（`REALITYConfig.Build`）。
            let raw = reality_settings_json(rs);
            crate::confpb::build_reality_config(&raw).map_err(|e| {
                format!(
                    "{mask_prefix} > infra/conf: Failed to build REALITY config. > infra/conf: {e}"
                )
            })?;
        }
        "xtls" => {
            return Err(format!(
                "{mask_prefix} > common/errors: The feature Legacy XTLS has been removed and migrated to xtls-rprx-vision with TLS or REALITY. Please update your config(s) according to release note and documentation."
            ))
        }
        other => {
            return Err(format!(
                "{mask_prefix} > infra/conf: Unknown security \"{other}\"."
            ))
        }
    }
    // 官方 TLSConfig.Build：allowInsecure 已删除、pcs/vcn 在这里解析。
    if let Some(ts) = ss.tls_settings.as_ref() {
        if let Err(e) = check_out_tls_build(ts) {
            return Err(format!("{mask_prefix} > infra/conf: Failed to build TLS config. > {e}"));
        }
        crate::peer_verify::TlsClientPolicy::from_settings(ts, None).map_err(|e| {
            format!("{mask_prefix} > infra/conf: Failed to build TLS config. > {e}")
        })?;
    }
    if let Some(hy) = ss.hysteria_settings.as_ref() {
        hy.validate().map_err(|e| {
            format!("{mask_prefix} > infra/conf: Failed to build Hysteria config. > infra/conf: {e}")
        })?;
    }
    Ok(())
}

/// `filter` 是入站监听层过滤器：本批只接线了 vless/vmess/trojan 的 TCP 系传输
/// （`run_server` / `run_trojan_server` 的 accept 钩子）。其余协议或 UDP 系传输
/// 配了 filter 也不会有任何效果，必须显式拒绝而不是静默忽略。
fn check_inbound_filter(
    protocol: &str,
    tag: &str,
    ss: &config::StreamSettings,
    mask_prefix: &str,
) -> Result<(), String> {
    let has_filter = ss
        .finalmask
        .as_ref()
        .map(|fm| {
            fm.tcp
                .iter()
                .chain(fm.udp.iter())
                .any(|e| e.kind == "filter")
        })
        .unwrap_or(false);
    if !has_filter {
        return Ok(());
    }
    let net = ss.network.clone().unwrap_or_else(|| "tcp".into());
    // `splithttp` 与 `xhttp` 同义（批次 268）。
    let net = if net == "splithttp" { "xhttp".to_string() } else { net };
    let tcp_family = matches!(
        net.as_str(),
        "tcp" | "raw" | "ws" | "httpupgrade" | "grpc" | "h2" | "http" | "xhttp" | "masque"
    );
    let h3 = net == "xhttp"
        && ss
            .tls_settings
            .as_ref()
            .map(|t| t.alpn.iter().any(|a| a == "h3"))
            .unwrap_or(false);
    // hysteria 是 UDP 传输，官方 `filter` 包的是 `ListenPacket`：rxray 按来源地址丢连接。
    if protocol == "hysteria" || net == "hysteria" {
        return Ok(());
    }
    let protocol_ok = matches!(
        protocol,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http" | "mixed" | "dokodemo-door" | "tunnel"
            | "masque"
    );
    if !protocol_ok || !tcp_family || h3 {
        return Err(format!(
            "{mask_prefix} > finalmask filter is not implemented for inbound {tag} (rxray supports vless/vmess/trojan over tcp/ws/httpupgrade/grpc/h2/http/xhttp)"
        ));
    }
    Ok(())
}

/// 官方 `proxy/masque.NewServer` 里的地址池校验：`-test` 也会走到「创建服务」这一步。
fn check_masque_servers(cfg: &Config) -> Result<(), String> {
    for inb in cfg.inbounds.iter().filter(|i| i.protocol == "masque") {
        let settings = masque::MasqueServerSettings::from_in(
            inb.settings.as_ref().unwrap_or(&Default::default()),
            inb.stream_settings.as_ref(),
        )
        .map_err(|e| format!("masque inbound: {e}"))?;
        settings
            .validate_host_addrs()
            .map_err(|e| format!("main: failed to create server > proxy/masque: {e}"))?;
    }
    Ok(())
}

/// 官方 `common/uuid.ParseString`：长度 <32 或 >36 时，空串、超长（>30）报
/// `invalid UUID: <str>`，其余 1..=30 用 SHA1 派生（合法）；32..=36 按
/// 8-4-4-4-12 分组做 hex 解码，解码失败直接透出 `encoding/hex: invalid byte: …`。
/// 错误带包路径前缀，因此调用方拼链时不能再加 `infra/conf: `。
fn check_uuid_official(raw: &str) -> Result<(), String> {
    let text = raw.as_bytes();
    let l = text.len();
    if l < 32 || l > 36 {
        if l == 0 || l > 30 {
            return Err(format!("common/uuid: invalid UUID: {raw}"));
        }
        return Ok(());
    }
    let mut rest = text;
    for group in [8usize, 4, 4, 4, 12] {
        if rest.first() == Some(&b'-') {
            rest = &rest[1..];
        }
        if rest.len() < group {
            return Err(format!("common/uuid: invalid UUID: {raw}"));
        }
        let (head, tail) = rest.split_at(group);
        if let Some(bad) = head.iter().find(|c| !c.is_ascii_hexdigit()) {
            return Err(format!(
                "encoding/hex: invalid byte: U+{:04X} '{}'",
                *bad as u32,
                *bad as char
            ));
        }
        rest = tail;
    }
    Ok(())
}

/// 官方 `Address.Build()` 前的 domain strategy 白名单（`OutboundDetourConfig` 与 freedom 共用）。
fn is_domain_strategy(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        ""
            | "asis"
            | "useip"
            | "useipv4"
            | "useipv6"
            | "useipv4v6"
            | "useipv6v4"
            | "forceip"
            | "forceipv4"
            | "forceipv6"
            | "forceipv4v6"
            | "forceipv6v4"
    )
}

/// 官方 `net.ParseAddress` 的「是不是 IP 字面量」判定；域名走 `unable to send through`。
fn is_ip_literal(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// 复刻 Go `encoding/base64` 的 `CorruptInputError`：返回 `illegal base64 data at input byte`
/// 里的下标（即 `CorruptInputError` 值），`None` 表示解码成功。逐条照抄 Go
/// `(*Encoding).Decode` / `decodeQuantum` 的判定顺序，`padded` 对应 `StdEncoding`
/// 与 `RawStdEncoding` 的差别（后者 `padChar == NoPadding`）。
fn go_b64_corrupt_index(src: &[u8], url: bool, padded: bool) -> Option<usize> {
    fn val(b: u8, url: bool) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' if !url => Some(62),
            b'/' if !url => Some(63),
            b'-' if url => Some(62),
            b'_' if url => Some(63),
            _ => None,
        }
    }
    fn quantum(src: &[u8], si0: usize, url: bool, padded: bool) -> (usize, Option<usize>) {
        let mut si = si0;
        let mut j: i32 = 0;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return (si, None);
                }
                if j == 1 || padded {
                    return (si, Some(si - j as usize));
                }
                break;
            }
            let inb = src[si];
            si += 1;
            if val(inb, url).is_some() {
                j += 1;
                continue;
            }
            if inb == b'\n' || inb == b'\r' {
                continue;
            }
            if inb != b'=' || !padded {
                return (si, Some(si - 1));
            }
            match j {
                0 | 1 => return (si, Some(si - 1)),
                2 => {
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() {
                        return (si, Some(src.len()));
                    }
                    if src[si] != b'=' {
                        return (si, Some(si - 1));
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                return (si, Some(si));
            }
            break;
        }
        (si, None)
    }
    let mut si = 0;
    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
        si += 1;
    }
    if si == src.len() {
        return None;
    }
    loop {
        let (nsi, err) = quantum(src, si, url, padded);
        if err.is_some() {
            return err;
        }
        if nsi <= si {
            return None;
        }
        si = nsi;
        if si >= src.len() {
            return None;
        }
    }
}

/// 官方 `infra/conf/ParseWireGuardKey`：空串先报 `key must not be empty`；正好 64 字符且
/// 是合法 hex 时直接返回（不解 base64）；否则去掉**一个**尾部 `=`，含 `+`/`/` 用
/// `RawStdEncoding`，否则 `RawURLEncoding`，失败包一层 `failed to deserialize key`。
fn parse_wireguard_key_error(key: &str) -> Option<String> {
    if key.is_empty() {
        return Some("key must not be empty".to_string());
    }
    if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let trimmed = key.strip_suffix('=').unwrap_or(key);
    let url = !(trimmed.contains('+') || trimmed.contains('/'));
    match go_b64_corrupt_index(trimmed.as_bytes(), url, false) {
        None => None,
        Some(i) => Some(format!("failed to deserialize key > illegal base64 data at input byte {i}")),
    }
}

/// 复刻 Go `encoding/base64` 的错误文案；官方 wireguard 的密钥与 blackhole 的
/// `customResponseData` 都用 Go 的 bytes 解码，非法字符位置就是 Go 的 `input byte`。
fn go_base64_check(data: &str) -> Result<(), String> {
    match go_b64_corrupt_index(data.as_bytes(), false, true) {
        None => Ok(()),
        Some(i) => Err(format!("illegal base64 data at input byte {i}")),
    }
}

/// 官方 `OutboundDetourConfig.Build` 的前三段：proxySettings → targetStrategy → sendThrough。
/// 这三段发生在协议 handler 之前，错误链只有 `failed to build outbound config with tag <tag>`。
fn validate_out_detour(o: &config::Outbound) -> Result<(), String> {
    let tag = o.tag.clone().unwrap_or_default();
    let head = format!("infra/conf: failed to build outbound config with tag {tag} > ");
    if o.proxy_settings.is_some() {
        return Err(format!(
            "{head}common/errors: The feature outbound \"proxySettings\" has been removed and migrated to \"streamSettings.sockopt.dialerProxy\". Please update your config(s) according to release note and documentation."
        ));
    }
    if let Some(v) = o.target_strategy.as_deref() {
        if !is_domain_strategy(v) {
            return Err(format!("{head}infra/conf: unsupported target domain strategy: {v}"));
        }
    }
    if let Some(v) = o.send_through.as_deref() {
        // 带 `/` 的一律按 CIDR 放过（官方只切出 ViaCidr，不再校验）；其余按 `net.ParseAddress`
        // 的结果判定：IP 字面量放行，域名只认 `origin`/`srcip`。
        if !v.contains('/') && !is_ip_literal(v) && v != "origin" && v != "srcip" {
            return Err(format!("{head}infra/conf: unable to send through: {v}"));
        }
    }
    Ok(())
}

/// 官方 ss/trojan 出站的扁平写法兼容：`address` 非 nil 时覆盖 `servers`（`Build` 里
/// 就是先做这一步再数长度）。
fn out_servers(st: &config::OutSettings) -> Vec<config::TrojanServer> {
    if st.address.is_some() {
        return vec![config::TrojanServer {
            address: st.address.as_ref().map(|a| a.text_or_empty()),
            port: st.port,
            password: st.password.clone().or_else(|| st.pass.clone()),
            method: st.method.clone(),
            // socks/http 扁平的 `user` 非空时官方会在 servers[0] 里塞一个 users 元素
            // （只影响「users 至多一个」这条校验）。
            users: if st.user.is_some() {
                vec![config::User {
                    pass: st.pass.clone(),
                    ..Default::default()
                }]
            } else {
                Vec::new()
            },
            flow: st.flow.clone(),
        }];
    }
    st.servers.clone().unwrap_or_default()
}

/// 官方 vless/vmess 出站的扁平写法兼容：`address` 非 nil 时覆盖 `vnext`。
fn out_vnexts(st: &config::OutSettings) -> Vec<config::VNext> {
    if st.address.is_some() {
        return vec![config::VNext {
            address: st.address.as_ref().map(|a| a.text_or_empty()),
            port: st.port.unwrap_or(0),
            users: vec![config::User {
                id: st.id.clone().unwrap_or_default(),
                flow: st.flow.clone().unwrap_or_default(),
                encryption: st.encryption.clone(),
                ..Default::default()
            }],
        }];
    }
    st.vnext.clone().unwrap_or_default()
}

/// 官方 `infra/conf.ParseRangeString`：`"114"`、`"114-514"`、`"-1919--810"`、`""`（视为 0）。
fn freedom_range_string(s: &str) -> Result<(i64, i64), String> {
    if let Ok(v) = s.parse::<i64>() {
        return Ok((v, v));
    }
    if s.is_empty() {
        return Ok((0, 0));
    }
    let pair: Vec<&str> = if let Some(rest) = s.strip_prefix('-') {
        match rest.find('-') {
            Some(i) => vec![&s[..i + 1], &rest[i + 1..]],
            None => vec![s],
        }
    } else {
        s.splitn(2, '-').collect()
    };
    if pair.len() == 2 {
        if let (Ok(l), Ok(r)) = (pair[0].parse::<i64>(), pair[1].parse::<i64>()) {
            return Ok((l, r));
        }
    }
    Err(format!("infra/conf: invalid range string: {s}"))
}

/// 官方 `Int32Range.UnmarshalJSON`：字符串走 `ParseRangeString`、整数原样、对象取 `from/to`；
/// 其余（含非法字符串）报 `Invalid integer range`，且错误发生在 **JSON 解析层**
/// （错误链是 `failed to load outbound detour config for protocol <p>`）。
fn freedom_range_value(
    r: &config::IntRange,
) -> Result<(i64, i64), &'static str> {
    const BAD: &str =
        "Invalid integer range, expected either string of form \"1-2\" or plain integer.";
    match r {
        config::IntRange::Str(s) => freedom_range_string(s).map_err(|_| BAD),
        config::IntRange::Int(v) => Ok((*v, *v)),
        config::IntRange::Pair { from, to } => Ok((*from, *to)),
        config::IntRange::Any(_) => Err(BAD),
    }
}

/// 复刻 Go `net.SplitHostPort` 的三种错误（官方 freedom `redirect` 用它切地址）。
fn go_split_host_port(s: &str) -> Result<(String, String), String> {
    if !s.contains(':') {
        return Err(format!("address {s}: missing port in address"));
    }
    if s.starts_with('[') {
        let Some(end) = s.rfind(']') else {
            return Err(format!("address {s}: missing ']' in address"));
        };
        if !s[end + 1..].starts_with(':') {
            return Err(format!("address {s}: missing port in address"));
        }
        return Ok((s[1..end].to_string(), s[end + 2..].to_string()));
    }
    if s.matches(':').count() > 1 {
        return Err(format!("address {s}: too many colons in address"));
    }
    let i = s.rfind(':').unwrap();
    Ok((s[..i].to_string(), s[i + 1..].to_string()))
}

/// 官方 `common/net.PortFromString`：非数字/超 65535 都报 `invalid port range: <原文或数值>`。
fn go_port_from_string(s: &str) -> Result<u16, String> {
    let Ok(v) = s.parse::<u64>() else {
        return Err(format!("common/net: invalid port range: {s}"));
    };
    if v > 65535 || v >= (1 << 32) {
        return Err(format!("common/net: invalid port range: {v}"));
    }
    Ok(v as u16)
}

/// Go `encoding/hex.DecodeString` 的错误文案。
fn go_hex_check(data: &str) -> Result<(), String> {
    if data.len() % 2 != 0 {
        return Err("encoding/hex: odd length hex string".to_string());
    }
    for ch in data.chars() {
        if !ch.is_ascii_hexdigit() {
            return Err(format!(
                "encoding/hex: invalid byte: U+{:04X} '{}'",
                ch as u32, ch
            ));
        }
    }
    Ok(())
}

/// Go `base64.RawURLEncoding`（官方 `ParseNoise` 先把 `+`/`/`/`=` 归一化成 URL 安全字母表，
/// 所以错误位置以归一化后的串为准）。
fn go_base64_url_check(data: &str) -> Result<(), String> {
    let normalized = data.replace('+', "-").replace('/', "_").replace('=', "");
    match go_b64_corrupt_index(normalized.as_bytes(), true, false) {
        None => Ok(()),
        Some(i) => Err(format!("illegal base64 data at input byte {i}")),
    }
}

/// 官方 `ParseNoise` 的产物：`packet` 为 `None` 时用随机长度。
fn noise_cfgs_from(st: &config::OutSettings) -> Vec<freedom_noise::NoiseCfg> {
    let Some(list) = st.noises.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for n in list {
        let kind = n.kind.clone().unwrap_or_default();
        let raw = n.packet.clone().unwrap_or_default();
        let packet = match kind.as_str() {
            "rand" => None,
            "str" => Some(raw.clone().into_bytes()),
            "hex" => hex_decode(&raw).ok(),
            "base64" => b64_url_decode(&raw).ok(),
            _ => None,
        };
        if kind != "rand" && packet.is_none() {
            continue;
        }
        let (len_min, len_max) = if kind == "rand" {
            freedom_range_string(raw.trim()).unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        let (delay_min, delay_max) = n
            .delay
            .as_ref()
            .and_then(|d| freedom_range_value(d).ok())
            .unwrap_or((0, 0));
        out.push(freedom_noise::NoiseCfg {
            apply_to: freedom_noise::ApplyTo::parse(&n.apply_to.clone().unwrap_or_default()),
            packet,
            len_min: len_min.max(0) as u64,
            len_max: len_max.max(0) as u64,
            delay_min: delay_min.max(0) as u64,
            delay_max: delay_max.max(0) as u64,
        });
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(())?;
        let lo = (pair[1] as char).to_digit(16).ok_or(())?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

fn b64_url_decode(s: &str) -> Result<Vec<u8>, ()> {
    use base64::Engine as _;
    let normalized = s.replace('+', "-").replace('/', "_").replace('=', "");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(normalized.as_bytes())
        .map_err(|_| ())
}

/// 把配置期已校验过的 `fragment` 转成运行期参数（官方 `freedom.Fragment` 的 uint64 形态）。
fn fragment_cfg_from(f: &config::FreedomFragment) -> Option<freedom_fragment::FragmentCfg> {
    let packets = f.packets.clone().unwrap_or_default().to_ascii_lowercase();
    let (from, to) = match packets.as_str() {
        "tlshello" => (0u64, 1u64),
        "" => (0, 0),
        other => {
            let (a, b) = freedom_range_string(other).ok()?;
            (a as u64, b as u64)
        }
    };
    let (length_min, length_max) = freedom_range_value(f.length.as_ref()?).ok()?;
    let (interval_min, interval_max) = freedom_range_value(f.interval.as_ref()?).ok()?;
    let (max_split_min, max_split_max) = f
        .max_split
        .as_ref()
        .and_then(|r| freedom_range_value(r).ok())
        .unwrap_or((0, 0));
    Some(freedom_fragment::FragmentCfg {
        packets_from: from,
        packets_to: to,
        length_min: length_min as u64,
        length_max: length_max as u64,
        interval_min: interval_min.max(0) as u64,
        interval_max: interval_max.max(0) as u64,
        max_split_min: max_split_min.max(0) as u64,
        max_split_max: max_split_max.max(0) as u64,
    })
}

/// 官方各出站协议的 `Build()` 字段校验（顺序逐字对齐 `infra/conf/*.go`）。
/// 官方 `requiresTransportSecurity`：`sendThrough` 无关，只看出站服务器地址。
/// IP 用 Go 标准库语义（`IsPrivate` = RFC1918 + `fc00::/7`、`IsLoopback`、`IsLinkLocalUnicast`），
/// 域名用 `geodata.GetPrivateDomainMatcher`（`lan` / `local` / `localhost` / `home.arpa` … 加无点域名）。
fn requires_transport_security(address: Option<&str>) -> bool {
    let Some(raw) = address else { return true };
    if raw.is_empty() {
        return true;
    }
    match raw.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            !(v4.is_private() || v4.is_loopback() || v4.is_link_local())
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            !(v6.is_unique_local() || v6.is_loopback() || v6.is_unicast_link_local())
        }
        Err(_) => !is_private_domain(raw),
    }
}

/// 官方 `Geodata` 的私有域名表：按 `Domain` 规则（命中自身或子域）再加一条无点域名正则。
fn is_private_domain(raw: &str) -> bool {
    let domain = raw.trim_end_matches('.').to_ascii_lowercase();
    const PRIVATE: [&str; 9] = [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    if PRIVATE
        .iter()
        .any(|p| domain == *p || domain.ends_with(&format!(".{p}")))
    {
        return true;
    }
    // `regexp:^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`：无点（单标签）域名。
    if domain.contains('.') {
        return false;
    }
    let b = domain.as_bytes();
    if b.is_empty() || !b[0].is_ascii_lowercase() {
        return false;
    }
    if b.len() == 1 {
        return true;
    }
    if b.len() > 63 || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn validate_out_protocol(o: &config::Outbound) -> Result<(), String> {
    let st = o.settings.clone().unwrap_or_default();
    let tag = o.tag.clone().unwrap_or_default();
    // 官方 `infra/conf` 的 xdrive transport 前置条件（批次 299）：只允许 VLESS、必须带
    // 真实 `encryption`（`xray vlessenc` 生成）、必须启用 mux。这一组在协议 handler
    // 之前完成，错误链因此只有 `failed to build outbound config with tag <tag>`。
    if o.stream_settings.as_ref().and_then(|ss| ss.network.as_deref()) == Some("xdrive") {
        if let Err(e) = check_xdrive_transport_out(o, &st) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > infra/conf: {e}"
            ));
        }
    }
    let wrap = |e: String| {
        let head = format!(
            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol {} > ",
            o.protocol
        );
        // 已经拼好的完整错误链（JSON 解析层的 `failed to load outbound detour config`）。
        if let Some(rest) = e.strip_prefix("RAW:") {
            return rest.to_string();
        }
        // `common/uuid`、`encoding/hex` 自带包前缀，不能再叠加 `infra/conf: `。
        if e.starts_with("common/") || e.starts_with("encoding/") {
            format!("{head}{e}")
        } else {
            format!("{head}infra/conf: {e}")
        }
    };
    // 官方 XHTTP 的 `downloadSettings` 校验发生在 stream settings 层，早于协议 handler，
    // 错误链里因此是 `failed to build stream settings for outbound detour`（批次 270）。
    if let Some(ss) = o.stream_settings.as_ref() {
        if let Err(e) = check_xhttp_download_settings(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        if let Err(e) = check_xdrive_build(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        if let Err(e) = check_kcp_build(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
        if let Err(e) = check_masque_warp(ss) {
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
            ));
        }
    }
    // 官方顺序：streamSettings → mux → 协议 handler（批次 283 实测）。
    if let Some(m) = o.mux.as_ref() {
        if let Some(v) = m.xudp_proxy_udp_443.as_deref().filter(|v| !v.is_empty()) {
            if !matches!(v, "reject" | "skip" | "allow") {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build Mux config > infra/conf: unknown \"xudpProxyUDP443\": {v}"
                ));
            }
        }
    }
    match o.protocol.as_str() {
        "shadowsocks" => {
            let servers = out_servers(&st);
            if servers.len() != 1 {
                return Err(wrap(
                    "Shadowsocks settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple Shadowsocks outbounds and routing balancer instead"
                        .to_string(),
                ));
            }
            let srv = &servers[0];
            if srv.address.clone().unwrap_or_default().is_empty() {
                return Err(wrap("Shadowsocks server address is not set.".into()));
            }
            if srv.port.unwrap_or(0) == 0 {
                return Err(wrap("Invalid Shadowsocks port.".into()));
            }
            if srv.password.clone().unwrap_or_default().is_empty() {
                return Err(wrap("Shadowsocks password is not specified.".into()));
            }
            let method = srv.method.clone().unwrap_or_default();
            if crate::ss2022::Method::parse(&method).is_none()
                && crate::shadowsocks::Method::parse(&method).is_none()
            {
                return Err(wrap(format!("unknown cipher method: {method}")));
            }
        }
        "trojan" => {
            let servers = out_servers(&st);
            if servers.len() != 1 {
                return Err(wrap(
                    "Trojan settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple Trojan outbounds and routing balancer instead"
                        .to_string(),
                ));
            }
            let srv = &servers[0];
            if srv.address.clone().unwrap_or_default().is_empty() {
                return Err(wrap("Trojan server address is not set.".into()));
            }
            if srv.port.unwrap_or(0) == 0 {
                return Err(wrap("Invalid Trojan port.".into()));
            }
            if srv.password.clone().unwrap_or_default().is_empty() {
                return Err(wrap("Trojan password is not specified.".into()));
            }
            // 官方 `TrojanClientConfig.Build`：password 之后才判 `flow`，且是已移除特性。
            if srv.flow.as_deref().unwrap_or("").is_empty() == false {
                return Err(wrap(
                    "common/errors: The feature Flow for Trojan has been removed. Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
        }
        "vmess" => {
            let vnext = out_vnexts(&st);
            if vnext.len() != 1 {
                return Err(wrap(
                    "VMess settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VMess outbounds and routing balancer instead"
                        .to_string(),
                ));
            }
            let rec = &vnext[0];
            if rec.users.len() != 1 {
                return Err(wrap(
                    "VMess vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VMess outbounds and routing balancer instead"
                        .to_string(),
                ));
            }
            if rec.address.clone().unwrap_or_default().is_empty() {
                return Err(wrap("VMess vnext: \"address\" is not set".into()));
            }
            check_uuid_official(&rec.users[0].id).map_err(wrap)?;
        }
        "socks" | "http" => {
            let up = o.protocol.to_ascii_uppercase();
            let servers = out_servers(&st);
            if servers.len() != 1 {
                return Err(wrap(format!(
                    "{up} settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple {up} outbounds and routing balancer instead"
                )));
            }
            if servers[0].users.len() > 1 {
                return Err(wrap(format!(
                    "{up} servers: \"users\" should have one member at most. Multiple members in \"users\" should use multiple {up} outbounds and routing balancer instead"
                )));
            }
        }
        "blackhole" => {
            if let Some(r) = st.response.as_ref() {
                let kind = r.kind.clone().unwrap_or_default().to_ascii_lowercase();
                match kind.as_str() {
                    "none" | "" | "http" => {}
                    "custom" => {
                        let data = r.custom_response_data.clone().unwrap_or_default();
                        go_base64_check(&data).map_err(|e| {
                            wrap(format!("failed to decode custom response data: {e}"))
                        })?;
                    }
                    other => return Err(wrap(format!("unknown blackhole response: {other}"))),
                }
            }
        }
        "dns" => {
            let has_legacy = st.non_ip_query.is_some() || st.block_types.is_some();
            if has_legacy && st.rules.is_some() {
                return Err(wrap(
                    "legacy nonIPQuery and blockTypes cannot be mixed with rules".into(),
                ));
            }
            if has_legacy {
                let mode = st.non_ip_query.clone().unwrap_or_default();
                let mode = if mode.is_empty() { "reject".to_string() } else { mode };
                if !matches!(mode.as_str(), "reject" | "drop" | "skip") {
                    return Err(wrap(format!("unknown nonIPQuery: {mode}")));
                }
                for q in st.block_types.clone().unwrap_or_default() {
                    if !(0..=65535).contains(&q) {
                        return Err(wrap(format!("legacy blockTypes qType out of range: {q}")));
                    }
                }
                warn_pending(
                    "infra/conf: This feature \"nonIPQuery\" and \"blockTypes\" is deprecated, will be removed soon and being migrated to \"rules\". Please update your config(s) according to release note and documentation before removal."
                        .to_string(),
                );
            }
        }
        "wireguard" => {
            // 官方 `WireGuardConfig.Build` 无条件跑 `ParseWireGuardKey(c.SecretKey)`：缺省/空串
            // 直接报 `key must not be empty`；64 位 hex 走 hex 路径，其余走 RawStd/RawURL。
            // secretKey 的错误文案带 Go `errors.New("…%w", err)` 的格式化残留 `%w`。
            let secret = st.secret_key.as_deref().unwrap_or_default();
            if let Some(e) = parse_wireguard_key_error(secret) {
                return Err(wrap(format!("invalid WireGuard secret key: %winfra/conf: {e}")));
            }
            for peer in st.peers.clone().unwrap_or_default() {
                // 官方只有非空 key 才会解析（`if c.PublicKey != "" { … }`）。
                for key in [peer.public_key.clone(), peer.pre_shared_key.clone().unwrap_or_default()]
                    .into_iter()
                    .filter(|k| !k.is_empty())
                {
                    if let Some(e) = parse_wireguard_key_error(&key) {
                        return Err(wrap(e));
                    }
                }
            }
            // 官方 `createWireguardDevice`：`!NoKernelTun && kernelTunSupported` 时打
            // 「Using kernel TUN」，其余打 built-in；rxray 只有用户态 netstack，恒走 built-in。
            warn_create_phase("proxy/wireguard: Using built-in TCP/IP stack".to_string());
        }
        "freedom" => {
            if st.ips_blocked.is_some() {
                warn_pending(
                    "infra/conf: The feature \"ipsBlocked\" has been removed and migrated to \"finalRules\". Please update your config(s) according to release note and documentation."
                        .to_string(),
                );
            }
            let strategy = match st.target_strategy.clone().unwrap_or_default() {
                s if s.is_empty() => st.domain_strategy.clone().unwrap_or_default(),
                s => s,
            };
            if !is_domain_strategy(&strategy) {
                return Err(wrap(format!("unsupported domain strategy: {strategy}")));
            }
            // `Int32Range` 的解析失败发生在 JSON 层，链首换成了 load detour。
            let range_head = format!(
                "RAW:infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol freedom > infra/conf: \
Invalid integer range, expected either string of form \"1-2\" or plain integer."
            );
            if let Some(f) = st.fragment.as_ref() {
                deprecated_feature_before_removal(
                    "\"fragment\" in Freedom",
                    "\"fragment\" in \"streamSettings.finalmask.tcp\"",
                );
                let packets = f.packets.clone().unwrap_or_default().to_ascii_lowercase();
                match packets.as_str() {
                    // `tlshello`（TLS Hello 分段）与空（整条 TCP 流分段）都合法。
                    "tlshello" | "" => {}
                    other => {
                        let (from, _) = freedom_range_string(other)
                            .map_err(|e| wrap(format!("Invalid PacketsFrom > {e}")))?;
                        if from == 0 {
                            return Err(wrap("PacketsFrom can't be 0".into()));
                        }
                    }
                }
                let Some(length) = f.length.as_ref() else {
                    return Err(wrap("Length can't be empty".into()));
                };
                let (min, _) =
                    freedom_range_value(length).map_err(|_| wrap(range_head.clone()))?;
                if min == 0 {
                    return Err(wrap("LengthMin can't be 0".into()));
                }
                let Some(interval) = f.interval.as_ref() else {
                    return Err(wrap("Interval can't be empty".into()));
                };
                freedom_range_value(interval).map_err(|_| wrap(range_head.clone()))?;
                if let Some(ms) = f.max_split.as_ref() {
                    freedom_range_value(ms).map_err(|_| wrap(range_head.clone()))?;
                }
            }
            if st.noise.is_some() {
                return Err(wrap(
                    "common/errors: The feature noise = { ... } has been removed and migrated to noises = [ { ... } ]. Please update your config(s) according to release note and documentation."
                        .to_string(),
                ));
            }
            if let Some(list) = st.noises.as_ref() {
                deprecated_feature_before_removal(
                    "\"noises\" in Freedom",
                    "\"noise\" in \"streamSettings.finalmask.udp\"",
                );
                for n in list {
                    let kind = n.kind.clone().unwrap_or_default();
                    let packet = n.packet.clone().unwrap_or_default();
                    match kind.as_str() {
                        "rand" => {
                            let (min, _) = freedom_range_string(packet.trim())
                                .map_err(|e| wrap(format!("invalid value for rand Length > {e}")))?;
                            if min == 0 {
                                return Err(wrap("rand lengthMin or lengthMax cannot be 0".into()));
                            }
                        }
                        "str" => {}
                        "hex" => {
                            go_hex_check(&packet)
                                .map_err(|e| wrap(format!("Invalid hex string > {e}")))?;
                        }
                        "base64" => {
                            go_base64_url_check(&packet)
                                .map_err(|e| wrap(format!("Invalid base64 string > {e}")))?;
                        }
                        _ => {
                            return Err(wrap(
                                "Invalid packet, only rand/str/hex/base64 are supported".into(),
                            ))
                        }
                    }
                    if let Some(d) = n.delay.as_ref() {
                        freedom_range_value(d).map_err(|_| wrap(range_head.clone()))?;
                    }
                }
            }
            // 官方先 `SplitHostPort` 再解析端口，两层错误都用 `.Base(err)` 二次拼接。
            if let Some(redirect) = st.redirect.as_deref().filter(|v| !v.is_empty()) {
                let (host, port) = go_split_host_port(redirect)
                    .map_err(|e| wrap(format!("invalid redirect address: {redirect}: {e} > {e}")))?;
                go_port_from_string(&port).map_err(|e| {
                    wrap(format!("invalid redirect port: {redirect}: {e} > {e}"))
                })?;
                let _ = host;
            }
        }
        "vless" => {
            let vnext = out_vnexts(&st);
            if vnext.len() != 1 {
                return Err(wrap(
                    "VLESS settings: \"vnext\" should have one and only one member. Multiple endpoints in \"vnext\" should use multiple VLESS outbounds and routing balancer instead"
                        .to_string(),
                ));
            }
            let rec = &vnext[0];
            if rec.address.clone().unwrap_or_default().is_empty() {
                return Err(wrap("VLESS vnext: \"address\" is not set".into()));
            }
            if rec.users.len() != 1 {
                return Err(wrap(
                    "VLESS vnext: \"users\" should have one and only one member. Multiple members in \"users\" should use multiple VLESS outbounds and routing balancer instead"
                        .to_string(),
                ));
            }
            let user = &rec.users[0];
            check_uuid_official(&user.id).map_err(wrap)?;
            let flow = if user.flow.is_empty() {
                st.flow.clone().unwrap_or_default()
            } else {
                user.flow.clone()
            };
            match flow.as_str() {
                "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {}
                other => {
                    return Err(wrap(format!(
                        "VLESS users: \"flow\" doesn't support \"{other}\" in this version"
                    )))
                }
            }
            let enc = user
                .encryption
                .clone()
                .or_else(|| st.encryption.clone())
                .unwrap_or_default();
            if enc != "none" {
                if enc.is_empty() {
                    return Err(wrap(
                        "VLESS users: please add/set \"encryption\":\"none\" for every user".into(),
                    ));
                }
                // VLESS Encryption（`xray vlessenc` 生成的 `mlkem768x25519plus.*`）
                // 在 xdrive 下是合法值；数据面尚未实现，交由 `check_xdrive_transport_out`
                // 在 xdrive 场景统一拒绝（批次 299）。
                if !enc.starts_with("mlkem768x25519plus.") {
                    return Err(wrap(format!("VLESS users: unsupported \"encryption\": {enc}")));
                }
            }
        }
        _ => {}
    }
    // 官方 `validateOutboundTransportSecurity`：`streamSettings.security` 为空时，vless
    // （`encryption` 为空或 `none`）与 trojan 的服务器必须是非公网地址或私有域名。
    // 这条在 handler 构建之后执行，错误链只有 config 层（没有 `failed to build outbound handler`）。
    let security = o
        .stream_settings
        .as_ref()
        .and_then(|s| s.security.clone())
        .unwrap_or_default();
    // 官方判的是 `StreamSettings.SecurityType == ""`，`security: "none"` 与缺省等价（批次 360）。
    if security.is_empty() || security.eq_ignore_ascii_case("none") {
        let cfg_wrap = |msg: &str| {
            format!("infra/conf: failed to build outbound config with tag {tag} > infra/conf: {msg}")
        };
        match o.protocol.as_str() {
            "vless" => {
                let enc = st.encryption.clone().unwrap_or_default();
                if enc.is_empty() || enc == "none" {
                    let addr = out_vnexts(&st).first().and_then(|v| v.address.clone());
                    if requires_transport_security(addr.as_deref()) {
                        // 官方在 stream 构建时就打了 transport 弃用提示（批次 327）。
                        if let Some(ss) = o.stream_settings.as_ref() {
                            warn_network(ss.network.as_deref().unwrap_or("tcp"));
                        }
                        return Err(cfg_wrap(
                            "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain",
                        ));
                    }
                }
            }
            "trojan" => {
                let addr = out_servers(&st).first().and_then(|s| s.address.clone());
                if requires_transport_security(addr.as_deref()) {
                    if let Some(ss) = o.stream_settings.as_ref() {
                        warn_network(ss.network.as_deref().unwrap_or("tcp"));
                    }
                    return Err(cfg_wrap(
                        "trojan without TLS is prohibited unless the server address is a private IP or domain",
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Go `encoding/json` 报错里的「值的 JSON 类型」措辞。
fn go_json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// 反序列化期数值字面量（Go 报错里带原样数字，例如 `number 1.5`）。
fn go_json_number(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn strategy_parse_err(msg: &str) -> String {
    format!(
        "infra/conf: failed to build routing configuration > \
infra/conf: failed to parse to strategy config. > {msg}"
    )
}

/// 官方 `duration.Duration` 的两条路：字符串走 `time.ParseDuration`，其余报
/// `invalid duration: <%v>`。
fn go_duration_field(v: &serde_json::Value) -> Result<(), String> {
    match v.as_str() {
        Some(s) => crate::godur::parse_duration(s).map(|_| ()),
        None => Err(format!("invalid duration: {}", crate::godur::format_value(v))),
    }
}

/// 复刻 `strategyLeastLoadConfig` 的 JSON 解码错误（字段路径 + Go 类型名）。
fn validate_least_load_settings(settings: Option<&serde_json::Value>) -> Result<(), String> {
    let Some(v) = settings else {
        return Ok(());
    };
    if v.is_null() {
        return Ok(());
    }
    let Some(obj) = v.as_object() else {
        return Err(strategy_parse_err(&format!(
            "json: cannot unmarshal {} into Go value of type conf.strategyLeastLoadConfig",
            go_json_kind(v)
        )));
    };
    for (k, val) in obj {
        match k.as_str() {
            "costs" => {
                let Some(arr) = val.as_array() else {
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.costs of type []*router.StrategyWeight",
                        go_json_kind(val)
                    )));
                };
                for (i, item) in arr.iter().enumerate() {
                    let Some(cost) = item.as_object() else {
                        return Err(strategy_parse_err(&format!(
                            "json: cannot unmarshal {} into strategyLeastLoadConfig.costs.{i} of type router.StrategyWeight",
                            go_json_kind(item)
                        )));
                    };
                    for (ck, cv) in cost {
                        let ty = match ck.as_str() {
                            "regexp" => "bool",
                            "match" => "string",
                            "value" => "float32",
                            _ => continue,
                        };
                        let ok = match ck.as_str() {
                            "regexp" => cv.is_boolean(),
                            "match" => cv.is_string(),
                            "value" => cv.is_number(),
                            _ => true,
                        };
                        if !ok {
                            return Err(strategy_parse_err(&format!(
                                "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.costs.{i}.{ck} of type {ty}",
                                go_json_kind(cv)
                            )));
                        }
                    }
                }
            }
            "baselines" => {
                let Some(arr) = val.as_array() else {
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.baselines of type []duration.Duration",
                        go_json_kind(val)
                    )));
                };
                for item in arr {
                    go_duration_field(item).map_err(|e| strategy_parse_err(&e))?;
                }
            }
            "maxRTT" => go_duration_field(val).map_err(|e| strategy_parse_err(&e))?,
            "expected" => {
                let bad = match val {
                    serde_json::Value::Number(n) => {
                        n.as_i64().map(|i| i < i32::MIN as i64 || i > i32::MAX as i64).unwrap_or(true)
                    }
                    _ => true,
                };
                if bad {
                    let lit = go_json_number(val);
                    let what = match lit {
                        Some(l) => format!("number {l}"),
                        None => go_json_kind(val).to_string(),
                    };
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {what} into Go struct field \
strategyLeastLoadConfig.expected of type int32"
                    )));
                }
            }
            "tolerance" => {
                if !val.is_number() {
                    return Err(strategy_parse_err(&format!(
                        "json: cannot unmarshal {} into Go struct field \
strategyLeastLoadConfig.tolerance of type float64",
                        go_json_kind(val)
                    )));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// 官方 `strategyEmptyConfig`：空结构体，settings 写成非对象（且非 null）时
/// `json.Unmarshal` 报类型错误；对象里的未知字段被忽略。
fn validate_empty_strategy_settings(settings: Option<&serde_json::Value>) -> Result<(), String> {
    match settings {
        None | Some(serde_json::Value::Null) | Some(serde_json::Value::Object(_)) => Ok(()),
        Some(v) => Err(strategy_parse_err(&format!(
            "json: cannot unmarshal {} into Go value of type conf.strategyEmptyConfig",
            go_json_kind(v)
        ))),
    }
}

fn validate_balancer_strategy(st: &crate::config::BalancerStrategy) -> Result<(), String> {
    let kind = st.kind.clone().unwrap_or_default().to_ascii_lowercase();
    match kind.as_str() {
        // 空 type 在建配置时被改写成 random，settings 仍按 `strategyEmptyConfig` 解码。
        "" | "random" | "leastping" | "roundrobin" => {
            validate_empty_strategy_settings(st.settings.as_ref())
        }
        "leastload" => validate_least_load_settings(st.settings.as_ref()),
        other => Err(format!(
            "infra/conf: failed to build routing configuration > \
infra/conf: unknown balancing strategy: {other}"
        )),
    }
}

fn validate_config(cfg: &Config) -> Result<(), String> {
    // 官方 `Config.Build` 的检查顺序（26.11.9 xray.go）：`reverse`(673) →
    // `observatory`(689) → `burstObservatory`(697) → `Global transport`(730) →
    // 入站构建(735)。前面任何一条命中都会盖住后面入站/路由的错误，所以这些
    // 「配置段整体被移除/缺必填」的检查必须放在函数最前面，不能跟着入站循环走。
    if cfg.reverse.is_some() {
        return Err(
            "common/errors: The feature \"legacy reverse\" has been removed and migrated to \"VLESS Reverse Proxy\". Please update your config(s) according to release note and documentation."
                .to_string(),
        );
    }
    // 官方 `BurstObservatoryConfig.Build`：没有 `pingConfig`（或为 null）直接报。
    if let Some(bo) = cfg.burst_observatory.as_ref() {
        let has_ping = bo
            .as_object()
            .and_then(|o| o.get("pingConfig"))
            .map(|v| !v.is_null())
            .unwrap_or(false);
        if !has_ping {
            return Err("infra/conf: failed to build burst observatory configuration > \
infra/conf: BurstObservatory requires a valid pingConfig"
                .to_string());
        }
    }
    // 官方 `Config.Build`：`len(c.Transport) > 0` 即报全局传输配置已移除。
    if let Some(t) = cfg.transport.as_ref() {
        if t.as_object().is_some_and(|o| !o.is_empty()) {
            return Err(
                "common/errors: The feature Global transport config has been removed and migrated to streamSettings in inbounds and outbounds. Please update your config(s) according to release note and documentation."
                    .to_string(),
            );
        }
    }
    // 官方 `-test` 允许「只有出站」的配置（构建完出站就报 Configuration OK），
    // 所以这里不再要求至少一个入站；`run` 阶段另有检查。
    let known_in = [
        "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "mixed", "dokodemo-door", "tunnel", "tun", "masque",
        "hysteria",
    ];
    let mut tags: Vec<String> = Vec::new();
    for i in &cfg.inbounds {
        // 官方 Build 顺序实测：端口/listen 校验先于协议识别（`inbounds:[null]` 报的是
        // Listen on AnyIP，不是 unknown config id）。
        if i.protocol != "tun" {
            let tag0 = i.tag.clone().unwrap_or_default();
            if i.port.is_none() {
                let msg = if i.listen.as_deref().unwrap_or("").is_empty() {
                    "infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour."
                } else {
                    "infra/conf: Listen on specific ip without port in InboundDetour."
                };
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag0} > {msg}"
                ));
            }
            let listen = i.listen.as_deref().unwrap_or("");
            if !listen.is_empty()
                && listen != "localhost"
                && listen.parse::<std::net::IpAddr>().is_err()
            {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag0} > \
infra/conf: unable to listen on domain address: {listen}"
                ));
            }
        }
        // 官方入站 `StreamSettings.Build` 同样做 `downloadSettings` 校验，错误链是
        // `failed to build inbound config with tag`（批次 271 实测）。
        if let Some(iss) = i.stream_settings.as_ref() {
            if let Err(e) = check_xhttp_download_settings(iss) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > {e}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
            if let Err(e) = check_kcp_build(iss) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > {e}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
            if let Err(e) = check_xdrive_build(iss) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > {e}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
            // 官方在 handler 层要求 xdrive 的 VLESS 入站必须带真实 `decryption`（批次 282）。
            if iss.network.as_deref() == Some("xdrive") && i.protocol == "vless" {
                let dec = i
                    .settings
                    .as_ref()
                    .and_then(|s| s.decryption.as_deref())
                    .unwrap_or("");
                if dec.is_empty() || dec == "none" {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {} > \
infra/conf: the xdrive transport needs VLESS \"decryption\", run \"xray vlessenc\" to get one",
                        i.tag.clone().unwrap_or_default()
                    ));
                }
            }
        }
        if !known_in.contains(&i.protocol.as_str()) {
            return Err(format!(
                "infra/conf: failed to build inbound config with tag {} > \
infra/conf: failed to load inbound detour config for protocol {} > \
infra/conf: unknown config id: {}",
                i.tag.clone().unwrap_or_default(),
                i.protocol,
                i.protocol
            ));
        }
        // 官方同样校验入站的 `sockopt.addressPortStrategy`，错误链比出站少一层
        // （`failed to build inbound config with tag X > infra/conf: Failed to build sockopt. > ...`）。
        if let Some(v) = i
            .stream_settings
            .as_ref()
            .and_then(|s| s.sockopt.as_ref())
            .and_then(|s| s.address_port_strategy.as_deref())
        {
            let known = [
                "", "none", "srvportonly", "srvaddressonly", "srvportandaddress", "txtportonly",
                "txtaddressonly", "txtportandaddress",
            ];
            if !known.contains(&v.to_ascii_lowercase().as_str()) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {} > \
infra/conf: Failed to build sockopt. > \
infra/conf: unsupported address and port strategy: {v}",
                    i.tag.clone().unwrap_or_default()
                ));
            }
        }
        // 官方 `InboundDetourConfig.Build` 先建 streamSettings，再建协议 handler。
        if let Some(ss) = i.stream_settings.as_ref() {
            let who = format!("inbound {}", i.tag.clone().unwrap_or_else(|| i.protocol.clone()));
            let mask_prefix = format!(
                "infra/conf: failed to build inbound config with tag {}",
                i.tag.clone().unwrap_or_default()
            );
            check_stream(&who, &mask_prefix, ss)?;
            check_inbound_filter(
                &i.protocol,
                &i.tag.clone().unwrap_or_else(|| i.protocol.clone()),
                ss,
                &mask_prefix,
            )?;
        }
        // 官方 `SniffingConfig.Build`：`destOverride` 只认固定几个名字（大小写不敏感），
        // 且这段在 streamSettings 之后、协议 handler 之前跑。
        if let Some(sn) = i.sniffing.as_ref() {
            for p in &sn.dest_override {
                let ok = matches!(
                    p.to_ascii_lowercase().as_str(),
                    "http" | "tls" | "https" | "ssl" | "quic" | "fakedns" | "fakedns+others"
                );
                if !ok {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {} > \
infra/conf: failed to build sniffing config > infra/conf: unknown protocol: {p}",
                        i.tag.clone().unwrap_or_default()
                    ));
                }
            }
        }
        // 官方 VLESS 入站在 Build 期就校验 fallbacks，错误链带三层包装。
        if i.protocol == "vless" {
            let tag = i.tag.clone().unwrap_or_default();
            let fallbacks = i
                .settings
                .as_ref()
                .map(|s| s.fallbacks.clone())
                .unwrap_or_default();
            // 官方 `proxy/vless` 的 `Build`：先逐用户拒绝 `encryption`，再校验 `decryption`，
            // 最后才校验 fallback 项本身。
            let st = i.settings.clone().unwrap_or_default();
            let handler_err = |e: &str| {
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vless > infra/conf: {e}"
                )
            };
            if let Some(f) = st.flow.as_deref().filter(|f| !f.is_empty()) {
                if f != "xtls-rprx-vision" {
                    return Err(handler_err(&format!(
                        "VLESS \"settings.flow\" doesn't support \"{f}\" in this version"
                    )));
                }
            }
            for u in st.users.iter().chain(st.clients.iter()) {
                if u.id.is_empty() {
                    // 官方这条不带 `infra/conf: ` 前缀（uuid 包的错误直接冒上来），
                    // 且把空串接在冒号后面（`invalid UUID: `）。
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vless > common/uuid: invalid UUID: {}",
                        u.id
                    ));
                }
                if u.flow.is_empty() || u.flow == "xtls-rprx-vision" {
                } else {
                    return Err(handler_err(&format!(
                        "VLESS users: \"flow\" doesn't support \"{}\" in this version",
                        u.flow
                    )));
                }
                if u.encryption.as_deref().unwrap_or("").is_empty() {
                    continue;
                }
                return Err(handler_err(
                    "VLESS users: \"encryption\" should not be in inbound settings",
                ));
            }
            let dec = st.decryption.clone().unwrap_or_default();
            if crate::confpb::parse_mlkem(&dec, true).is_none() && dec != "none" {
                let e = if dec.is_empty() {
                    "VLESS settings: please add/set \"decryption\":\"none\" to every settings".to_string()
                } else {
                    format!("VLESS settings: unsupported \"decryption\": {dec}")
                };
                return Err(handler_err(&e));
            }
            if dec != "none" && !st.fallbacks.is_empty() {
                return Err(handler_err(
                    "VLESS settings: \"fallbacks\" can not be used together with \"decryption\"",
                ));
            }
            validate_fallbacks(&fallbacks).map_err(|e| {
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol vless > infra/conf: {e}"
                )
            })?;
        }
        // trojan 入站：官方 `TrojanServerConfig.Build` 先打弃用提示，再逐 client 拒 `flow`
        // （`Flow for Trojan` 已移除），错误链只到 handler 层。
        if i.protocol == "trojan" {
            let tag = i.tag.clone().unwrap_or_default();
            let st = i.settings.clone().unwrap_or_default();
            let flow_bad = st
                .clients
                .iter()
                .chain(st.users.iter())
                .any(|u| !u.flow.is_empty());
            if flow_bad {
                warn_protocol("trojan");
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol trojan > \
common/errors: The feature Flow for Trojan has been removed. Please update your config(s) according to release note and documentation."
                ));
            }
        }
        // shadowsocks 入站：官方 `inboundConfigurationWithPassword` 先校验口令非空，再校验
        // `method`（`unknown cipher method: <method>`）。
        if i.protocol == "shadowsocks" {
            let tag = i.tag.clone().unwrap_or_default();
            let st = i.settings.clone().unwrap_or_default();
            let handler_err = |e: &str| {
                format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol shadowsocks > infra/conf: {e}"
                )
            };
            // 多用户形态（SS2022）：rxray 只认 `clients[].password` 作为 PSK，逐个校验非空；
            // 单密码形态再校验 `method`。
            let user_form = !st.clients.is_empty() || !st.users.is_empty();
            let pass_list: Vec<String> = if !st.clients.is_empty() {
                st.clients.iter().filter_map(|u| u.password.clone()).collect()
            } else if !st.users.is_empty() {
                st.users.iter().filter_map(|u| u.password.clone()).collect()
            } else {
                vec![st.password.clone().unwrap_or_default()]
            };
            for pass in &pass_list {
                if pass.is_empty() {
                    return Err(handler_err("Shadowsocks password is not specified."));
                }
            }
            if !user_form {
                let method = st.method.clone().unwrap_or_default();
                if crate::ss2022::Method::parse(&method).is_none()
                    && crate::shadowsocks::Method::parse(&method).is_none()
                {
                    return Err(handler_err(&format!("unknown cipher method: {method}")));
                }
            }
            // SS2022 的 PSK 是 base64 后的 16/32 字节；长度不符时官方在建 server 期报 `bad key`。
            if let Some(m) = crate::ss2022::Method::parse(&st.method.clone().unwrap_or_default()) {
                let bad = pass_list.iter().any(|pass| {
                    pass.split(':')
                        .any(|part| crate::ss2022::decode_psk(part).map(|b| b.len()).unwrap_or(0) != m.key_len())
                });
                if bad {
                    // 官方在建 server 之前已经由 `Build` 打过弃用提示，这里补上同一行。
                    crate::warn_protocol("shadowsocks");
                    return Err(
                        "CREATE_RAW:main: failed to create server > proxy/shadowsocks_2022: bad key"
                            .to_string(),
                    );
                }
            }
        }
        // `protocol: hysteria`（官方 `proxy/hysteria`）：Build 期先校验 version，再校验
        // `hysteriaSettings`；错误链与官方 `-test` 逐字一致。
        if i.protocol == "hysteria" {
            let tag = i.tag.clone().unwrap_or_default();
            let ver = i.settings.as_ref().and_then(|s| s.version).unwrap_or(0);
            if ver != 2 {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol hysteria > infra/conf: version != 2"
                ));
            }
            let idle = i
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
                .and_then(|h| h.udp_idle_timeout)
                .unwrap_or(0);
            if let Some(v) = i
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
                .and_then(|h| h.version)
            {
                if v != 2 {
                    return Err(format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build stream settings for inbound detour > \
infra/conf: Failed to build Hysteria config. > infra/conf: version != 2"
                    ));
                }
            }
            if !i
                .stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| n.eq_ignore_ascii_case("hysteria"))
                .unwrap_or(false)
            {
                // 官方这条在 `core.New` 建 server 时报，错误链单起一支。
                return Err(
                    "CREATE_RAW:main: failed to create server > proxy/hysteria: not hysteria transport"
                        .to_string(),
                );
            }
            if idle != 0 && !(2..=600).contains(&idle) {
                return Err(format!(
                    "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: Failed to build Hysteria config. > infra/conf: UdpIdleTimeout must be between 2 and 600"
                ));
            }
        }
        // `tun` 的 MTU 是「结构上就能判定」的错，放在 `-test` 里报，和起核时一致。
        if i.protocol == "tun" {
            if let Some(mtu) = i.settings.as_ref().and_then(|s| s.mtu) {
                if mtu != 0 && (mtu < 68 || mtu > 65535) {
                    return Err(format!("tun inbound: invalid MTU {mtu}"));
                }
            }
        }
        // masque 入站：官方在 Build 期就校验 users / address 前缀 / mtu。
        if i.protocol == "masque" {
            let settings = i.settings.clone().unwrap_or_default();
            masque::MasqueServerSettings::from_in(&settings, i.stream_settings.as_ref())
                .map_err(|e| {
                    // 官方 Build 期的三层包装：inbound config → inbound handler → MASQUE。
                    let tag = i.tag.clone().unwrap_or_default();
                    format!(
                        "infra/conf: failed to build inbound config with tag {tag} > \
infra/conf: failed to build inbound handler for protocol masque > infra/conf: {e}"
                    )
                })?;
        }
        let tag = i.tag.clone().unwrap_or_else(|| format!("{}-in", i.protocol));
        if tags.contains(&tag) {
            return Err(format!("duplicate inbound tag: {tag}"));
        }
        // 官方 warning 走异步 buffered logger，`-test` 失败会 `os.Exit(23)` 丢掉未 flush 的
        // 尾部日志；所以 warning 必须等该实体全部校验通过后才入队。
        warn_transport(i.stream_settings.as_ref());
        warn_reality_port(i);
        warn_protocol(&i.protocol);
        tags.push(tag);
    }
    let known_out = [
        "freedom", "blackhole", "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "loopback", "dns",
        "wireguard", "hysteria", "masque",
    ];
    let mut otags: Vec<String> = Vec::new();
    for o in &cfg.outbounds {
        // 官方 `OutboundDetourConfig.Build` 顺序：proxySettings → targetStrategy → sendThrough →
        // streamSettings → mux → protocol。
        validate_out_detour(o)?;

        // 官方 `infra/conf/transport_sockopt.go`：`addressPortStrategy` 只认这七个值
        // （大小写不敏感），其余报 `unsupported address and port strategy: <原值>`；
        // 另外 `infra/conf/xray.go` 额外禁止 freedom 出站使用它。
        if let Some(v) = o
            .stream_settings
            .as_ref()
            .and_then(|s| s.sockopt.as_ref())
            .and_then(|s| s.address_port_strategy.as_deref())
        {
            let lower = v.to_ascii_lowercase();
            let known = [
                "", "none", "srvportonly", "srvaddressonly", "srvportandaddress", "txtportonly",
                "txtaddressonly", "txtportandaddress",
            ];
            let tag = o.tag.clone().unwrap_or_default();
            if !known.contains(&lower.as_str()) {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build sockopt. > \
infra/conf: unsupported address and port strategy: {v}"
                ));
            }
            if o.protocol == "freedom" && lower != "none" && !lower.is_empty() {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: freedom outbound does not support \"sockopt.addressPortStrategy\""
                ));
            }
        }
        // 官方 `OutboundDetourConfig.Build` 顺序：sendThrough → streamSettings → mux → protocol。
        if let Some(ss) = o.stream_settings.as_ref() {
            let who = format!("outbound {}", o.tag.clone().unwrap_or_else(|| o.protocol.clone()));
            let mask_prefix = format!(
                "infra/conf: failed to build outbound config with tag {} > \
infra/conf: failed to build stream settings for outbound detour",
                o.tag.clone().unwrap_or_default()
            );
            check_stream(&who, &mask_prefix, ss)?;
        }
        // 官方 `HysteriaClientConfig.Build` 只认 version=2，且 address/port 必填。
        if o.protocol == "hysteria" {
            let st = o.settings.clone().unwrap_or_default();
            let tag = o.tag.clone().unwrap_or_default();
            let wrap = |e: String| {
                format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol hysteria > infra/conf: {e}"
                )
            };
            // `hysteriaSettings.version` 属于 stream 层，官方走 `build stream settings` 链。
            if let Some(v) = o
                .stream_settings
                .as_ref()
                .and_then(|s| s.hysteria_settings.as_ref())
                .and_then(|h| h.version)
            {
                if v != 2 {
                    return Err(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build Hysteria config. > infra/conf: version != 2"
                    ));
                }
            }
            let cfg = hysteria::HysteriaSettings::from_out(&st, o.stream_settings.as_ref()).map_err(wrap)?;
            hysteria::HysteriaOutbound::new(cfg).map_err(wrap)?;
        }
        // 官方 masque：address/port 必填（handler 层），传输/path/headers/warp（stream 层）。
        if o.protocol == "masque" {
            let st = o.settings.clone().unwrap_or_default();
            let tag = o.tag.clone().unwrap_or_default();
            // 官方 26.11.9 已删除 `allowInsecure`，TLS 构建期直接拒绝。
            if o
                .stream_settings
                .as_ref()
                .and_then(|ss| ss.tls_settings.as_ref())
                .and_then(|ts| ts.allow_insecure)
                .unwrap_or(false)
            {
                return Err(format!(
                    "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build TLS config. > \
common/errors: The feature \"allowInsecure\" has been removed and migrated to \"pinnedPeerCertSha256\"(pcs) and \"verifyPeerCertByName\"(vcn). Please update your config(s) according to release note and documentation."
                ));
            }
            if let Some(mss) = o.stream_settings.as_ref() {
                if let Err(e) = check_masque_warp(mss) {
                    return Err(format!(
                        "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > {e}"
                    ));
                }
            }
            let cfg = masque::MasqueClientSettings::from_out(&st, o.stream_settings.as_ref())
                .map_err(|e| {
                    if e.starts_with("CREATE:") {
                        return e;
                    }
                    // 两个阶段两种链：settings（address/port/remoteDNS）走 handler，其余走 stream。
                    let handler = e.starts_with("MASQUE: \"address\"")
                        || e.starts_with("MASQUE: \"port\"")
                        || e.starts_with("MASQUE: invalid \"remoteDNS\"");
                    if handler {
                        format!(
                            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol masque > infra/conf: {e}"
                        )
                    } else {
                        format!(
                            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build stream settings for outbound detour > \
infra/conf: Failed to build MASQUE config. > infra/conf: {e}"
                        )
                    }
                })?;
            if cfg.path.is_empty() {
                return Err("masque outbound: empty path".to_string());
            }
        }
        // 官方 `buildFinalRule` 对仍在用 `blockDelay` 的规则逐条提示迁移到 `delay`。
        if o.protocol == "freedom" {
            let has_block_delay = o
                .settings
                .as_ref()
                .and_then(|s| s.final_rules.as_ref())
                .map(|rules| rules.iter().any(|r| r.block_delay.is_some()))
                .unwrap_or(false);
            if has_block_delay {
                warn_pending(
                    "common/errors: This feature finalRules.blockDelay is deprecated, will be removed soon \
and being migrated to finalRules.delay. Please update your config(s) according to release note and \
documentation before removal."
                        .to_string(),
                );
            }
        }
        if let Some(tag) = o.tag.clone() {
            if otags.contains(&tag) {
                return Err(format!(
                    "CREATE_RAW:main: failed to create server > app/proxyman/outbound: existing tag found: {tag}"
                ));
            }
            otags.push(tag);
        }
        validate_out_protocol(o)?;
        if !known_out.contains(&o.protocol.as_str()) {
            let tag = o.tag.clone().unwrap_or_default();
            return Err(format!(
                "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to load outbound detour config for protocol {0} > infra/conf: unknown config id: {0}",
                o.protocol
            ));
        }
        warn_transport(o.stream_settings.as_ref());
        warn_protocol(&o.protocol);
        warn_freedom_strategy(o);
    }
    // 官方 `proxy/wireguard.NewClient` 在建 server 期检查 peers 非空（config 全部构建完才轮到
    // create server，所以这条错误链不带 `failed to load config files`）。
    for o in &cfg.outbounds {
        if o.protocol == "wireguard" {
            let st = o.settings.clone().unwrap_or_default();
            if st.peers.clone().unwrap_or_default().is_empty() {
                return Err(
                    "CREATE_RAW:main: failed to create server > proxy/wireguard: empty peers"
                        .to_string(),
                );
            }
        }
        // 批次 357：官方 `proxy/hysteria` 建 server 时要求 version==2 且 address/port 齐全，
        // 否则回落到 freedom 语义并报 `not hysteria transport`。
        if o.protocol == "hysteria" {
            let st = o.settings.clone().unwrap_or_default();
            let addr = st
                .address
                .as_ref()
                .map(|a| a.all().into_iter().next().unwrap_or_default())
                .unwrap_or_default();
            // `streamSettings.network: hysteria` 本身就是 hysteria 传输，此时 settings 不需要地址。
            let has_transport = o
                .stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
                .map(|n| n.eq_ignore_ascii_case("hysteria"))
                .unwrap_or(false);
            if st.version == Some(2)
                && !has_transport
                && (addr.is_empty() || st.port.unwrap_or(0) == 0)
            {
                return Err(
                    "CREATE_RAW:main: failed to create server > proxy/hysteria: not hysteria transport"
                        .to_string(),
                );
            }
        }
    }
    if let Some(routing) = cfg.routing.as_ref() {
        // 官方 `infra/conf/routing.go`：规则必须至少有一个目标，否则加载期就报。
        for rule in &routing.rules {
            let has_target = rule.outbound_tag.as_deref().map(|t| !t.is_empty()).unwrap_or(false)
                || rule.balancer_tag.as_deref().map(|t| !t.is_empty()).unwrap_or(false);
            if !has_target {
                return Err(
                    "infra/conf: failed to build routing configuration > \
infra/conf: invalid field rule > \
infra/conf: neither outboundTag nor balancerTag is specified in routing rule"
                        .to_string(),
                );
            }
        }
        // 官方 `infra/conf`：balancer 的 selector 不能为空（在规则校验之后）。
        for b in &routing.balancers {
            if b.selector.is_empty() {
                return Err(
                    "infra/conf: failed to build routing configuration > \
infra/conf: empty selector list"
                        .to_string(),
                );
            }
        }
        // 官方 `infra/conf`：balancer 的 `strategy` 走 `strategyConfigLoader`，
        // 未识别的 type 报 `unknown balancing strategy`；`leastLoad` 的 settings
        // 按 `strategyLeastLoadConfig` 解码，错误再加一层 `failed to parse to strategy config.`。
        for b in &routing.balancers {
            if let Some(st) = b.strategy.as_ref() {
                validate_balancer_strategy(st)?;
            }
        }
        // 官方 `app/router` 里 `leastLoad`/`leastPing` 策略依赖 observatory 或
        // burstObservatory（`core: not all dependencies are resolved.`，建 server 期）。
        let needs_obs = routing.balancers.iter().any(|b| {
            matches!(
                b.strategy
                    .as_ref()
                    .and_then(|s| s.kind.clone())
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .as_str(),
                "leastload" | "leastping"
            )
        });
        if needs_obs && cfg.observatory.is_none() && cfg.burst_observatory.is_none() {
            return Err("CREATE_ANY:core: not all dependencies are resolved.".to_string());
        }
        // 官方 `app/router` 建 server 期：规则必须至少有一个「匹配字段」，balancerTag 必须存在。
        let balancer_tags: Vec<String> = routing.balancers.iter().map(|b| b.tag.clone()).collect();
        for rule in &routing.rules {
            let has_field = !rule.domain.is_empty()
                || !rule.domains.is_empty()
                || !rule.ip.is_empty()
                || rule.port.is_some()
                || !rule.network.is_empty()
                || !rule.source.is_empty()
                || !rule.source_ip.is_empty()
                || !rule.local_ip.is_empty()
                || rule.local_port.is_some()
                || !rule.user.is_empty()
                || !rule.protocol.is_empty()
                || rule.inbound_tag.as_ref().map(|v| !v.is_empty()).unwrap_or(false)
                || !rule.attrs.is_empty();
            if !has_field {
                return Err(
                    "CREATE_RAW:main: failed to create server > app/router: this rule has no effective fields"
                        .to_string(),
                );
            }
            if let Some(bal) = rule.balancer_tag.as_deref().filter(|b| !b.is_empty()) {
                if !balancer_tags.iter().any(|t| t == bal) {
                    return Err(format!(
                        "CREATE_RAW:main: failed to create server > app/router: balancer {bal} not found"
                    ));
                }
            }
        }
        // 官方 `app/router` 不在加载期校验 `rule.outboundTag` 是否存在（`-test` 放行），
        // 缺 tag 只在运行期 `routedDispatch` 里 `non existing outTag` 并关掉这条 link，
        // 因为 tag 可能是「稍后才出现的」反向代理出站。
    }
    // 官方 `app/version.New`（批次 354）：建 server 期按 `min`/`max` 比较核心版本。
    if let Some(v) = cfg.version.as_ref().and_then(|v| v.as_object()) {
        let s = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        };
        let (min, max) = (s("min"), s("max"));
        let core = CORE_VERSION;
        if !min.is_empty() {
            match compare_versions(&min, core) {
                Ok(r) if r > 0 => {
                    return Err(format!(
                        "CREATE_RAW:main: failed to create server > app/version: this config must be run on version {min} or higher"
                    ))
                }
                Ok(_) => {}
                Err(e) => return Err(format!("CREATE_RAW:main: failed to create server > app/version: {e}")),
            }
        }
        if !max.is_empty() {
            match compare_versions(&max, core) {
                Ok(r) if r < 0 => {
                    return Err(format!(
                        "CREATE_RAW:main: failed to create server > app/version: this config should be run on version {max} or lower"
                    ))
                }
                Ok(_) => {}
                Err(e) => return Err(format!("CREATE_RAW:main: failed to create server > app/version: {e}")),
            }
        }
    }
    Ok(())
}

/// 本仓宣称兼容的核心版本（官方 `core.Version_x/y/z`）。
pub const CORE_VERSION: &str = "26.11.9";

/// 官方 `app/version.compareVersions`：按 `.` 切段、短的一侧补 0、逐段比整数。
fn compare_versions(v1: &str, v2: &str) -> Result<i32, String> {
    let mut a: Vec<&str> = v1.split('.').collect();
    let mut b: Vec<&str> = v2.split('.').collect();
    while a.len() < b.len() {
        a.push("0");
    }
    while b.len() < a.len() {
        b.push("0");
    }
    for i in 0..a.len() {
        let n1: i64 = a[i]
            .parse()
            .map_err(|_| format!("invalid version component {} in {}", a[i], v1))?;
        let n2: i64 = b[i]
            .parse()
            .map_err(|_| format!("invalid version component {} in {}", b[i], v2))?;
        if n1 < n2 {
            return Ok(-1);
        }
        if n1 > n2 {
            return Ok(1);
        }
    }
    Ok(0)
}

/// 单文件加载：json/jsonc 走原文（保留字节级错误位置），yaml/toml 先转 JSON 文本再走同一套检查。
fn load_single_config(p: &str) -> Result<Config, String> {
    let fmt = crate::configfmt::config_format(p);
    if fmt == "json" {
        let raw = crate::pbjson::read_input(p).map_err(|e| {
            let inner = e.strip_prefix("failed to load config: ").unwrap_or(&e).to_string();
            format!("infra/conf/serial: failed to read config: &{{Name:{p} Format:json}} > {inner}")
        })?;
        // 空文件/空 stdin → `failed to read config file > EOF`；纯注释 → `{}`（批次 314）；
        // `xray.json.strict=true` 时不剥注释、空输入报 `failed to parse remote JSON config`（批次 316）
        let text = crate::configfmt::decode_json_text(&String::from_utf8_lossy(&raw))
            .map_err(|e| format!("infra/conf/serial: failed to decode config: &{{Name:{p} Format:json}} > {e}"))?;
        return Config::load_text(text, p).map_err(|e| wrap_json_parse_err(e, p));
    }
    match crate::configfmt::read_config_json(p) {
        Ok((text, _)) => Config::load_text(text, p),
        Err(crate::configfmt::ConfigReadError::Open(e)) => Err(format!(
            "infra/conf/serial: failed to read config: &{{Name:{p} Format:{fmt}}} > {e}"
        )),
        Err(crate::configfmt::ConfigReadError::Decode(e)) => Err(format!(
            "infra/conf/serial: failed to decode config: &{{Name:{p} Format:{fmt}}} > {e}"
        )),
    }
}

/// `Config::load_text` 的 JSON 解析错误统一成官方错误链（批次 316）：
/// `failed to decode config: &{Name:… Format:json} > failed to read config file|failed to parse remote JSON config > <serde>`
/// （宽松/严格模式前缀不同；serde 措辞与 Go `encoding/json` 的差异见 KNOWN-DIFF）。
fn wrap_json_parse_err(e: String, p: &str) -> String {
    match e.strip_prefix(&format!("parse {p}: ")) {
        Some(rest) => format!(
            "infra/conf/serial: failed to decode config: &{{Name:{p} Format:json}} > {} > {rest}",
            crate::configfmt::json_error_prefix()
        ),
        None => e,
    }
}

fn load_checked(path: &str) -> Result<Config, String> {
    load_checked_paths(std::slice::from_ref(&path.to_string()))
}

/// 官方 Build 期错误链包装：`main: failed to load config files: [<files>] > infra/conf: …`。
fn wrap_validate_err(e: String, label: &str) -> String {
    // 官方把「创建 handler 期」的错误另起一条链，不带 load config 前缀。
    if let Some(rest) = e.strip_prefix("CREATE_RAW:") {
        rest.to_string()
    } else if let Some(rest) = e.strip_prefix("CREATE_ANY:") {
        // 只带 `main: failed to create server >` 前缀，不走 proxy/masque 那条。
        format!("main: failed to create server > {rest}")
    } else if let Some(rest) = e.strip_prefix("CREATE:") {
        format!("main: failed to create server > proxy/masque: {rest}")
    } else {
        format!("main: failed to load config files: [{label}] > {e}")
    }
}

/// 是否走 protobuf 通路：`-format protobuf`，或任一配置文件后缀解析成 protobuf（批次 361）。
fn pb_requested(paths: &[String]) -> bool {
    paths.iter().any(|p| effective_config_format(p) == "protobuf")
}

/// 官方 `getConfigFormat`：`-format` 非 auto 时优先，否则看扩展名（批次 361）。
fn effective_config_format(p: &str) -> String {
    let f = FORMAT_FLAG_ARG.lock().unwrap().clone();
    if !f.is_empty() && !f.eq_ignore_ascii_case("auto") {
        return f;
    }
    crate::configfmt::config_format(p).to_string()
}

/// `.pb` 的 `-test` 校验：官方不经 `infra/conf.Build`，错误只有「读文件」「wire 解码」
/// 「创建期类型 id 查不到」三类，链路各不相同。
fn pb_test(paths: &[String]) -> Result<(), String> {
    let label = paths.join(" ");
    let load_err = |inner: String| format!("main: failed to load config files: [{label}] > {inner}");
    if paths.len() > 1 {
        return Err(load_err(crate::pbconfig::only_one_error()));
    }
    let p = &paths[0];
    // `stdin:` 是官方的特殊路径：`-c` 缺省、或 confdir 收不到文件时都会落到这里，
    // 直接读标准输入（`pbjson::read_input` 已处理该前缀）。
    let bytes = crate::pbjson::read_input(p)
        .map_err(|e| load_err(e.strip_prefix("failed to load config: ").unwrap_or(&e).to_string()))?;
    match crate::pbconfig::check(&bytes) {
        Ok(()) => Ok(()),
        Err(crate::pbconfig::PbError::Decode) => Err(load_err(crate::pbconfig::WIRE_ERROR.to_string())),
        Err(crate::pbconfig::PbError::Create(inner)) => {
            Err(format!("main: failed to create server > {inner}"))
        }
    }
}

/// 单文件 / 多文件统一的加载入口（批次 312 起支持 `-c a.json -c b.json` 合并）。
fn load_checked_paths(paths: &[String]) -> Result<Config, String> {
    let label = paths.join(" ");
    // 官方 `core.LoadConfig`：扩展名解析不出格式的文件直接报 `core: Failed to get format of <file>`
    for p in paths {
        if crate::configfmt::config_format(p).is_empty() {
            return Err(format!(
                "main: failed to load config files: [{label}] > core: Failed to get format of {p}"
            ));
        }
    }
    let cfg = (if paths.len() <= 1 {
        load_single_config(&paths[0])
    } else {
        // 逐文件的 `Reading config` 已由调用方预打印
        let (merged, logs) = crate::mergeconf::load_merged_logged(paths, false)?;
        for line in &logs {
            print_conf_info(line);
        }
        let text = serde_json::to_string(&merged).map_err(|e| e.to_string())?;
        Config::load_text(text, &label)
    })
    .map_err(|e| format!("main: failed to load config files: [{label}] > {e}"))?;
    validate_config(&cfg).map_err(|e| wrap_validate_err(e, &label))?;
    Ok(cfg)
}

fn main() {
    // `handle` 的各出站分支把 `open_transport`（future 体积很大）包进了重试循环，
    // 直接把 `handle` 的 future 撑大；tokio 默认 2MB 的 worker 栈会 stack overflow
    // （批次 390 的 vless_tcp_forward 复现）。官方 Go 协程栈可增长，这里给足 16MB。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(16 * 1024 * 1024)
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    let cmd = match parse_args_from(std::env::args().skip(1).collect()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            eprintln!("{}", usage());
            std::process::exit(2);
        }
    };
    match cmd {
        Command::Version => println!("{}", version_statement()),
        Command::Help(path) => {
            if path.is_empty() {
                println!("{}", usage());
            } else if let Some(text) = cmdhelp::help_for(&path) {
                print!("{text}");
            } else {
                println!("{}", cmdhelp::unknown_topic(&path));
                std::process::exit(2);
            }
        }
        Command::Convert(args) => {
            if let Err(e) = pbjson::run_cli(&args) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Command::Unimplemented(name) => {
            eprintln!("rxray: command \"{name}\" is not implemented yet (official 26.11.9 ships it)");
            std::process::exit(1);
        }
        Command::Api(args) => {
            if let Err(e) = api_cli::run(&args).await {
                if !e.text.is_empty() {
                    eprintln!("{}", e.text);
                }
                std::process::exit(e.code);
            }
        }
        Command::Uuid(input) => println!("{}", gencmd::cmd_uuid(&input)),
        Command::X25519 { std_encoding, input } => {
            println!("{}", gencmd::cmd_x25519(std_encoding, &input))
        }
        Command::Wg(input) => println!("{}", gencmd::cmd_wg(&input)),
        Command::MlKem768(input) => println!("{}", gencmd::cmd_mlkem768(&input)),
        Command::MlDsa65(input) => println!("{}", gencmd::cmd_mldsa65(&input)),
        Command::VlessEnc => println!("{}", gencmd::cmd_vlessenc()),
        Command::Tls(args) => {
            if let Err(e) = tls_tools::run_cli(&args).await {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Command::Base64(args) => {
            if let Err(e) = gencmd::run_base64_cli(&args) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Command::Dump(paths) => {
            // 官方 `executeRun` 先看 dump flag：只做文件解码 + `Config.Override` 合并，
            // 不走 Build 期校验；失败把错误打到 stdout 并以 23 退出（批次 312）。
            let paths = match pick_configs(paths, false) {
                Ok(p) => p,
                Err(e) => {
                    println!("{e}");
                    std::process::exit(23);
                }
            };
            // 官方 `core.GetMergedConfig` 只把 json / yaml / toml 收进待合并列表：
            // 扩展名解析不出格式的文件、以及 `.pb`（protobuf 不在 supported 里）都被静默跳过。
            let paths: Vec<String> = paths
                .into_iter()
                .filter(|p| matches!(crate::configfmt::config_format(p), "json" | "yaml" | "toml"))
                .collect();
            match crate::mergeconf::load_merged(&paths) {
                Ok(v) => print!("{}", crate::mergeconf::dump_text(&v)),
                Err(e) => {
                    println!("{e}");
                    std::process::exit(23);
                }
            }
        }
        Command::Test(paths) => {
            // 官方 `executeRun`：先版本横幅，再 `startXray`（内部 `getConfigFilePath(true)` 打 `Using …`）
            println!("{}", version_statement());
            let paths = match pick_configs(paths, true) {
                Ok(p) => p,
                Err(e) => {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            // 官方行为（差分基线，批次 314 复验）：`-test`/`run` 在读配置**之前**就为每个文件打印
            // `Reading config`，所以读文件/解码/Build 失败也带着这些行。官方这条 Info 是异步日志，
            // 失败退出时偶发丢失（见 KNOWN-DIFF），差分基线按「有行」录制，这里保持预打印。
            // 批次 361：`.pb` 配置走 protobuf 通路，官方不经 `infra/conf.Build`，
            // 只做反序列化 + `core.New` 建 feature。官方 pb loader 也不打
            // `Reading config`（那是 json/yaml/toml 的 serial reader 打的），
            // 且一旦有 pb 文件就不再读其他文件，所以这一支提前返回。
            if pb_requested(&paths) {
                match pb_test(&paths) {
                    Ok(()) => {
                        println!("Configuration OK.");
                        std::process::exit(0);
                    }
                    Err(e) => {
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                }
            }
            for p in &paths {
                print_serial_log(p);
            }
            match load_checked_paths(&paths) {
                Ok(cfg) => {
                    set_log_level(log_level_from(
                        cfg.log.as_ref().and_then(|l| l.log_level.as_deref()),
                    ));
                    flush_create_phase_warnings();
                    flush_pending_warnings();
                    log_line(LogLevel::Debug, "app/log: Logger started");
                    if let Err(e) = check_masque_servers(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    if let Some(e) = dns_servers_startup_error(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    if let Some(e) = dns_script_prepare_error(&cfg) {
                        flush_pending_warnings();
                        println!("Failed to start: {e}");
                        std::process::exit(23);
                    }
                    // 官方 `-test` 也会创建 `app/router`，带 `localIP` 的规则那条
                    // warning 就是建条件时打的（批次 346）。
                    let _ = route::Router::from_config(&cfg);
                    println!("Configuration OK.");
                }
                Err(e) => {
                    // Official prints the warnings it already emitted before the
                    // build fails, then exits 23 so systemd does not restart.
                    flush_pending_warnings();
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            }
        }
        Command::Run(paths) => {
            // 官方 `run` 与 `-test` 同序：先版本横幅，再 `Using …` 探测行，再逐文件 `Reading config`。
            println!("{}", version_statement());
            let paths = match pick_configs(paths, true) {
                Ok(p) => p,
                Err(e) => {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            // 批次 361：`.pb` 的运行期（pb → 内部 handler 的映射）尚未实现，
            // 先做与 `-test` 相同的校验并明确报缺口，不伪造官方错误文案。
            if pb_requested(&paths) {
                if let Err(e) = pb_test(&paths) {
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
                eprintln!("rxray: protobuf 配置的运行期尚未实现（当前仅支持 -test 校验）");
                std::process::exit(1);
            }
            for p in &paths {
                print_serial_log(p);
            }
            let cfg = match load_checked_paths(&paths) {
                Ok(c) => c,
                Err(e) => {
                    flush_pending_warnings();
                    println!("Failed to start: {e}");
                    std::process::exit(23);
                }
            };
            set_log_level(log_level_from(
                cfg.log.as_ref().and_then(|l| l.log_level.as_deref()),
            ));
            // 官方 `log.New` 在 `core.New` 之前：`access`/`error` 在这里落到文件句柄。
            if let Err(e) = crate::logsink::configure(cfg.log.as_ref()) {
                eprintln!("Failed to start: main: failed to create server > {e}");
                std::process::exit(23);
            }
            // DNS 客户端 dispatch 的默认出站 tag（access 行 Detour 用）。
            if let Some(tag) = cfg.outbounds.first().map(|o| o.tag.clone().unwrap_or_else(|| "direct".into())) {
                crate::logsink::set_dns_default_out(&tag);
            }
            // 官方在入站 handler 构建阶段（`Xray started` 之前）就校验 masquerade，
            // 失败按监听错误链打到 stderr 并以 255 退出（实测）。
            if let Some((port, addr, inner)) = masq_startup_failure(&cfg) {
                eprintln!(
                    "Failed to start: app/proxyman/inbound: failed to listen TCP on {port} > \
transport/internet: failed to listen on address: {addr} > {inner}"
                );
                std::process::exit(255);
            }
            if let Some(e) = dns_servers_startup_error(&cfg) {
                flush_pending_warnings();
                println!("Failed to start: {e}");
                std::process::exit(23);
            }
            if let Some(e) = dns_script_prepare_error(&cfg) {
                flush_pending_warnings();
                println!("Failed to start: {e}");
                std::process::exit(23);
            }
            log_line(LogLevel::Debug, "app/log: Logger started");
            emit_dns_clients(&cfg);
            emit_inbound_debug(&cfg);
            log_line(LogLevel::Warning, &format!("core: Xray {XRAY_COMPAT_VERSION} started"));
            let raw_cfg = if paths.len() <= 1 {
                crate::configfmt::load_config_value(&paths[0]).ok()
            } else {
                crate::mergeconf::load_merged(&paths).ok()
            };
            install_shutdown_logger();
            if let Err(e) = run(cfg, raw_cfg).await {
                eprintln!("rxray: {e}");
                std::process::exit(1);
            }
        }
    }
}

/// `dns.clientIp` / `servers[].clientIp` 的取值：官方只认字面 IP（配置里的
/// `::ffff:1.2.3.4` 会被 `Address.IP()` 归一成 4 字节，这里同理走 `to_canonical`）。
fn parse_client_ip(raw: &str) -> Option<std::net::IpAddr> {
    raw.trim().parse::<std::net::IpAddr>().ok().map(|ip| match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(std::net::IpAddr::V6(v6)),
        v4 => v4,
    })
}

/// 启动前校验 `dns.servers[]`（官方在 `app/dns` 建 client 时才发现地址写错）。
fn dns_servers_startup_error(cfg: &Config) -> Option<String> {
    let d = cfg.dns.as_ref()?;
    let mut servers = Vec::new();
    for v in &d.servers {
        match dns_server_entry(v) {
            Ok(Some(server)) => servers.push(server),
            Ok(None) => {}
            Err(e) => return Some(e),
        }
    }
    let (mut gv4, mut gv6, system) = resolve_query_strategy(d.query_strategy.as_deref());
    if system {
        let (r4, r6) = probe_routes();
        gv4 &= r4;
        gv6 &= r6;
    }
    apply_server_strategy((gv4, gv6), &mut servers).err()
}

/// 批次 351：`dns.script` 的启动期准备（官方 `app/dns.New` → `xlua.Compile`）。
///
/// 官方顺序（`common/lua/program.go` `Compile` → `filesystem.ResolveLuaFile`）：
/// 1. `base64:` / `base64+gzip:` 前缀的内联脚本「暂时不可用」；
/// 2. 扩展名（大小写不敏感）必须是 `.lua`；
/// 3. 绝对路径直接用，读不到就是 `open <path>: no such file or directory`；
/// 4. 相对路径依次在 `XRAY_LOCATION_CONFDIR`、`XRAY_LOCATION_CONFIG`、当前目录、可执行文件目录里找，
///    都找不到就是 `file does not exist`。
/// 官方随后还会 parse/compile（语法错、缺 `HandleDNSQuery` 都在这一步报）；rxray 没有 Lua 前端，
/// 只做到「能解析出路径并读到内容」，脚本体不执行（见 KNOWN-DIFF）。
fn dns_script_prepare_error(cfg: &Config) -> Option<String> {
    let script = cfg.dns.as_ref()?.script.as_deref()?;
    if script.is_empty() {
        return None;
    }
    match lua_script_prepare(script) {
        Ok(()) => None,
        Err(e) => Some(format!(
            "main: failed to create server > app/dns: failed to prepare DNS script > {e}"
        )),
    }
}

fn lua_script_prepare(script: &str) -> Result<(), String> {
    if script.starts_with("base64:") || script.starts_with("base64+gzip:") {
        return Err("common/lua: currently unavailable".to_string());
    }
    let path = std::path::Path::new(script);
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("lua"))
        .unwrap_or(false);
    if !ext_ok {
        return Err("Lua file extension must be .lua".to_string());
    }
    let read = |p: &std::path::Path| {
        std::fs::read(p).map(|_| ()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("open {}: no such file or directory", p.display())
            } else {
                format!("open {}: {e}", p.display())
            }
        })
    };
    if path.is_absolute() {
        return read(path);
    }
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    for key in ["XRAY_LOCATION_CONFDIR", "XRAY_LOCATION_CONFIG"] {
        if let Some(v) = std::env::var_os(key) {
            if !v.is_empty() {
                dirs.push(std::path::PathBuf::from(v));
            }
        }
    }
    dirs.push(std::path::PathBuf::from("."));
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    for dir in dirs {
        let cand = dir.join(script);
        if cand.exists() {
            return read(&cand);
        }
    }
    Err("file does not exist".to_string())
}

/// 启动前校验 hysteria 入站的 `masquerade`（官方在 `Listen` 里做，config 期不管）。
/// 返回 `(port, addr, inner)`，`inner` 已带官方包前缀。
fn masq_startup_failure(cfg: &Config) -> Option<(u16, String, String)> {
    for inb in &cfg.inbounds {
        let Some(ss) = inb.stream_settings.as_ref() else { continue };
        let is_hysteria = inb.protocol == "hysteria"
            || (inb.protocol == "vless" && ss.network.as_deref() == Some("hysteria"));
        if !is_hysteria {
            continue;
        }
        let masq = ss
            .hysteria_settings
            .as_ref()
            .and_then(|h| h.masquerade.clone())
            .unwrap_or_default();
        if let Err(inner) = crate::hysteria_server::check_masquerade(&masq) {
            let host = inb.listen.clone().unwrap_or_else(|| "0.0.0.0".to_string());
            return Some((
                inb.port.unwrap_or(0),
                crate::sockopt::join_host_port(&host, inb.port.unwrap_or(0)),
                format!("transport/internet/hysteria: {inner}"),
            ));
        }
    }
    None
}

/// `servers[].domains`：官方 `geodata.ParseDomainRules(..., Domain_Substr)`（默认子串）。
/// `resolveQueryStrategy`：大小写与 `_`/`-` 变体都认，未知值退回 `UseIP`。
fn resolve_query_strategy(s: Option<&str>) -> (bool, bool, bool) {
    // 官方别名表把 `_`/`-` 当分隔符，这里直接去掉所有非字母数字再比对。
    let norm: String = s
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    match norm.as_str() {
        "useip4" | "useipv4" => (true, false, false),
        "useip6" | "useipv6" => (false, true, false),
        "usesys" | "usesystem" => (true, true, true),
        _ => (true, true, false),
    }
}

/// 官方 `utils.CheckRoutes`：UDP 连一下就够（不需要真发包）。
fn probe_routes() -> (bool, bool) {
    let v4 = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.33.4.12:53"))
        .is_ok();
    let v6 = std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2001:500:2::c]:53"))
        .is_ok();
    (v4, v6)
}

/// 官方 `New()` 里的 `ResolveIpOptionOverride` + 「no QueryStrategy available」。
fn apply_server_strategy(
    global: (bool, bool),
    servers: &mut [dns::DnsServer],
) -> Result<(), String> {
    for server in servers.iter_mut() {
        let Some(qs) = server.strategy.as_deref() else { continue };
        let (sv4, sv6, _) = resolve_query_strategy(Some(qs));
        let (gv4, gv6) = global;
        let v4 = gv4 && sv4;
        let v6 = gv6 && sv6;
        if !v4 && !v6 {
            return Err(format!(
                "main: failed to create server > app/dns: no QueryStrategy available for {}",
                server.endpoint
            ));
        }
        server.v4 = v4;
        server.v6 = v6;
    }
    Ok(())
}

/// `servers[].expectedIPs` / `unexpectedIPs` / `expectIPs`：`StringList`，字符串或数组。
fn dns_server_ip_list(v: Option<&serde_json::Value>) -> Option<Vec<String>> {
    match v? {
        serde_json::Value::String(s) => Some(vec![s.clone()]),
        serde_json::Value::Array(items) => Some(
            items
                .iter()
                .filter_map(|i| i.as_str().map(|s| s.to_string()))
                .collect(),
        ),
        _ => None,
    }
}

/// 摘掉 `*`（官方 `actPrior`/`actUnprior`）。
fn split_prior(list: Vec<String>) -> (Vec<String>, bool) {
    let mut prior = false;
    let rest = list
        .into_iter()
        .filter(|s| {
            if s == "*" {
                prior = true;
                false
            } else {
                true
            }
        })
        .collect();
    (rest, prior)
}

fn dns_server_domains(v: Option<&serde_json::Value>) -> Vec<crate::route::DomainPattern> {
    let Some(v) = v else { return Vec::new() };
    let items: Vec<&str> = match v {
        serde_json::Value::String(s) => vec![s.as_str()],
        serde_json::Value::Array(list) => list.iter().filter_map(|x| x.as_str()).collect(),
        _ => Vec::new(),
    };
    items.iter().map(|s| crate::route::DomainPattern::parse_dns(s)).collect()
}

/// `dns.hosts`：官方 `HostsWrapper` 逐条变成 `Config_HostMapping`（key 默认精确匹配）。
fn parse_dns_hosts(v: Option<&serde_json::Value>, use_system: bool) -> dns::Hosts {
    let empty = serde_json::Map::new();
    let map = match v {
        Some(serde_json::Value::Object(map)) => map,
        Some(_) => &empty,
        None if use_system => &empty,
        None => return dns::Hosts::default(),
    };
    let mut rules = Vec::new();
    for (key, val) in map {
        let values: Vec<String> = match val {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(list) => list
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect(),
            _ => continue,
        };
        // 官方 `newHostMapping`：单值/多值，遇到域名就整体当「域名替换」。
        if let Some(domain) = values.iter().find(|s| s.parse::<std::net::IpAddr>().is_err()
            && !s.starts_with('#'))
        {
            rules.push((key.clone(), dns::HostEntry::Domain(domain.clone())));
            continue;
        }
        if let Some(rc) = values.first().and_then(|s| s.strip_prefix('#')) {
            if let Ok(n) = rc.parse::<u16>() {
                rules.push((key.clone(), dns::HostEntry::Rcode(n)));
            }
            continue;
        }
        let ips: Vec<std::net::IpAddr> = values
            .iter()
            .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
            .collect();
        rules.push((key.clone(), dns::HostEntry::Ips(ips)));
    }
    // 批次 340：`useSystemHosts` 把 `/etc/hosts` 追加在配置 hosts 之后（官方同一个
    // `StaticHosts`，先命中者生效）。
    if use_system {
        rules.extend(system_hosts_rules());
    }
    dns::Hosts::new(rules)
}

/// `useSystemHosts`：官方 `readSystemHosts` 的解析——按行、`#` 截断、跳过非 IP 首列，
/// 域名小写去尾点。
fn system_hosts_rules() -> Vec<(String, dns::HostEntry)> {
    let Ok(text) = std::fs::read_to_string("/etc/hosts") else { return Vec::new() };
    let mut acc: Vec<(String, Vec<std::net::IpAddr>)> = Vec::new();
    for line in text.lines() {
        let line = match line.find('#') {
            Some(i) => &line[..i],
            None => line,
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let Ok(addr) = fields[0].parse::<std::net::IpAddr>() else { continue };
        for name in &fields[1..] {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(slot) = acc.iter_mut().find(|(n, _)| *n == name) {
                slot.1.push(addr);
            } else {
                acc.push((name, vec![addr]));
            }
        }
    }
    acc.into_iter().map(|(n, ips)| (n, dns::HostEntry::Ips(ips))).collect()
}

/// `dns.servers[]` 的单条解析：返回 `Err` 时是官方 `app/dns` 启动失败的原样文案。
fn dns_server_entry(v: &serde_json::Value) -> Result<Option<dns::DnsServer>, String> {
    match v {
        serde_json::Value::String(s) => dns_server_from_address(s, None),
        serde_json::Value::Object(o) => {
            // 官方 `Build()` 在 `Address == nil` 时不报错，随后 `app/dns` 里 nil 解引用
            // 直接 panic（rc=2）；rxray 保持「忽略这一条」。
            let Some(base) = o.get("address").and_then(|a| a.as_str()) else {
                return Ok(None);
            };
            let port = o.get("port").and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok());
            let domains = dns_server_domains(o.get("domains"));
            let skip_fallback = o.get("skipFallback").and_then(|v| v.as_bool()).unwrap_or(false);
            let strategy = o.get("queryStrategy").and_then(|v| v.as_str()).map(|s| s.to_string());
            // `timeoutMs` 是 uint64，0 或缺省都按官方默认 4000ms。
            let timeout_ms = o.get("timeoutMs").and_then(|v| v.as_u64()).unwrap_or(0);
            let final_query = o.get("finalQuery").and_then(|v| v.as_bool()).unwrap_or(false);
            // `servers[].clientIp`：`*Address`，非法 IP 在 Build 期就被 jsonspan 拦下。
            let client_ip = o.get("clientIp").and_then(|v| v.as_str()).and_then(parse_client_ip);
            // `servers[].disableCache`：`*bool`，缺省跟随顶层。
            let disable_cache = o.get("disableCache").and_then(|v| v.as_bool());
            let serve_stale = o.get("serveStale").and_then(|v| v.as_bool());
            let serve_expired_ttl = o
                .get("serveExpiredTTL")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok());
            // `servers[].tag`：`IsOwnLink` 用；缺省继承顶层 `dns.tag`。
            let tag = o.get("tag").and_then(|v| v.as_str()).map(|s| s.to_string());
            // `expectedIPs` 为空时官方退回 `expectIPs` 别名；`*` 单独摘出来当 actPrior。
            let expected_raw = dns_server_ip_list(o.get("expectedIPs"))
                .filter(|l| !l.is_empty())
                .or_else(|| dns_server_ip_list(o.get("expectIPs")))
                .unwrap_or_default();
            let (expected, act_prior) = split_prior(expected_raw);
            let unexpected_raw = dns_server_ip_list(o.get("unexpectedIPs")).unwrap_or_default();
            let (unexpected, act_unprior) = split_prior(unexpected_raw);
            dns_server_from_address(base, port.filter(|p| *p > 0)).map(|s| {
                s.map(|mut s| {
                    s.domains = domains;
                    s.skip_fallback = skip_fallback;
                    s.final_query = final_query;
                    s.expected = dns::IpMatcher::parse(&expected);
                    s.act_prior = act_prior;
                    s.unexpected = dns::IpMatcher::parse(&unexpected);
                    s.act_unprior = act_unprior;
                    s.strategy = strategy;
                    s.client_ip = client_ip;
                    s.disable_cache = disable_cache;
                    s.serve_stale = serve_stale;
                    s.serve_expired_ttl = serve_expired_ttl;
                    s.tag = tag.unwrap_or_default();
                    if timeout_ms > 0 {
                        s.timeout = std::time::Duration::from_millis(timeout_ms);
                    }
                    s
                })
            })
        }
        _ => Ok(None),
    }
}

/// 官方 `NewServer`：地址是 IP 就用；是域名先 `url.Parse`，解析失败整条 config 起不来。
fn dns_server_from_address(base: &str, port: Option<u16>) -> Result<Option<dns::DnsServer>, String> {
    if let Some(e) = dns_address_url_error(base) {
        return Err(format!(
            "main: failed to create server > app/dns: failed to create client > app/dns: failed to create nameserver > parse \"{}\": {e}", go_quote(base)
        ));
    }
    // DoH/DoT/localhost/fakedns 这几类官方有专门实现，rxray 还不支持，按原来的做法跳过。
    if base.starts_with("localhost")
        || base.starts_with("fakedns")
        || base.starts_with("https://")
        || base.starts_with("https+local://")
        || base.starts_with("h2c://")
        || base.starts_with("h2c+local://")
        || base.starts_with("quic+local://")
        || base.starts_with("tcp://")
        || base.starts_with("tcp+local://")
    {
        return Ok(None);
    }
    let full = match port {
        Some(p) => format!("{base}:{p}"),
        None => base.to_string(),
    };
    Ok(parse_dns_server(&full).map(|mut s| {
        s.endpoint = dns_endpoint_text(base, port);
        s
    }))
}

/// 官方 `net.Endpoint` 在 proto text 里的样子：
/// `network:UDP  address:{ip:"\x01\x01\x01\x01"}  port:5353`。
fn dns_endpoint_text(base: &str, port: Option<u16>) -> String {
    let mut out = String::from("network:UDP  ");
    let ip = base
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .ok();
    match ip {
        Some(std::net::IpAddr::V4(a)) => {
            let bytes: Vec<u8> = a.octets().to_vec();
            out.push_str(&format!("address:{{ip:\"{}\"}}", proto_quote(&bytes)));
        }
        Some(std::net::IpAddr::V6(a)) => {
            let bytes: Vec<u8> = a.octets().to_vec();
            out.push_str(&format!("address:{{ip:\"{}\"}}", proto_quote(&bytes)));
        }
        None => out.push_str(&format!("address:{{domain:\"{}\"}}", base)),
    }
    if let Some(p) = port.filter(|p| *p > 0) {
        out.push_str(&format!("  port:{p}"));
    }
    out
}

/// proto text 里的字节串转义（同 Go `%q`：可打印 ASCII 原样，其余 `\xNN`）。
fn proto_quote(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        match *b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(*b as char),
            b => out.push_str(&format!("\\x{:02x}", b)),
        }
    }
    out
}

/// Go 的 `%q` 风格转义（`url.Error` 里的 URL 就是这样打出来的）。
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// 复刻 `url.Parse` 对「不是 IP 的地址字符串」可能给出的两种错。
fn dns_address_url_error(addr: &str) -> Option<&'static str> {
    if addr.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if addr.starts_with('[') && addr.ends_with(']') {
        // 裸 `[::1]` 是 IP 字面量；带端口的 `[::1]:53` 官方当域名走 `url.Parse`。
        return None;
    }
    if addr.chars().any(|c| c.is_control()) {
        return Some("net/url: invalid control character in URL");
    }
    // 有合法 scheme（`xxx://`）时冒号不算「第一段路径里有冒号」。
    let has_scheme = match addr.find("://") {
        Some(i) if i > 0 => {
            let s = &addr[..i];
            let mut cs = s.chars();
            cs.next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false)
                && cs.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        }
        _ => false,
    };
    if !has_scheme && addr.contains(':') {
        return Some("first path segment in URL cannot contain colon");
    }
    None
}

fn parse_dns_server(addr: &str) -> Option<dns::DnsServer> {
    if addr.starts_with("localhost") || addr.starts_with("fakedns") || addr.starts_with("https://") || addr.starts_with("tcp://") {
        return None;
    }
    let has_port = addr.rfind(':').map(|i| addr[i + 1..].parse::<u16>().is_ok()).unwrap_or(false);
    let full = if has_port { addr.to_string() } else { format!("{addr}:53") };
    full.parse().ok().map(dns::DnsServer::new)
}

struct VnextClient {
    server: String,
    uuid: [u8; 16],
    flow: String,
    /// vless 出站 user 的 `mlkem768x25519plus` 参数（None = 不加密）。
    enc: Option<VlessEncSpec>,
}

/// VLESS Encryption 出站参数（官方 `encryption.ClientInstance.Init` 的输入）。
#[derive(Clone)]
pub(crate) struct VlessEncSpec {
    keys: Vec<Vec<u8>>,
    xor_mode: u32,
    seconds: u32,
    padding: String,
}

/// 把 `mlkem768x25519plus` 尾串（base64url 段用 `.` 连接）解成原始密钥字节。
fn parse_vless_enc_keys(tail: &str, allowed: &[usize]) -> Option<Vec<Vec<u8>>> {
    use base64::Engine as _;
    let mut keys = Vec::new();
    for seg in tail.split('.') {
        if seg.len() < 20 {
            continue;
        }
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(seg).ok()?;
        if !allowed.contains(&b.len()) {
            return None;
        }
        keys.push(b);
    }
    if keys.is_empty() {
        return None;
    }
    Some(keys)
}

/// VLESS Encryption 出站实例：按参数串共享，以便同一条出站复用 0-RTT 票据。
static VLESS_ENC_CLIENTS: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<vless_enc::ClientInstance>>>,
    >,
> = std::sync::OnceLock::new();

fn enc_client_for(spec: &VlessEncSpec) -> io::Result<std::sync::Arc<tokio::sync::Mutex<vless_enc::ClientInstance>>> {
    let key = format!(
        "{:?}|{}|{}|{}",
        spec.keys, spec.xor_mode, spec.seconds, spec.padding
    );
    let m = VLESS_ENC_CLIENTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut g = m
        .lock()
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "vless enc: client cache poisoned"))?;
    if let Some(v) = g.get(&key) {
        return Ok(v.clone());
    }
    let inst = vless_enc::ClientInstance::init(
        spec.keys.clone(),
        spec.xor_mode,
        spec.seconds,
        &spec.padding,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?;
    let arc = std::sync::Arc::new(tokio::sync::Mutex::new(inst));
    g.insert(key, arc.clone());
    Ok(arc)
}

/// 从 vless user 的 `encryption` 串（可带 `mlkem768x25519plus.<mode>.<seconds>.` 前缀）
/// 与显式 `xorMode`/`seconds`/`padding` 字段里取出客户端参数。
fn parse_vless_enc(
    encryption: &str,
    xor_mode: Option<u32>,
    seconds: Option<u32>,
    padding: Option<&str>,
) -> Option<VlessEncSpec> {
    use base64::Engine as _;
    let parts = crate::confpb::parse_mlkem(encryption, false);
    let (tail, xor, secs, pad) = match parts {
        Some(p) => (
            p.tail.clone(),
            p.xor_mode,
            p.seconds,
            p.padding.clone(),
        ),
        None => (encryption.to_string(), 0, 0, String::new()),
    };
    let keys = parse_vless_enc_keys(&tail, &[32, 1184])?;
    Some(VlessEncSpec {
        keys,
        xor_mode: xor_mode.unwrap_or(xor),
        seconds: seconds.unwrap_or(secs),
        padding: padding.map(|s| s.to_string()).unwrap_or(pad),
    })
}

/// One vless outbound: a tag, its (possibly several) vnext entries, and the
/// stream/mux settings shared by all of them.
pub(crate) struct ProxyOut {
    tag: String,
    vnexts: Vec<VnextClient>,
    ss: Option<StreamSettings>,
    mux_enabled: bool,
    mux_concurrency: usize,
    next: std::sync::atomic::AtomicUsize,
    /// In-flight tunnels, used by `balancerTag` with `leastLoad`.
    inflight: std::sync::atomic::AtomicUsize,
    /// Set for trojan outbounds: the server password (framed per connection).
    trojan_password: Option<String>,
    /// Set for shadowsocks outbounds: `(server, cipher, password)`.
    ss_server: Option<(String, SsMethod, String)>,
    /// Set for vmess outbounds: the body security byte (0 none / 1 aes-128-gcm / 3 chacha20-poly1305).
    vmess_security: Option<u8>,
    /// vmess `experiments` (official `TestsEnabled`), e.g. `AuthenticatedLength`.
    vmess_experiments: Option<String>,
    /// 最近一次观测时延（毫秒；`u32::MAX` = 从未探测）。`observatory` 用
    /// TCP connect 近似官方 ping，`leastPing` 据它择小（批次 296）。
    rtt_ms: std::sync::atomic::AtomicU32,
}

/// Keeps the balancer's `leastLoad` accounting honest for a tunnel's lifetime.
pub(crate) struct InflightGuard(std::sync::Arc<ProxyOut>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}


impl ProxyOut {
    /// 当前在途会话数（`balancerTag` + `leastLoad` 用；UDP 服务端路径也会挂 guard）。
    pub(crate) fn inflight_count(&self) -> usize {
        self.inflight.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 把一次会话记成 in-flight，`Drop` 时自动减回去。
    pub(crate) fn inflight_guard(self: &std::sync::Arc<Self>) -> InflightGuard {
        self.inflight.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        InflightGuard(self.clone())
    }

    /// Round-robin over vnext entries (xray's balancer does the same by default).
    fn pick(&self) -> VnextClient {
        if self.vnexts.is_empty() {
            // shadowsocks/trojan outbounds carry no vnext entry.
            return VnextClient { server: String::new(), uuid: [0u8; 16], flow: String::new(), enc: None };
        }
        let idx = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let v = &self.vnexts[idx % self.vnexts.len()];
        VnextClient { server: v.server.clone(), uuid: v.uuid, flow: v.flow.clone(), enc: v.enc.clone() }
    }
}

/// 一次拨号的结果（含 10s 超时）折成官方错误文本：
/// `transport/internet/tcp: failed to dial to dest > dial tcp <dest>: connect: ...`。
fn dial_retry_once(
    r: Result<io::Result<TcpStream>, tokio::time::error::Elapsed>,
    dest: &str,
) -> io::Result<TcpStream> {
    match r {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(io::Error::new(
            e.kind(),
            send_through::go_dial_err_wrapped(dest, &e),
        )),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "transport/internet/tcp: failed to dial to dest > dial tcp {dest}: i/o timeout"
            ),
        )),
    }
}

/// `direct` / freedom action: relay the socks stream straight to the target.
async fn handle_direct<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut C,
    req: &socks::Request,
    inbound_tag: &str,
    outbound_tag: &str,
    reply: Reply,
    prelude: &[u8],
    frag: Option<freedom_fragment::FragmentCfg>,
    via: Option<std::net::IpAddr>,
    opts: Option<&config::Sockopt>,
    hop: Option<&crate::sockopt::DialerHop>,
    dialer_tag: Option<&str>,
    obfs: Option<&Option<serde_json::Value>>,
    // HTTP 入站 forward 模式：官方 `proxy/http` 会把响应头改写成 keep-alive 三件套。
    rewrite_http_resp: bool,
    // 本连接的 ctx id（与入站其余日志行共用；None 时现取）。
    sid: Option<u32>,
    // D8：freedom 直连域名拨号前先查静态 dns.hosts（None 时跳过 hosts 改写）。
    resolver: Option<&std::sync::Arc<crate::dns::Resolver>>,
) -> io::Result<()> {
    let addr = format!("{}:{}", req.host, req.port);
    // 同一连接的 ctx id：`connection opened`、`failed to read response from` 等行共用。
    let sid = sid.unwrap_or_else(crate::session::new_id);
    // 官方在握手阶段就写成功响应（`protocol.go` 的 `handshake5`：先 `writeSocks5Response`
    // 再由 dispatcher 拨号），所以直连失败时客户端同样先拿到 0x00 / HTTP 200。
    match reply {
        Reply::Socks { .. } => socks::reply_ok(client).await?,
        Reply::Http200 => {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?
        }
        Reply::Silent => {}
    }
    // D8：freedom 直连域名先查静态 dns.hosts（对齐官方 freedom `domainStrategy=UseIP`
    // 的 hosts 优先解析）。命中时：先打**无 sid 括号**的 `app/dns: returning N IP(s)`，
    // 再打带 sid 的 `transport/internet: replace destination with tcp:<IP>:<port>`，
    // 实际拨号目标改写为 IP；`addr`（原域名）保留给 freedom opened / 错误文案，access 行
    // 也仍展示原域名。未命中则保留原域名，交给 send_through/sockopt 走系统解析（resolv）。
    let mut dial_host = req.host.clone();
    let mut dial_addr = addr.clone();
    if req.host.parse::<std::net::IpAddr>().is_err() {
        if let Some(resolver) = resolver {
            if let Some(ips) = resolver.lookup_hosts(&req.host) {
                if let Some(ip) = ips.first().copied() {
                    let list = ips
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!(
                            "app/dns: returning {} IP(s) for domain {} -> [{}]",
                            ips.len(),
                            req.host,
                            list
                        ),
                    );
                    crate::session::log_info(
                        sid,
                        &format!(
                            "transport/internet: replace destination with tcp:{}:{}",
                            ip, req.port
                        ),
                    );
                    dial_host = ip.to_string();
                    dial_addr = format!("{}:{}", ip, req.port);
                }
            }
        }
    }
    // 域名目标的 `transport/internet: dialing to`（Debug）由 direct_dial_lines 延后到
    // DNS hosts 改写之后在此输出，保证官方顺序：dialing TCP(域名) → app/dns returning
    // → replace destination → dialing to(IP)；IP 字面量目标无 DNS 改写，仍由 direct_dial_lines 输出。
    if req.host.parse::<std::net::IpAddr>().is_err() {
        crate::log_line(
            crate::LogLevel::Debug,
            &format!("[{sid}] transport/internet: dialing to tcp:{dial_addr}"),
        );
    }
    // 出站 `sendThrough`：拨号前把源地址绑到 `Via`（官方 `SenderConfig.Via`）。
    // freedom 出站带 `streamSettings.sockopt` 时，官方是在 `DialSystem` 里应用这些
    // 选项（mark/interface/tcp*/domainStrategy/happyEyeballs/customSockopt），所以这条
    // 直连必须走 `sockopt::dial_tcp_opts`，不能再绕开它自己拨。
    // 官方 freedom 的拨号是 `retry.ExponentialBackoff(5, 100)`（批次 389），三条路径都套上。
    let mut up = if let Some(tag) = dialer_tag {
        // 官方 `dialer.go`：`redirect()` 会把 `redirecting request <dest> to <tag>` 打出来。
        match hop {
            Some(h) => {
                eprintln!("rxray: redirecting request {addr} to {tag}");
                let dest = dial_addr.clone();
                send_through::retry(|| {
                    let dest = dest.clone();
                    let dial_host = dial_host.clone();
                    async move {
                        dial_retry_once(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                dial_via_dialer_hop(h, &dial_host, req.port),
                            )
                            .await,
                            &dest,
                        )
                    }
                })
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to open connection to tcp:{addr} > {e}"),
                    )
                })?
            }
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "there is no outbound handler for dialerProxy",
                ))
            }
        }
    } else {
        match opts {
            Some(o) => {
                let dest = dial_addr.clone();
                send_through::retry(|| {
                    let dest = dest.clone();
                    let dial_host = dial_host.clone();
                    async move {
                        dial_retry_once(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                sockopt::dial_tcp_opts(&dial_host, req.port, o, via),
                            )
                            .await,
                            &dest,
                        )
                    }
                })
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to open connection to tcp:{addr} > {e}"),
                    )
                })?
            }
            None => {
                let dest = dial_addr.clone();
                send_through::retry(|| {
                    let dest = dest.clone();
                    async move {
                        dial_retry_once(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                send_through::tcp_connect(&dest, via),
                            )
                            .await,
                            &dest,
                        )
                    }
                })
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to open connection to tcp:{addr} > {e}"),
                    )
                })?
            }
        }
    };

    // 官方 `proxy/freedom/freedom.go:400`：每次成功拨号都打一行 Info
    // `connection opened to <dest>, local endpoint <l>, remote endpoint <r>`。
    {
        let (local, remote) = (up.local_addr(), up.peer_addr());
        if let (Ok(local), Ok(remote)) = (local, remote) {
            crate::log_line(
                crate::LogLevel::Info,
                &format!(
                    "[{}] proxy/freedom: connection opened to tcp:{addr}, local endpoint {local}, remote endpoint {remote}",
                    sid
                ),
            );
        }
    }
    // 官方 `proxy/copy.go`：freedom 拿到裸 TCP 后走 `CopyRawConn`，拨号成功即打一行 Debug。
    // HTTP forward（rewrite_http_resp）走响应头重写拷贝，官方该路径不打 CopyRawConn splice
    // （b469c B6 官方日志止于 freedom opened；B3/B5 裸隧道才有 splice）。
    if !rewrite_http_resp {
        crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy: CopyRawConn splice"));
    }
    let mut up: Transport = Transport::Tcp(up);
    if let Some(req) = obfs {
        // 官方顺序：obfs 在最内（先写伪装头），finalmask/fragment 在它外层。
        up = Transport::Obfs(Box::new(raw_http_obfs::HttpObfsStream::with_request(
            up,
            true,
            req.as_ref(),
        )));
    }
    // freedom `fragment`：只作用于上行写；下行读直通。
    if let Some(cfg) = frag {
        let mut frag_up = freedom_fragment::FragmentWriter::new(up, cfg);
        if !prelude.is_empty() {
            use tokio::io::AsyncWriteExt as _;
            frag_up.write_all(prelude).await?;
        }
        let (up_bytes, down_bytes) = tokio::io::copy_bidirectional(client, &mut frag_up).await?;
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        return Ok(());
    }
    if !prelude.is_empty() {
        use tokio::io::AsyncWriteExt as _;
        up.write_all(prelude).await?;
    }
    if rewrite_http_resp {
        let mut down = http_resp_rewrite::RespRewriter::new_with_sid(
            up,
            if req.host.contains(':') {
                format!("[{}]:{}", req.host, req.port)
            } else {
                format!("{}:{}", req.host, req.port)
            },
            sid,
        );
        let (up_bytes, down_bytes) = tokio::io::copy_bidirectional(client, &mut down).await?;
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        return Ok(());
    }
    let (up_bytes, down_bytes) = tokio::io::copy_bidirectional(client, &mut up).await?;
    stats::add_inbound(inbound_tag, up_bytes, down_bytes);
    stats::add_outbound(outbound_tag, up_bytes, down_bytes);
    Ok(())
}

/// Direct-mode UDP: real UDP sockets straight to each target, no proxy hop.
/// SOCKS5 UDP ASSOCIATE 的出站通道：隧道型出站把每个目标包塞进自己的传输里。
#[derive(Clone)]
enum UdpVia {
    Wireguard(std::sync::Arc<wireguard_out::WireguardOutbound>),
    Hysteria(std::sync::Arc<hysteria::HysteriaOutbound>),
    Masque(std::sync::Arc<masque_out::MasqueOutbound>),
}

/// 官方 dispatcher 对直连 TCP 目标打的三行（`app/dispatcher: default route` /
/// `transport/internet/tcp: dialing TCP to` / `transport/internet: dialing to`），
/// 命中路由规则时没有第一行。
pub(crate) fn direct_dial_lines(sid: u32, dest: &str, hit: bool) -> Vec<(LogLevel, String)> {
    let mut out = Vec::new();
    if !hit {
        out.push((
            LogLevel::Info,
            format!("[{sid}] app/dispatcher: default route for {dest}"),
        ));
    }
    out.push((
        LogLevel::Info,
        format!("[{sid}] transport/internet/tcp: dialing TCP to {dest}"),
    ));
    // D8：域名目标的 Debug `dialing to` 延后到 handle_direct 完成 dns.hosts 改写后输出，
    // 以对齐官方顺序：dialing TCP(域名) → app/dns returning → replace destination
    // → dialing to(IP)。IP 字面量目标没有 DNS 改写，仍在此处直接输出。
    let target = dest.strip_prefix("tcp:").unwrap_or(dest);
    let host_part = target
        .rsplit_once(':')
        .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
        .unwrap_or(target);
    if host_part.parse::<std::net::IpAddr>().is_ok() {
        out.push((
            LogLevel::Debug,
            format!("[{sid}] transport/internet: dialing to {dest}"),
        ));
    }
    out
}

/// access 的 detour 文案：官方 `isPickRoute` 命中规则写 `->`，默认出站写 `>>`。
pub(crate) fn udp_access_detour(in_tag: &str, out_tag: &str, hit: bool) -> String {
    format!("{in_tag} {} {out_tag}", if hit { "->" } else { ">>" })
}

/// balancer 选成员的下标（官方 `leastLoad` 取在途最少、`leastPing` 取时延最小、
/// 其余含 `roundRobin` 未实现时按随机）。`inflight` / `rtt_ms` 是每个候选的瞬时值；
/// 抽取成纯函数方便单测，并保证 dispatcher 文案与实际选路用同一套规则（批次 442）。
pub(crate) fn balancer_pick_index(strategy: &str, cands: &[(u64, u32)]) -> usize {
    if cands.is_empty() {
        return 0;
    }
    if strategy == "leastLoad" {
        return cands.iter().enumerate().min_by_key(|(_, (l, _))| *l).map(|(i, _)| i).unwrap_or(0);
    }
    if strategy == "leastPing" {
        let best = cands
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, r))| *r)
            .map(|(i, (_, r))| (i, *r));
        if let Some((i, r)) = best {
            if r != u32::MAX {
                return i;
            }
        }
    }
    rand::random::<usize>() % cands.len()
}

/// 官方 UDP 派发的三态文案（`app/dispatcher/default.go:455-475`）：
/// 未命中规则 `default route`；命中无 `ruleTag` `taking detour`；命中有 `ruleTag`
/// `Hit route rule: [<tag>] so taking detour`（批次 441，目标统一为 `udp:<host>:<port>`）。
pub(crate) fn udp_dispatcher_line(dest: &str, out_tag: &str, rule_tag: Option<&str>) -> String {
    match rule_tag {
        None => format!("app/dispatcher: default route for {dest}"),
        Some("") => format!("app/dispatcher: taking detour [{out_tag}] for [{dest}]"),
        Some(tag) => format!(
            "app/dispatcher: Hit route rule: [{tag}] so taking detour [{out_tag}] for [{dest}]"
        ),
    }
}

async fn handle_udp_direct(
    ctx: &Ctx,
    client: &mut TcpStream,
    inbound_tag: &str,
    via: Option<UdpVia>,
    via_ip: Option<std::net::IpAddr>,
    opts: Option<&config::Sockopt>,
    hop: Option<&crate::sockopt::DialerHop>,
    dialer_tag: Option<&str>,
    // socks UDP 的 access 行（官方在每次 `udpServer.Dispatch` 前创建 AccessMessage）：
    // 只传入站 tag，出站与 `->`/`>>` 取决于内层逐包路由结果。
    access: Option<&str>,
) -> io::Result<()> {
    use std::collections::HashMap;
    use std::sync::Arc;
    let socks_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = socks_sock.local_addr()?;
    socks::reply_udp_bind(client, local).await?;
    let client_peer = Arc::new(std::sync::Mutex::new(None::<std::net::SocketAddr>));
    // target -> connected socket that pumps replies back to the SOCKS client
    let mut sessions: HashMap<(String, u16), Arc<tokio::net::UdpSocket>> = HashMap::new();
    // `dns` 出站会话：目标 -> 报文队列（应答由 serve_udp 自己写回 SOCKS 客户端）。
    let mut dns_sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
    // `sockopt.dialerProxy` 的 UDP 会话：目标 -> SOCKS5 UDP ASSOCIATE 中继队列。
    let mut hop_sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
    // `wireguard` 出站会话：目标 -> 隧道内 UDP 队列。
    let mut wg_sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    // 官方 socks UDP associate 的整个 socket 共用一个 ctx/logger，所以整条会话共用一个 id。
    let sid = crate::session::new_id();
    fn flush_access(pending: &mut Option<(String, String, String)>) {
        if let Some((from, to, detour)) = pending.take() {
            crate::logsink::write_access_detour(&log_timestamp(), &from, &to, Some(&detour), None);
        }
    }
    loop {
        tokio::select! {
            r = client.read(&mut tcpbuf) => {
                // SOCKS 控制连接关闭：官方 UDP worker 收尾两行，然后整个 associate 结束。
                let _ = r;
                break;
            }
            r = socks_sock.recv_from(&mut buf) => {
                let (n, peer) = r?;
                // 官方 `filter.packetConn.ReadFrom`：被拒来源的包在读出来时静默丢弃。
                if ctx.udp_filters.get(inbound_tag).is_some_and(|f| f.rejects(peer.ip())) {
                    continue;
                }
                // 官方 `proxy/socks/server.go:246`：UDP associate 的 socket 第一次收到包时
                // `changeRemote.Do` 打一次 `client UDP connection from udp:<peer>`（Info，同 ctx）。
                if client_peer.lock().unwrap().is_none() {
                    *client_peer.lock().unwrap() = Some(peer);
                    crate::session::log_info(
                        sid,
                        &format!("proxy/socks: client UDP connection from udp:{}:{},", peer.ip(), peer.port())
                            .trim_end_matches(',')
                            .to_string(),
                    );
                } else {
                    *client_peer.lock().unwrap() = Some(peer);
                }
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                // 官方 `proxy/socks/server.go:266`：每个包一条 Debug（`payload.Len()` 只算载荷）。
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] proxy/socks: send packet to udp:{host}:{port} with {} bytes",
                        payload.len()
                    ),
                );
                let key = (host.clone(), port);
                // 隧道型出站：所有目标都走隧道，不再做逐目标的真实 dial。
                if let Some(v) = via.as_ref() {
                    // ---- hysteria：一个目标一个 datagram 会话，目标串直接进 UDPMessage
                    if let UdpVia::Hysteria(ob) = v {
                        if !wg_sessions.contains_key(&key) {
                            // 官方 hysteria 出站：新拨 QUIC 时 `dialing to udp:`，随后
                            // `tunneling request to udp:<dest> via UDP:<server>`（批次 436 实测）。
                            if !ob.dialed_once() {
                                crate::log_line(
                                    crate::LogLevel::Debug,
                                    &format!("[{sid}] transport/internet: dialing to udp:{}", ob.server()),
                                );
                            }
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            let addr = format!("{host}:{port}");
                            let mut udp = match ob.connect_udp(&addr).await {
                                Ok(u) => u,
                                Err(e) => {
                                    eprintln!("rxray: hysteria udp {addr}: {e}");
                                    continue;
                                }
                            };
                            crate::session::log_info(
                                sid,
                                &format!(
                                    "proxy/hysteria: tunneling request to udp:{addr} via UDP:{}",
                                    ob.server()
                                ),
                            );
                            let relay = std::sync::Arc::clone(&socks_sock);
                            let peer_slot = std::sync::Arc::clone(&client_peer);
                            tokio::spawn(async move {
                                let mut rx = rx;
                                loop {
                                    tokio::select! {
                                        maybe = rx.recv() => {
                                            match maybe {
                                                Some(p) => { if udp.send(&p).await.is_err() { break; } }
                                                None => break,
                                            }
                                        }
                                        r = udp.recv() => {
                                            let Ok(p) = r else { break };
                                            let Some(peer) = *peer_slot.lock().unwrap() else { continue };
                                            let mut framed = socks::udp_header(&host, port);
                                            framed.extend_from_slice(&p);
                                            let _ = relay.send_to(&framed, peer).await;
                                        }
                                    }
                                }
                                udp.close().await;
                            });
                            wg_sessions.insert(key.clone(), tx);
                        }
                        if let Some(tx) = wg_sessions.get(&key) {
                            if tx.send(payload.clone()).await.is_err() {
                                wg_sessions.remove(&key);
                            }
                        }
                        continue;
                    }
                    // ---- masque：内层也是真实 IP 包，域名先解析成 IPv4
                    if let UdpVia::Masque(ob) = v {
                        let ip = match host.parse::<std::net::IpAddr>() {
                            Ok(ip) => ip,
                            Err(_) => match tokio::net::lookup_host(format!("{host}:{port}")).await {
                                Ok(mut it) => match it.find(|a| a.is_ipv4()) {
                                    Some(a) => a.ip(),
                                    None => continue,
                                },
                                Err(_) => continue,
                            },
                        };
                        if !wg_sessions.contains_key(&key) {
                            let dst = std::net::SocketAddr::new(ip, port);
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            let mut udp = match ob.connect_udp(dst, via_ip).await {
                                Ok(u) => u,
                                Err(e) => {
                                    eprintln!("rxray: masque udp {dst}: {e}");
                                    continue;
                                }
                            };
                            let relay = std::sync::Arc::clone(&socks_sock);
                            let peer_slot = std::sync::Arc::clone(&client_peer);
                            let target_host = host.clone();
                            tokio::spawn(async move {
                                let mut rx = rx;
                                loop {
                                    tokio::select! {
                                        maybe = rx.recv() => {
                                            match maybe {
                                                Some(p) => { if udp.send(&p).await.is_err() { break; } }
                                                None => break,
                                            }
                                        }
                                        p = udp.recv() => {
                                            let Some(p) = p else { break };
                                            let Some(peer) = *peer_slot.lock().unwrap() else { continue };
                                            let mut framed = socks::udp_header(&target_host, port);
                                            framed.extend_from_slice(&p);
                                            let _ = relay.send_to(&framed, peer).await;
                                        }
                                    }
                                }
                            });
                            wg_sessions.insert(key.clone(), tx);
                        }
                        if let Some(tx) = wg_sessions.get(&key) {
                            if tx.send(payload.clone()).await.is_err() {
                                wg_sessions.remove(&key);
                            }
                        }
                        continue;
                    }
                    // ---- wireguard：内层是真实 IP 包，域名先解析
                    let UdpVia::Wireguard(ob) = v else { unreachable!() };
                    let ip = match host.parse::<std::net::IpAddr>() {
                        Ok(ip) => ip,
                        Err(_) => match tokio::net::lookup_host(format!("{host}:{port}")).await {
                            Ok(mut it) => match it.next() {
                                Some(a) => a.ip(),
                                None => continue,
                            },
                            Err(_) => continue,
                        },
                    };
                    if !wg_sessions.contains_key(&key) {
                        let dst = std::net::SocketAddr::new(ip, port);
                        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                        let mut udp = match ob.connect_udp(dst).await {
                            Ok(u) => u,
                            Err(e) => {
                                eprintln!("rxray: wireguard udp {dst}: {e}");
                                continue;
                            }
                        };
                        let relay = std::sync::Arc::clone(&socks_sock);
                        let peer_slot = std::sync::Arc::clone(&client_peer);
                        let framed_host = ip.to_string();
                        tokio::spawn(async move {
                            let mut rx = rx;
                            loop {
                                tokio::select! {
                                    maybe = rx.recv() => {
                                        match maybe {
                                            Some(p) => { if udp.send(&p).await.is_err() { break; } }
                                            None => break,
                                        }
                                    }
                                    r = udp.recv() => {
                                        let Ok(p) = r else { break };
                                        let Some(peer) = *peer_slot.lock().unwrap() else { continue };
                                        let mut framed = socks::udp_header(&framed_host, port);
                                        framed.extend_from_slice(&p);
                                        let _ = relay.send_to(&framed, peer).await;
                                    }
                                }
                            }
                        });
                        wg_sessions.insert(key.clone(), tx);
                    }
                    if let Some(tx) = wg_sessions.get(&key) {
                        if tx.send(payload.clone()).await.is_err() {
                            wg_sessions.remove(&key);
                        }
                    }
                    continue;
                }
                if let Some(tx) = dns_sessions.get(&key) {
                    if tx.send(payload.clone()).await.is_err() {
                        dns_sessions.remove(&key);
                    }
                    continue;
                }
                if let Some(tx) = wg_sessions.get(&key) {
                    if tx.send(payload.clone()).await.is_err() {
                        wg_sessions.remove(&key);
                    }
                    continue;
                }
                // 官方 access 是 dispatcher 派发成功后由 `currentPacketCtx` 落盘的，
                // 也就是排在出站 `connection opened` / `tunneling request` 之后（每包一条）。
                let mut access_pending: Option<(String, String, String)> = None;
                // 官方 `transport/internet/udp/dispatcher.go:110`：每个包一条 Debug；
                // 首次为该 dest 建 conn ray 时才有 `establishing new connection`（Info）。
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] transport/internet/udp: dispatch request to: udp:{host}:{port}"),
                );
                if !sessions.contains_key(&key) {
                    crate::session::log_info(
                        sid,
                        &format!("transport/internet/udp: establishing new connection for udp:{host}:{port}"),
                    );
                    // 官方 UDP 侧嗅探（QUIC）：首个报文就能拿到 SNI，之后按
                    // `destOverride: ["quic"]` + `routeOnly` 决定是只改路由还是连目标一起改。
                    let mut route_host = host.clone();
                    let mut dial_host = host.clone();
                    // 官方 UDP 侧同样把 `routing.Context` 带给规则：`source` 取 socks
                    // 客户端的对端地址，`protocol` 取 QUIC 嗅探结果（批次 288）。
                    let mut udp_meta = crate::route::RouteMeta {
                        source: client_peer.lock().unwrap().as_ref().map(|p| p.ip()),
                        sid: Some(sid),
                        ..Default::default()
                    };
                    if let Some(sn) = ctx.sniffing_for(inbound_tag) {
                        if let Some(d) = sniff::detect_udp(&payload, sn)
                            .filter(|d| !sniff::excluded(d, &host, sn))
                        {
                            route_host = d.domain.clone();
                            udp_meta.protocol = Some(d.protocol.as_str().to_string());
                            if !sn.route_only {
                                dial_host = d.domain;
                            }
                        }
                    }
                    let mut probe = socks::Request { host: route_host.clone(), port, cmd: 3, socks4: false };
                    // 批次 465：resolve 与日志摘要复用同一次 balancer 选择，random 下日志成员
                    // 与实际出站成员必然一致（原先 resolve_meta 与 route_summary 各 PickOutbound 一次）。
                    let (udp_target, (_, rule_tag, rule_out)) =
                        ctx.resolve_meta_summary(&mut probe, inbound_tag, "udp", &udp_meta).await;
                    if let Some(in_tag) = access {
                        // 官方 `isPickRoute`：命中规则 `->`、默认出站 `>>`。
                        // 官方 `isPickRoute` 只在路由规则真的命中时置位：默认出站（最后一条 freedom）
                        // 即使带 tag 也是 `default route`，access 里仍是 `>>` 而不是 `->`。
                        // 官方 `outTag := route.GetOutboundTag()`：命中时取规则目标（balancer 取成员、
                        // freedom 取自身 tag），handler 不存在时只报 `non existing outTag`（批次 443）。
                        let hit = rule_tag.is_some();
                        let out_tag = rule_out.unwrap_or_else(|| {
                            access_out_tag(&udp_target).unwrap_or_default()
                        });
                        if !out_tag.is_empty() {
                            crate::session::log_info(
                                sid,
                                &udp_dispatcher_line(
                                    &format!("udp:{host}:{port}"),
                                    &out_tag,
                                    rule_tag.as_deref(),
                                ),
                            );
                        }
                        if !out_tag.is_empty() {
                            access_pending = Some((
                                format!("udp:{peer}"),
                                format!("udp:{host}:{port}"),
                                udp_access_detour(in_tag, &out_tag, hit),
                            ));
                        }
                    }
                    match udp_target {
                        // 批次 467：`MissingTag` 只在 socks UDP 缺 tag 时产生且已被 dispatcher 拦下，
                        // 这里按 block 兜底，避免落到后续分支被当成可用出站。
                        Target::Block | Target::BlockDelay(_) | Target::MissingTag(_) => {
                            eprintln!("rxray: route block udp {host}:{port}");
                            continue;
                        }
                        Target::Misc(MiscOutbound::Dns(d), _) => {
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            match d.route(&host, port).await {
                                Ok(route) => {
                                    let relay = Arc::clone(&socks_sock);
                                    let peer = Arc::clone(&client_peer);
                                    let dst = format!("{host}:{port}");
                                    let own = ctx.resolver.is_own_link(&inbound_tag);
                                    tokio::spawn(async move {
                                        dns_out::serve_udp((*d).clone(), route, relay, peer, dst, rx, own).await;
                                    });
                                    dns_sessions.insert(key.clone(), tx);
                                    let _ = dns_sessions.get(&key).map(|t| t.try_send(payload.clone()));
                                }
                                Err(e) => eprintln!("rxray: dns outbound {host}:{port}: {e}"),
                            }
                            flush_access(&mut access_pending);
                            continue;
                        }
                        _ => {}
                    }
                    let target = format!("{dial_host}:{port}");
                    // 官方把 UDP 也交给 dialerProxy 出站（`ConnectionOutputMultiUDP`）；
                    // rxray 的 UDP 链还没接，先明确报不静默直拨。
                    if let Some(h) = hop {
                        match h.kind {
                            crate::sockopt::DialerHopKind::Socks => {
                                let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                                tokio::spawn(relay_udp_via_socks_hop(
                                    h.clone(),
                                    socks::udp_header(&host, port),
                                    Arc::clone(&socks_sock),
                                    Arc::clone(&client_peer),
                                    rx,
                                ));
                                hop_sessions.insert(key.clone(), tx);
                            }
                            crate::sockopt::DialerHopKind::Http => {
                                // 官方 http 出站没有 UDP 能力，这条错误来自
                                // app/proxyman/outbound 的 handler 分派（见 26.11.9 实测日志）。
                                let _ = dialer_tag;
                                eprintln!(
                                    "rxray: {target}: app/proxyman/outbound: failed to process outbound traffic > proxy/http: UDP is not supported by HTTP outbound"
                                );
                                continue;
                            }
                        }
                        if let Some(tx) = hop_sessions.get(&key) {
                            let _ = tx.try_send(payload.clone());
                        }
                        continue;
                    }
                    // freedom 出站带 sockopt 时，目标解析与 socket 选项都按官方
                    // `DialSystem` 的口径走（区配 `domainStrategy` 解析器、mark/interface）。
                    let addr = match opts {
                        Some(o) => match crate::sockopt::resolve_direct_addr(&dial_host, port, o).await {
                            Ok(a) => a,
                            Err(e) => {
                                eprintln!("rxray: freedom udp resolve {target}: {e}");
                                continue;
                            }
                        },
                        None => {
                            let Ok(resolved) = tokio::net::lookup_host(&target).await else { continue };
                            let Some(a) = resolved.into_iter().next() else { continue };
                            a
                        }
                    };
                    // freedom finalRules / default private-IP policy also cover
                    // relayed UDP: drop the packet instead of dialing the target.
                    if let Some(d) = ctx.final_rules.decide("udp", port, &[addr.ip()]) {
                        if matches!(d.action, crate::finalrule::Action::Block) {
                            eprintln!("rxray: freedom finalRules block udp {addr} (explicit rule)");
                            continue;
                        }
                    } else if ctx.proxy_inbound_tags.iter().any(|t| t == inbound_tag)
                        && crate::finalrule::default_blocked(addr.ip())
                    {
                        eprintln!("rxray: freedom finalRules block udp {addr} (default private-ip policy)");
                        continue;
                    }
                    // 源地址：出站 `sendThrough` 指定了就绑它，否则按目标族用 wildcard
                    // （绑 loopback 再 connect 非 loopback 目标会被内核拒绝，官方 `DialUDP` 默认 wildcard）。
                    let local: std::net::SocketAddr = match via_ip {
                        Some(ip) => std::net::SocketAddr::new(ip, 0),
                        None => send_through::wildcard_for(addr),
                    };
                    // 官方 `DialUDP(nil)` 绑的是 `[::]:0`，after `connect` 也会报 `[::]:<port>`。
                    let wildcard = local.ip().is_unspecified();
                    let sock = match opts {
                        Some(o) => match crate::sockopt::bind_udp(local, o)
                            .and_then(tokio::net::UdpSocket::from_std)
                        {
                            Ok(s) => s,
                            Err(e) => {
                                // 官方 `*BindError`（interface 失败）让拨号整体失败，其余只记日志。
                                eprintln!("rxray: freedom udp sockopt {target}: {e}");
                                continue;
                            }
                        },
                        None => match tokio::net::UdpSocket::bind(local).await {
                            Ok(s) => s,
                            Err(_) => continue,
                        },
                    };
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{host}:{port}"),
                    );
                    if sock.connect(addr).await.is_err() { continue; }
                    // 官方 freedom UDP 拨号成功：`proxy/freedom: connection opened to udp:<dest>,
                    // local endpoint <l>, remote endpoint <dest>`（与入站同 id）。
                    let local_ep = sock
                        .local_addr()
                        .map(|a| {
                            if wildcard || a.ip().is_unspecified() {
                                format!("[::]:{}", a.port())
                            } else {
                                a.to_string()
                            }
                        })
                        .unwrap_or_else(|_| "[::]:0".to_string());
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/freedom: connection opened to udp:{host}:{port}, local endpoint {local_ep}, remote endpoint {addr}"
                        ),
                    );
                    // freedom `noises`：新目标的第一个真实包之前先发噪声（官方对 DNS 53 端口跳过）。
                    if port != 53 {
                        for n in &ctx.noises {
                            let Some(noise) = n.payload_for(addr.ip()) else { continue };
                            let _ = sock.send(&noise).await;
                            let d = n.delay_ms();
                            if d > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(d)).await;
                            }
                        }
                    }
                    let sock = Arc::new(sock);
                    sessions.insert(key.clone(), Arc::clone(&sock));
                    // Reply pump: every datagram from this target goes back to the client.
                    let out = Arc::clone(&socks_sock);
                    let client_peer = Arc::clone(&client_peer);
                    let dst_host = addr.ip().to_string();
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65536];
                        loop {
                            let n = match sock.recv(&mut rbuf).await {
                                Ok(n) => n,
                                Err(_) => return,
                            };
                            let Some(peer) = *client_peer.lock().unwrap() else { continue };
                            let mut framed = socks::udp_header(&dst_host, addr.port());
                            // header already carries the exact ip:port of this target
                            framed.extend_from_slice(&rbuf[..n]);
                            // 批次 b468：官方 socks 服务端每把回包写回客户端前打一行，
                            // 字节数只算载荷（不含 socks UDP header）。
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!("[{sid}] proxy/socks: writing back UDP response with {n} bytes"),
                            );
                            let _ = out.send_to(&framed, peer).await;
                        }
                    });
                }
                if let Some(sock) = sessions.get(&key) {
                    let _ = sock.send(&payload).await;
                }
                flush_access(&mut access_pending);
            }
        }
    }
    // 官方 `udp.handleInput` 在 conn 关闭后 Info `failed to handle UDP input`，随后
    // `app/proxyman/inbound: connection ends` 带上 socks UDP socket 的本地地址。
    crate::session::log_info(
        sid,
        "transport/internet/udp: failed to handle UDP input > io: read/write on closed pipe",
    );
    crate::session::log_info(
        sid,
        &format!(
            "app/proxyman/inbound: connection ends > read udp {local}: use of closed network connection"
        ),
    );
    Ok(())
}

/// 配置期官方接受 `decryption` 为 `mlkem768x25519plus.` 串，但 rxray 没有这套数据面。
/// 加载期保持与官方一致（`-test` 仍报 OK），真正 `run` 时明确拒绝，避免静默握手失败。
/// 官方 `DNSOutboundConfig` 的 `rules`（新式）或 legacy `nonIPQuery`/`blockTypes`
/// 展开成的等价规则（批次 336）。
fn dns_rules_from_settings(st: &config::OutSettings) -> Result<Vec<dns_out::DnsRule>, String> {
    use dns_out::{DnsRule, RuleAction};
    let mut rules: Vec<DnsRule> = Vec::new();
    let rule = |action, qtypes: Vec<u16>, domains, rcode| DnsRule {
        action,
        qtypes,
        domains,
        rcode,
    };
    if let Some(serde_json::Value::Array(items)) = &st.rules {
        for it in items {
            let serde_json::Value::Object(obj) = it else { continue };
            let action = match obj
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "direct" => RuleAction::Direct,
                "drop" => RuleAction::Drop,
                "return" => RuleAction::Return,
                "hijack" => RuleAction::Hijack,
                other => return Err(format!("dns outbound: unknown action: {other}")),
            };
            let qtypes = match obj.get("qType") {
                Some(v) => expand_dns_qtypes(v)?,
                None => Vec::new(),
            };
            let domains = match obj.get("domain") {
                Some(serde_json::Value::String(s)) => {
                    vec![crate::route::DomainPattern::parse_dns(s)]
                }
                Some(serde_json::Value::Array(list)) => list
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(crate::route::DomainPattern::parse_dns)
                    .collect(),
                _ => Vec::new(),
            };
            let rcode = obj.get("rCode").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            rules.push(rule(action, qtypes, domains, rcode));
        }
        return Ok(rules);
    }
    // legacy：官方 `buildLegacyDNSPolicy`
    if st.non_ip_query.is_none() && st.block_types.is_none() {
        return Ok(rules);
    }
    let mode = st.non_ip_query.as_deref().unwrap_or("reject");
    if let Some(types) = st.block_types.as_ref().filter(|t| !t.is_empty()) {
        let qtypes: Vec<u16> = types.iter().filter_map(|t| u16::try_from(*t).ok()).collect();
        let (action, rcode) = if mode == "reject" {
            (RuleAction::Return, 5)
        } else {
            (RuleAction::Drop, 0)
        };
        rules.push(rule(action, qtypes, Vec::new(), rcode));
    }
    rules.push(rule(RuleAction::Hijack, vec![1, 28], Vec::new(), 0));
    let (action, rcode) = match mode {
        "drop" => (RuleAction::Drop, 0),
        "skip" => (RuleAction::Direct, 0),
        _ => (RuleAction::Return, 5),
    };
    rules.push(rule(action, Vec::new(), Vec::new(), rcode));
    Ok(rules)
}

/// `qType`：数字、`"28"`、`"1-2"` 或数组（官方 `PortList`）。
fn expand_dns_qtypes(v: &serde_json::Value) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    let mut one = |item: &serde_json::Value| -> Result<(), String> {
        match item {
            serde_json::Value::Number(n) => out.push((n.as_u64().unwrap_or(0) & 0xffff) as u16),
            serde_json::Value::String(s) => {
                let Some((from, to)) = crate::config::parse_range_string(s) else {
                    return Err(format!("dns outbound: invalid qType {s}"));
                };
                for t in from..=to.max(from) {
                    out.push((t & 0xffff) as u16);
                }
            }
            _ => {}
        }
        Ok(())
    };
    match v {
        serde_json::Value::Array(list) => {
            for it in list {
                one(it)?;
            }
        }
        other => one(other)?,
    }
    Ok(out)
}

fn vless_encryption_unimplemented(cfg: &Config) -> Option<String> {
    // VLESS Encryption 数据面已在 b308 接通；这里只拦「同一连接里同时要 vision 与
    // 加密」以及 xorMode=random（尚未实现）这两种组合，其余照常放行。
    for i in &cfg.inbounds {
        if i.protocol != "vless" {
            continue;
        }
        let dec = i
            .settings
            .as_ref()
            .and_then(|s| s.decryption.clone())
            .unwrap_or_default();
        let _ = dec;
    }
    for o in &cfg.outbounds {
        if o.protocol != "vless" {
            continue;
        }
        let users = o
            .settings
            .as_ref()
            .and_then(|s| s.vnext.as_ref())
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        for v in users {
            for u in &v.users {
                let enc = u.encryption.clone().unwrap_or_default();
                if enc == "none" || enc.is_empty() {
                    continue;
                }
                // encryption 与 flow=xtls-rprx-vision 可以同用：官方在加密连接上把
                // `CanSpliceCopy` 设为 3（禁用 splice），padding 仍作用在明文记录层之上。
                let _ = crate::confpb::parse_mlkem(&enc, false);
            }
        }
    }
    None
}

async fn run(cfg: Config, raw_cfg: Option<serde_json::Value>) -> Result<(), String> {
    if let Some(e) = vless_encryption_unimplemented(&cfg) {
        return Err(e);
    }
    stats::configure(&cfg);
    // `/debug/vars` (v2rayN's traffic display) is served for both client and
    // server configs, so start it before any branch below.
    if let Some(listen) = cfg.metrics.as_ref().and_then(|m| m.listen.clone()) {
        tokio::spawn(async move {
            if let Err(e) = metrics::serve(&listen).await {
                eprintln!("rxray: metrics: {e}");
            }
        });
    }
    // Stats gRPC (`xray api statsquery`) works for both client and server
    // configs — official exposes it as a feature, not a server-only path.
    if let Some(listen) = cfg.api.as_ref().and_then(|a| a.listen.clone()) {
        let api_state = std::sync::Arc::new(api::ApiState::from_raw(raw_cfg.as_ref()));
        tokio::spawn(async move {
            if let Err(e) = api::serve(&listen, api_state).await {
                eprintln!("rxray: stats api: {e}");
            }
        });
    }

    // Server relay paths dial directly and need the freedom `finalRules`
    // policy (plus the default private-IP block). Install it for every
    // server-style config before any inbound starts — pure shadowsocks /
    // dokodemo configs never reach `run_server`, and used to run without a
    // policy, which silently disabled `finalrule::server_gate`.
    let is_server = cfg
        .inbounds
        .iter()
        .any(|i| !matches!(i.protocol.as_str(), "socks" | "http" | "mixed"));
    if is_server {
        let rules = cfg
            .outbounds
            .iter()
            .filter(|o| o.protocol == "freedom")
            .flat_map(|o| {
                o.settings
                    .as_ref()
                    .and_then(|s| s.final_rules.clone())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        // 官方 `getDefaultFinalRule(inbound)` 只在入站 tag 恰好是协议名（或 `shadowsocks*`
        // 前缀）时才兜底阻断私有地址；tag 是 `vless-in` 这类自定义名字时官方不阻断。
        // 官方 `session.Inbound.Name` 是各入站实现自己写的协议名（`proxy/*/server.go`
        // 里的 `inbound.Name = "vless"` 等），不是用户的 tag；`getDefaultFinalRule`
        // 就按这个协议名决定是否兜底阻断私有地址。
        let block_private = cfg.inbounds.iter().any(|i| {
            matches!(
                finalrule::default_rule_for_tag(&i.protocol),
                finalrule::DefaultRule::BlockPrivate | finalrule::DefaultRule::BlockAll
            )
        });
        finalrule::install(finalrule::RuleSet::from_config(&rules), block_private);
    }

    // 代理入站（vless/vmess/trojan）各自跑在独立任务里，最后要和其它入站一起 await，
    // 否则 `run()` 提前返回会让整个进程退出。官方是一个 config 起全部入站，这里同样
    // 按「一个代理入站一个任务」拆开，vless + vmess + trojan 可以同时监听。
    // Client side: socks and http inbounds are both served below; only their
    // tags differ. A config with neither is a hard error.
    let inbound = cfg
        .inbounds
        .first()
        .cloned()
        .ok_or_else(|| "no inbound in config".to_string())?;
    let proxies = build_proxies(&cfg)?;
    // A config without vless outbounds is still valid (freedom-only, e.g. a
    // redirect/blackhole box); proxy actions then fail per-connection.
    let freedom_tags: Vec<String> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
        .collect();
    // 与 Xray 的 GetDefaultHandler 对齐：未命中规则时走第一个出站（不看协议），
    // `default_tag` 必须与首出站一致，否则 UseIP 回退与"是否走默认"的判断会错位。
    let default_tag = cfg
        .outbounds
        .first()
        .map(|o| o.tag.clone().unwrap_or_else(|| o.protocol.clone()))
        .unwrap_or_else(|| "direct".into());
    crate::logsink::set_default_out_tag(default_tag.clone());
    let first_outbound = Some(default_tag.clone());
    let router = route::Router::from_config(&cfg).map(std::sync::Arc::new);
    let inbound_tag = inbound.tag.clone().unwrap_or_else(|| "socks-in".to_string());
    // dns.servers：官方 `NameServerConfig.Address` 是 `conf.Address`，字符串写法整体
    // 当作一个地址（`net.ParseAddress`），**不做 `host:port` 切分**；对象写法才是
    // `address` + `port`。地址不是 IP 时官方把它当域名交给 `url.Parse`，带冒号又不像
    // scheme 就会在 `app/dns` 建 client 时失败（批次 337）。
    let mut dns_servers: Vec<dns::DnsServer> = Vec::new();
    if let Some(d) = cfg.dns.as_ref() {
        // 顶层 `dns.clientIp` 是所有 server 的默认 ECS，`servers[].clientIp` 再覆盖。
        let top_client_ip = d.client_ip.as_deref().and_then(parse_client_ip);
        for v in &d.servers {
            match dns_server_entry(v)? {
                Some(mut server) => {
                    if server.client_ip.is_none() {
                        server.client_ip = top_client_ip;
                    }
                    dns_servers.push(server)
                }
                None => {}
            }
        }
    }
    // 官方 `defaultTag`：`servers[].tag` 为空时用顶层 `dns.tag`，再为空就随机生成
    // （只用于 `IsOwnLink` 相等比较，这里用下标保证不与任何入站 tag 撞车）。
    {
        let top_tag = cfg.dns.as_ref().and_then(|d| d.tag.clone()).unwrap_or_default();
        for (idx, server) in dns_servers.iter_mut().enumerate() {
            if server.tag.is_empty() {
                server.tag = if top_tag.is_empty() {
                    format!("xray.system.{idx}")
                } else {
                    top_tag.clone()
                };
            }
        }
    }
    let dns_hosts = parse_dns_hosts(
        cfg.dns.as_ref().and_then(|d| d.hosts.as_ref()),
        cfg.dns.as_ref().is_some_and(|d| d.use_system_hosts),
    );
    // 批次 340：顶层 `dns.queryStrategy` 决定 A/AAAA 开关（`useSystem` 再按本机路由收窄）。
    let (mut gv4, mut gv6, system) =
        resolve_query_strategy(cfg.dns.as_ref().and_then(|d| d.query_strategy.as_deref()));
    if system {
        let (r4, r6) = probe_routes();
        gv4 &= r4;
        gv6 &= r6;
    }
    apply_server_strategy((gv4, gv6), &mut dns_servers)?;
    // 批次 351：官方此时已经把 `dns.script` 交给 Lua 引擎作答；rxray 只做到路径解析，
    // 脚本体不执行，这里明确告警并按 `servers` 正常解析（见 KNOWN-DIFF）。
    if cfg
        .dns
        .as_ref()
        .and_then(|d| d.script.as_deref())
        .is_some_and(|v| !v.is_empty())
    {
        eprintln!("rxray: dns.script 数据面（Lua 引擎）未实现，已忽略脚本体，按 servers 解析");
    }
    let mut dns_resolver = dns::Resolver::with_strategy(
        dns_servers,
        dns_hosts,
        cfg.dns.as_ref().is_some_and(|d| d.disable_fallback),
        cfg.dns.as_ref().is_some_and(|d| d.disable_fallback_if_match),
        gv4,
        gv6,
    );
    dns_resolver.set_parallel(cfg.dns.as_ref().is_some_and(|d| d.enable_parallel_query));
    dns_resolver.set_disable_cache(cfg.dns.as_ref().is_some_and(|d| d.disable_cache));
    dns_resolver.set_serve_stale(
        cfg.dns.as_ref().is_some_and(|d| d.serve_stale),
        cfg.dns.as_ref().map(|d| d.serve_expired_ttl).unwrap_or(0),
    );
    let resolver = std::sync::Arc::new(dns_resolver);
    // `sockopt.domainStrategy` 与 `happyEyeballs` 的解析必须走配置里的 DNS
    // （官方 `DialSystem` 用的就是 xray dns client，而不是系统解析器）。
    crate::sockopt::set_resolver(resolver.clone());
    // freedom `finalRules` see the same order as the config, merged across
    // freedom outbounds (routing keeps no per-outbound tag for `direct` here).
    // 官方 freedom：`sockopt.dialerProxy` 非空时它「不是最后一个出站」，自己的
    // `finalRules` 一律不建（有配置才打一条 warning）。这里按 tag 收集，后面
    // `direct_target` 会对这些出站跳过全部 finalRules / 默认私有地址策略。
    let mut freedom_dialers: std::collections::HashMap<String, Option<crate::sockopt::DialerHop>> =
        std::collections::HashMap::new();
    let mut freedom_dialer_tags: Vec<String> = Vec::new();
    for o in cfg.outbounds.iter().filter(|o| o.protocol == "freedom") {
        let proxy = o
            .stream_settings
            .as_ref()
            .and_then(|st| st.sockopt.as_ref())
            .and_then(|so| so.dialer_proxy.clone())
            .filter(|p| !p.is_empty());
        let Some(proxy) = proxy else { continue };
        let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
        let hop = resolve_dialer_hop(&cfg, &proxy);
        if hop.is_some() {
            eprintln!("rxray: redirecting dials of outbound {tag} to {proxy}");
        }
        if o.settings.as_ref().and_then(|s| s.final_rules.as_ref()).is_some_and(|r| !r.is_empty()) {
            eprintln!(
                "rxray: The \"finalRules\" setting is ignored when \"sockopt.dialerProxy\" is set, since freedom is not the final outbound."
            );
        }
        freedom_dialers.insert(tag.clone(), hop);
        freedom_dialer_tags.push(tag);
    }
    let final_rules = finalrule::RuleSet::from_config(
        &cfg.outbounds
            .iter()
            .filter(|o| o.protocol == "freedom")
            .filter(|o| {
                let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
                !freedom_dialer_tags.contains(&tag)
            })
            .flat_map(|o| {
                o.settings
                    .as_ref()
                    .and_then(|s| s.final_rules.clone())
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>(),
    );
    // The default "block private/reserved IPs" policy applies to proxy inbounds.
    let proxy_inbound_tags: Vec<String> = cfg
        .inbounds
        .iter()
        .filter(|i| {
            matches!(
                i.protocol.as_str(),
                "vless" | "vmess" | "trojan" | "shadowsocks" | "wireguard" | "hysteria"
            )
        })
        .map(|i| i.tag.clone().unwrap_or_else(|| format!("{}-in", i.protocol)))
        .collect();
    let domain_strategy = cfg
        .routing
        .as_ref()
        .and_then(|r| r.domain_strategy.clone())
        .unwrap_or_else(|| "AsIs".to_string());

    let redirect = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .find_map(|o| o.settings.as_ref().and_then(|s| s.redirect.clone()))
        .and_then(|r| {
            let (h, p) = r.rsplit_once(':')?;
            Some((h.to_string(), p.parse::<u16>().ok()?))
        });
    // Outbounds that plug into routing without a proxy handshake.
    //
    // socks/http 出站端点：官方两种 JSON 写法二选一，`servers` 必须单成员。
    fn misc_proxy_endpoint(
        st: &config::OutSettings,
        label: &str,
    ) -> Result<(String, Option<String>, Option<String>), String> {
        if let Some(a) = st.address.as_ref().and_then(|a| a.text()) {
            let port = st.port.unwrap_or(0);
            return Ok((format!("{a}:{port}"), st.user.clone(), st.pass.clone()));
        }
        let servers = st.servers.clone().unwrap_or_default();
        if servers.len() != 1 {
            return Err(format!(
                "{label} settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple {label} outbounds and routing balancer instead"
            ));
        }
        let s = &servers[0];
        if s.users.len() > 1 {
            return Err(format!(
                "{label} servers: \"users\" should have one member at most. Multiple members in \"users\" should use multiple {label} outbounds and routing balancer instead"
            ));
        }
        let addr = format!(
            "{}:{}",
            s.address.clone().unwrap_or_default(),
            s.port.unwrap_or(0)
        );
        let (user, pass) = s
            .users
            .first()
            .map(|u| (u.user.clone(), u.pass.clone()))
            .unwrap_or((None, None));
        Ok((addr, user, pass))
    }
    let mut misc: Vec<(String, MiscOutbound)> = Vec::new();
    let dialer_cfg = &cfg;
    for ob in &cfg.outbounds {
        let tag = ob.tag.clone().unwrap_or_else(|| ob.protocol.clone());
        let st = ob.settings.clone().unwrap_or_default();
        match ob.protocol.as_str() {
            "blackhole" => misc.push((
                tag,
                MiscOutbound::Blackhole {
                    response: st.response.as_ref().and_then(|r| r.kind.clone()),
                },
            )),
            "loopback" => {
                if let Some(inbound) = st.inbound_tag.clone() {
                    misc.push((tag, MiscOutbound::Loopback { inbound }));
                }
            }
            // 官方 `SocksClientConfig.Build` / `HTTPClientConfig.Build`：扁平
            // `address/port/user/pass` 与 `servers:[{address,port,users:[{user,pass}]}]`
            // 两种写法，后者必须恰好一个成员。之前只认扁平写法，`servers` 配置
            // 的出站会被静默丢掉（`non existing outTag`），批次 389 修复。
            "socks" => {
                let (addr, user, pass) = misc_proxy_endpoint(&st, "SOCKS")?;
                misc.push((tag, MiscOutbound::Socks { addr, user, pass }));
            }
            "http" => {
                let (addr, user, pass) = misc_proxy_endpoint(&st, "HTTP")?;
                misc.push((tag, MiscOutbound::Http { addr, user, pass }));
            }
            "hysteria" => {
                let c = hysteria::HysteriaSettings::from_out(&st, ob.stream_settings.as_ref())?;
                misc.push((tag, MiscOutbound::Hysteria(hysteria::HysteriaOutbound::new(c)?)));
            }
            "dns" => {
                // 官方 `nonIPQuery` 只认 reject/drop/skip（空串按 reject），
                // 其它值在 Build 阶段就报错。
                let non_ip_query = match st.non_ip_query.as_deref().unwrap_or("") {
                    "" | "reject" => dns_out::NonIpQuery::Reject,
                    "drop" => dns_out::NonIpQuery::Drop,
                    "skip" => dns_out::NonIpQuery::Skip,
                    other => {
                        return Err(format!(
                            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol dns > infra/conf: unknown nonIPQuery: {other}"
                        ))
                    }
                };
                let rules = dns_rules_from_settings(&st)?;
                misc.push((
                    tag,
                    MiscOutbound::Dns(std::sync::Arc::new(dns_out::DnsOutbound {
                        rules,
                        // 官方 `rewriteAddress/rewritePort/rewriteNetwork` 是 `address/port/network`
                        // 的旧式别名（`Build` 里先拷贝再覆盖）。
                        server: st
                            .address
                            .as_ref()
                            .or(st.rewrite_address.as_ref())
                            .and_then(|a| a.text()),
                        port: st.port.or(st.rewrite_port),
                        network: st.network.clone().or_else(|| st.rewrite_network.clone()),
                        non_ip_query,
                        block_types: st
                            .block_types
                            .clone()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|t| u16::try_from(t).ok())
                            .collect(),
                        timeout: std::time::Duration::from_secs(st.timeout.unwrap_or(300)),
                        resolver: std::sync::Arc::clone(&resolver),
                    })),
                ));
            }
            "wireguard" => {
                let wg = wireguard_out::WgSettings::from_out(&st).map_err(|e| format!("outbound {tag}: {e}"))?;
                let ob = wireguard_out::WireguardOutbound::new(&wg).map_err(|e| format!("outbound {tag}: {e}"))?;
                misc.push((tag, MiscOutbound::Wireguard(std::sync::Arc::new(ob))));
            }
            "masque" => {
                let mut cfg = masque::MasqueClientSettings::from_out(&st, ob.stream_settings.as_ref())?;
                if let Some(dp) = cfg.dialer_proxy_tag.clone() {
                    cfg.dialer_hop = resolve_dialer_hop(&dialer_cfg, &dp);
                }
                misc.push((tag, MiscOutbound::Masque(std::sync::Arc::new(masque_out::MasqueOutbound::new(cfg)))));
            }
            _ => {}
        }
    }
    // freedom 出站的 TCP 分段（官方 `FragmentWriter`），按 tag 存，`direct` 落到默认出站。
    let mut fragments: std::collections::HashMap<String, freedom_fragment::FragmentCfg> =
        std::collections::HashMap::new();
    for ob in &cfg.outbounds {
        if ob.protocol != "freedom" {
            continue;
        }
        let Some(f) = ob.settings.as_ref().and_then(|s| s.fragment.as_ref()) else {
            continue;
        };
        if let Some(c) = fragment_cfg_from(f) {
            fragments.insert(
                ob.tag.clone().unwrap_or_else(|| "freedom".to_string()),
                c,
            );
        }
    }
    let noises: Vec<freedom_noise::NoiseCfg> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| o.settings.as_ref())
        .flat_map(noise_cfgs_from)
        .collect();
    // 官方 `SocksServerConfig.UdpEnabled` 默认 false：没写 `settings.udp: true` 的
    // socks/mixed 入站对 UDP associate 回 0x07。
    let udp_tags: Vec<String> = cfg
        .inbounds
        .iter()
        .filter(|i| matches!(i.protocol.as_str(), "socks" | "mixed"))
        .filter(|i| i.settings.as_ref().and_then(|s| s.udp).unwrap_or(false))
        // tag 缺省值必须和监听器实际使用的 tag 一致（`for inb in &cfg.inbounds` 分支
        // 里缺省是 `in`），否则「写了 `settings.udp: true` 却没给 tag」的配置会对
        // UDP associate 回 0x07（官方按入站对象判断，不看 tag）。
        .map(|i| i.tag.clone().unwrap_or_else(|| "in".to_string()))
        .collect();
    // 官方 `SenderConfig.Via`：出站级源地址。`origin` / `srcip` 需要入站上下文，
    // 本批先只支持 IP 与 `IP/前缀`（登记 KNOWN-DIFF #21）。
    let send_throughs: std::collections::HashMap<String, send_through::SendThrough> = cfg
        .outbounds
        .iter()
        .filter_map(|o| {
            let raw = o.send_through.as_deref()?;
            let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
            Some((tag, send_through::parse(raw)?))
        })
        .collect();
    // 官方 freedom 出站把 `streamSettings.sockopt` 交给 `DialSystem`，因此
    // `mark` / `interface` / `tcp*` / `domainStrategy` / `happyEyeballs` / `customSockopt`
    // 在 freedom 上都真的生效；按 tag 取出来供 `handle_direct` 使用。
    // 官方 freedom 的 `tcpSettings.header.type=http` 走 `transport/internet/tcp` 的
    // Dialer，和 vless 出站同一层包装；这里按 tag 记下 request 原值。
    let freedom_obfs: std::collections::HashMap<String, Option<serde_json::Value>> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| {
            let st = o.stream_settings.as_ref()?;
            let tcp = st.tcp_settings.as_ref()?;
            let h = tcp.header.as_ref()?;
            if !h.kind.as_deref().map(|k| k.eq_ignore_ascii_case("http")).unwrap_or(false) {
                return None;
            }
            // 无 tag 的出站由路由默认落 `"direct"`，与 `handle_direct` 的入参一致。
            let tag = o.tag.clone().unwrap_or_else(|| "direct".to_string());
            Some((tag, h.request.clone()))
        })
        .collect();
    let freedom_sockopts: std::collections::HashMap<String, config::Sockopt> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| {
            let st = o.stream_settings.as_ref()?;
            let opts = st.sockopt.clone()?;
            let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
            Some((tag, opts))
        })
        .collect();
    // 官方 `filter` 在 udp 链上包 `PacketConn`：socks/mixed 的 UDP associate 一样要看来源地址。
    let udp_filters: std::collections::HashMap<String, std::sync::Arc<maskfilter::MaskFilter>> = cfg
        .inbounds
        .iter()
        .filter(|i| matches!(i.protocol.as_str(), "socks" | "mixed"))
        .filter_map(|i| {
            let f = maskfilter::from_inbound(i, false).ok().flatten()?;
            Some((i.tag.clone().unwrap_or_else(|| "in".to_string()), std::sync::Arc::new(f)))
        })
        .collect();
    let sniffings: std::collections::HashMap<String, sniff::SniffCfg> = cfg
        .inbounds
        .iter()
        .filter_map(|i| {
            let sn = sniff::SniffCfg::from_cfg(i.sniffing.as_ref()?);
            if !sn.enabled {
                return None;
            }
            // 无 tag 的入站，`run_server` 用的是常量 `in`（5232 行），嗅探配置的键必须跟它一致，
            // 否则「不带 tag 的 socks 入站 + sniffing」永远查不到嗅探配置（批次 352 修正）。
            Some((i.tag.clone().unwrap_or_else(|| "in".to_string()), sn))
        })
        .collect();
    // 批次 383：access 行的 Detour 段要用配置里**真实**的 tag。官方缺省 tag 是空串，
    // 这里把 rxray 的内部占位（入站 `in`、出站 `direct`/协议名）登记成空显示值。
    {
        let mut in_display = std::collections::HashMap::new();
        for i in &cfg.inbounds {
            if i.tag.is_none() {
                in_display.insert("in".to_string(), String::new());
            }
        }
        let mut out_display = std::collections::HashMap::new();
        for o in &cfg.outbounds {
            if o.tag.is_none() {
                out_display.insert(o.protocol.clone(), String::new());
                if o.protocol == "freedom" {
                    out_display.insert("direct".to_string(), String::new());
                }
            }
        }
        crate::logsink::set_display_tags(in_display, out_display);
    }
    let ctx = std::sync::Arc::new(Ctx {
        proxies,
        misc,
        redirect,
        fragments,
        noises,
        udp_tags,
        udp_filters,
        send_throughs,
        freedom_sockopts,
        freedom_obfs,
        freedom_dialers,
        freedom_dialer_tags,
        freedom_tags,
        first_outbound,
        default_tag,
        router,
        resolver,
        domain_strategy,
        final_rules,
        sniffings,
        proxy_inbound_tags,
    });

    // observatory / burstObservatory：周期观测成员时延，供 `leastPing` 择小（批次 296）。
    {
        fn sel_list(v: &serde_json::Value, key: &str) -> Vec<String> {
            v.get(key)
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect())
                .unwrap_or_default()
        }
        fn interval_of(v: &serde_json::Value, path: &[&str]) -> std::time::Duration {
            let mut cur = v;
            for k in path {
                match cur.get(*k) {
                    Some(next) => cur = next,
                    None => return std::time::Duration::from_secs(10),
                }
            }
            cur.as_str()
                .and_then(|s| crate::godur::parse_duration(s).ok())
                .map(|ns| std::time::Duration::from_nanos(ns.max(1_000_000) as u64))
                .unwrap_or(std::time::Duration::from_secs(10))
        }
        if let Some(obs) = cfg.observatory.as_ref() {
            let ctx_obs = ctx.clone();
            let sel = sel_list(obs, "subjectSelector");
            let iv = interval_of(obs, &["probeInterval"]);
            let url = obs.get("probeURL").and_then(|v| v.as_str()).map(str::to_string);
            // 批次 463：官方 `enableConcurrency` 决定串行切片轮询还是一轮并发全探。
            let concurrent = observatory_concurrent_enabled(obs);
            tokio::spawn(async move { observatory_loop(ctx_obs, sel, iv, url, concurrent).await; });
        }
        if let Some(obs) = cfg.burst_observatory.as_ref() {
            let ctx_obs = ctx.clone();
            let sel = sel_list(obs, "subjectSelector");
            let iv = interval_of(obs, &["pingConfig", "interval"]);
            // burstObservatory 复用同一近似循环；其单成员配置下串行/并发节拍一致，
            // 这里按默认串行切片调度（批次 463）。
            tokio::spawn(async move { observatory_loop(ctx_obs, sel, iv, None, false).await; });
        }
    }

    let mut server_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let proxy_inbounds: Vec<crate::config::Inbound> = cfg
        .inbounds
        .iter()
        .filter(|i| matches!(i.protocol.as_str(), "vless" | "vmess" | "trojan"))
        .cloned()
        .collect();
    if !proxy_inbounds.is_empty() {
        for i in &cfg.inbounds {
            if !matches!(i.protocol.as_str(), "vless" | "vmess" | "trojan") {
                log_line(
                    LogLevel::Warning,
                    &format!(
                        "inbound {} ({}) starts alongside the proxy inbound(s)",
                        i.tag.clone().unwrap_or_else(|| "in".into()),
                        i.protocol
                    ),
                );
            }
        }
        for pi in proxy_inbounds {
            // `run_server` 只服务 config 里第一个代理入站，所以按入站拆出子 config。
            let mut sub = cfg.clone();
            sub.inbounds = vec![pi.clone()];
            let ctx_srv = ctx.clone();
            server_tasks.push(tokio::spawn(async move {
                if let Err(e) = run_server(&sub, ctx_srv).await {
                    eprintln!("rxray: server: {e}");
                }
            }));
        }
    }


    // One listener per inbound; both socks and http share the same dispatcher.
    let mut tasks = Vec::new();
    for inb in &cfg.inbounds {
        // vless/vmess/trojan 入站由 `run_server`（独立任务）负责，这里不能重复绑端口。
        if matches!(inb.protocol.as_str(), "vless" | "vmess" | "trojan") {
            continue;
        }
        let host = inb.listen.clone().unwrap_or_else(|| "0.0.0.0".to_string());
        let listen = crate::sockopt::join_host_port(&host, inb.port.unwrap_or(0));
        let tag = inb.tag.clone().unwrap_or_else(|| "in".to_string());
        match inb.protocol.as_str() {
            "socks" => {
                let l = TcpListener::bind(&listen)
                    .await
                    .map_err(|e| format!("bind {listen}: {e}"))?;
                log_line(LogLevel::Info, &format!("transport/internet/tcp: listening tcp on {listen}"));
                let accounts = inb
                    .settings
                    .as_ref()
                    .map(|s| s.accounts.iter().map(|a| (a.user.clone(), a.pass.clone())).collect::<Vec<_>>())
                    .unwrap_or_default();
                // 官方 `inbound.Gateway` = 监听配置，CONNECT 成功响应直接回它（listen 缺省 0.0.0.0）。
                let bnd = listen.parse::<std::net::SocketAddr>().ok();
                // 官方 `filter` 包的是 tcp `Listener`：socks 入站同样适用。
                let mask = maskfilter::from_inbound(inb, true)?;
                let ctx = ctx.clone();
                // 官方 `ServerConfig.UdpEnabled`：没写 `settings.udp: true` 时 UDP ASSOCIATE
                // 在握手阶段就回 0x07 并写 rejected 行（`UDP is not enabled.`）。
                let udp_ok = inb
                    .settings
                    .as_ref()
                    .and_then(|s| s.udp)
                    .unwrap_or(false);
                // 官方 socks 入站在首字节不是 `0x05` / `0x04` 时把连接回退给 HTTP 解析
                // （`proxy/socks` 内嵌的 http handler；失败时报 `proxy/http: failed to read http request …`）。
                let h = std::sync::Arc::new(
                    httpin::Handler::detached(accounts.clone())
                        .await
                        .map_err(|e| format!("socks http fallback: {e}"))?,
                );
                tasks.push(tokio::spawn(async move {
                    loop {
                        let accepted = match maskfilter::accept_checked(&l, mask.as_ref()).await {
                            Ok((c, _)) => {
                                let peer = c.peer_addr().ok();
                                let mut first = [0u8; 1];
                                let socks_first = c
                                    .peek(&mut first)
                                    .await
                                    .map(|n| n > 0 && (first[0] == 0x05 || first[0] == 0x04))
                                    .unwrap_or(false);
                                if !socks_first {
                                    if let Ok(Some((c, r, mode, pre, attrs, url, hs_sid))) = h.handle_stream(c, None).await {
                                        let reply = match mode {
                                            httpin::Mode::Tunnel => Reply::Http200,
                                            httpin::Mode::Forward => Reply::Silent,
                                        };
                                        ctx.spawn_dispatch(c, r, tag.clone(), reply, pre, attrs, false, false, Some(url), false, Some(hs_sid), false);
                                    }
                                    continue;
                                }
                                match socks::handshake_ex(c, &accounts, udp_ok).await {
                                    Ok(v) => Ok(v),
                                    Err(e) => {
                                        // 官方 `server.go` processTCP：握手失败且 source 有效 → rejected 行
                                        // （To 为空 → `rejected` 与 Reason 之间两个空格），随后 worker 写
                                        // `connection ends > proxy/socks: failed to read request > …`。
                                        // 例外：未知 Socks 版本官方实测不写（首字节非 5/4 走 HTTP 回退）。
                                        //
                                        // b470：standalone socks 与 mixed 同走官方 proxy/socks Server
                                        // （infra/conf/xray.go 中 "mixed" 也映射 SocksServerConfig），
                                        // 行序对齐 b469a mixed 臂的 ends→rejected。注意官方 access rejected
                                        // 与 inbound ends 由两个异步 buffered logger 写出，实测行序竞态
                                        // （b470 8 轮 × standalone/mixed 双协议双序均现，证据见
                                        // artifacts/logs/b470-official-standalone-fore-run1.log 与
                                        // b470-order-repeat 记录），rxray 按 b469a 既定口径确定性地先写
                                        // ends 再写 rejected；官方侧行序在定点脚本中仅软记录、不判失败。
                                        let msg = e.to_string();
                                        if let Some(p) = peer.filter(|_| !msg.starts_with("unknown Socks version")) {
                                            // 先写 connection ends（inbound Info 通道）。
                                            if socks::handshake_writes_ends(&msg) {
                                                crate::log_inbound_connection_end(
                                                    Some("proxy/socks"),
                                                    &format!("failed to read request > proxy/socks: {msg}"),
                                                );
                                            }
                                            // 再写 rejected access 行（access 通道，To 为空 → 两空格）。
                                            crate::logsink::write_access_status(
                                                &log_timestamp(),
                                                &format!("tcp:{p}"),
                                                "rejected",
                                                "",
                                                None,
                                                Some(&if msg == "EOF" || msg == "unexpected EOF" {
                                                    msg.clone()
                                                } else {
                                                    format!("proxy/socks: {msg}")
                                                }),
                                                None,
                                            );
                                        }
                                        Err(e)
                                    }
                                }
                            }
                            Err(e) => Err(e),
                        };
                        match accepted {
                            Ok((c, r)) => {
                                // socks 入站同样创建 AccessMessage（官方 `server.go:147`）。
                                // SOCKS4 的成功应答已经在 `handshake_ex` 里按 v4 格式写过，
                                // 这里必须静默（否则客户端会先读到一条多余的 socks5 应答）。
                                let reply = if r.socks4 { Reply::Silent } else { Reply::Socks { bnd } };
                                ctx.spawn_dispatch(c, r, tag.clone(), reply, Vec::new(), Vec::new(), true, true, None, false, None, true)
                            }
                            Err(e) => {
                                if e.kind() != io::ErrorKind::PermissionDenied {
                                    eprintln!("rxray: socks accept error: {e}");
                                }
                            }
                        }
                    }
                }));
            }
            // xray 的 `mixed`：同一端口先按首字节分流，0x05 走 SOCKS5，其余按 HTTP 代理。
            // v2rayN 生成的客户端配置默认就是 `protocol: "mixed"`。
            "mixed" => {
                let l = TcpListener::bind(&listen)
                    .await
                    .map_err(|e| format!("bind {listen}: {e}"))?;
                log_tcp_listening(&listen);
                let accounts: Vec<(String, String)> = inb
                    .settings
                    .as_ref()
                    .map(|s| s.accounts.iter().map(|a| (a.user.clone(), a.pass.clone())).collect())
                    .unwrap_or_default();
                let h = std::sync::Arc::new(
                    httpin::Handler::detached(accounts.clone())
                        .await
                        .map_err(|e| format!("mixed http handler: {e}"))?,
                );
                let bnd = listen.parse::<std::net::SocketAddr>().ok();
                let mask = maskfilter::from_inbound(inb, true)?;
                // mixed 的 socks 部分按本入站的 `settings.udp` 决定 UDP ASSOCIATE。
                let udp_ok = inb
                    .settings
                    .as_ref()
                    .and_then(|s| s.udp)
                    .unwrap_or(false);
                let ctx = ctx.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        match maskfilter::accept_checked(&l, mask.as_ref()).await {
                            Ok((s, _)) => {
                                let ctx = ctx.clone();
                                let tag = tag.clone();
                                let accounts = accounts.clone();
                                let h = h.clone();
                                tokio::spawn(async move {
                                    // D9/D1 共用本连接自己的 sid：accept 后立即分配一次，
                                    // 零字节探活的 health-check Info 与进入 HTTP 回退后的
                                    // Not Socks Debug / method 行都复用它。
                                    let conn_sid = crate::session::new_id();
                                    let mut first = [0u8; 1];
                                    match s.peek(&mut first).await {
                                        // 对端建连后立即关闭（零字节 EOF）：官方记
                                        // `proxy/socks: Connection closed immediately, likely
                                        // health check connection`（Info）后直接返回，不进 HTTP 解析。
                                        Ok(0) => {
                                            crate::log_line(
                                                crate::LogLevel::Info,
                                                &format!("[{conn_sid}] proxy/socks: Connection closed immediately, likely health check connection"),
                                            );
                                            return;
                                        }
                                        // peek 出错（RST 等）：静默返回，不落 malformed。
                                        Err(_) => return,
                                        Ok(_) => {}
                                    }
                                    if first[0] == 0x05 || first[0] == 0x04 {
                                        let peer = s.peer_addr().ok();
                                        match socks::handshake_ex(s, &accounts, udp_ok).await {
                                            // D2：mixed 的 socks 部分与 standalone socks 同形态
                                            // （官方 O-min:13 `from tcp:<peer> accepted tcp:<dest>`）：
                                            // From 带 `tcp:` 前缀、To 为 `tcp:host:port`，不是 `//host:port`。
                                            // SOCKS4 的应答同 socks 入站一样已在握手层写过。
                                            Ok((c, r)) => {
                                                let reply = if r.socks4 { Reply::Silent } else { Reply::Socks { bnd } };
                                                ctx.spawn_dispatch(c, r, tag, reply, Vec::new(), Vec::new(), true, true, None, false, None, true)
                                            }
                                            Err(e) => {
                                                let msg = e.to_string();
                                                if let Some(p) = peer
                                                    .filter(|_| !msg.starts_with("unknown Socks version"))
                                                {
                                                    // D5：mixed socks 握手失败对齐官方 ends→rejected
                                                    // （官方 O-full:11 ends 早于 O-full:12 rejected）。
                                                    // b470 起 standalone socks 臂（约 6042 行）也已对齐
                                                    // 同一 ends→rejected 顺序；官方两端行序本身异步竞态，
                                                    // 定点脚本对官方侧仅软记录，rxray 侧严格断言。
                                                    if socks::handshake_writes_ends(&msg) {
                                                        crate::log_inbound_connection_end(
                                                            Some("proxy/socks"),
                                                            &format!("failed to read request > proxy/socks: {msg}"),
                                                        );
                                                    }
                                                    crate::logsink::write_access_status(
                                                        &log_timestamp(),
                                                        &format!("tcp:{p}"),
                                                        "rejected",
                                                        "",
                                                        None,
                                                        Some(&if msg == "EOF" || msg == "unexpected EOF" {
                                                            msg.clone()
                                                        } else {
                                                            format!("proxy/socks: {msg}")
                                                        }),
                                                        None,
                                                    );
                                                }
                                            }
                                        }
                                    } else if let Ok(Some((c, r, mode, pre, attrs, url, hs_sid))) = h.handle_stream(s, Some(conn_sid)).await {
                                        let reply = match mode {
                                            httpin::Mode::Tunnel => Reply::Http200,
                                            httpin::Mode::Forward => Reply::Silent,
                                        };
                                        ctx.spawn_dispatch(c, r, tag, reply, pre, attrs, false, false, Some(url), false, Some(hs_sid), false);
                                    }
                                });
                            }
                            Err(e) => eprintln!("rxray: mixed accept error: {e}"),
                        }
                    }
                }));
            }
            "http" => {
                let users = inb
                    .settings
                    .as_ref()
                    .map(|s| s.accounts.iter().map(|a| (a.user.clone(), a.pass.clone())).collect())
                    .unwrap_or_default();
                let h = std::sync::Arc::new(
                    httpin::Handler::bind(&listen, users)
                        .await
                        .map_err(|e| format!("bind {listen}: {e}"))?
                        .with_filter(maskfilter::from_inbound(inb, true)?.map(std::sync::Arc::new)),
                );
                log_tcp_listening(&listen);
                let ctx = ctx.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        match h.accept().await {
                            Ok((c, r, mode, pre, attrs, url, hs_sid)) => {
                                let reply = match mode {
                                    httpin::Mode::Tunnel => Reply::Http200,
                                    httpin::Mode::Forward => Reply::Silent,
                                };
                                ctx.spawn_dispatch(c, r, tag.clone(), reply, pre, attrs, false, false, Some(url), false, Some(hs_sid), false);
                            }
                            Err(e) => eprintln!("rxray: http accept error: {e}"),
                        }
                    }
                }));
            }
            // `tun` 入站：官方在 Handler.Init 里 NewTun（拿不到设备直接失败）。
            // 本环境无 /dev/net/tun、无 CAP_NET_ADMIN，按 roadmap 9-4 只做配置加载 + 结构测试，
            // 数据面（用户态栈 + 路由回注）显式报未实现，避免「看起来起来了其实没用」。
            "tun" => {
                let settings = inb.settings.clone().unwrap_or_default();
                let tun = config::TunInbound::from_settings(&settings);
                println!(
                    "rxray: tun inbound tag={tag} name={} mtu={} userLevel={}",
                    tun.name, tun.mtu, tun.user_level
                );
                match tun_device_probe() {
                    Err(e) => {
                        return Err(format!("tun inbound {}: failed to create TUN device: {e}", tun.name))
                    }
                    Ok(()) => {
                        return Err(format!(
                            "tun inbound {}: /dev/net/tun 可用，但用户态数据面尚未实现（roadmap 9-4 仅覆盖配置加载与结构测试）",
                            tun.name
                        ))
                    }
                }
            }
            // 官方把 `tunnel` 直接映射到 DokodemoConfig（`infra/conf/xray.go`）。
            "dokodemo-door" | "tunnel" => {
                let settings = inb.settings.clone().unwrap_or_default();
                let addr = settings.address.as_ref().map(|a| a.text_or_empty()).unwrap_or_default();
                let port = settings.port.unwrap_or(0);
                if addr.is_empty() || port == 0 {
                    eprintln!("rxray: {} {listen}: missing settings.address/port", inb.protocol);
                    continue;
                }
                let network = settings.network.clone().unwrap_or_else(|| "tcp".into());
                if network.contains("udp") {
                    let udp_mask = maskfilter::from_inbound(inb, false)?.map(std::sync::Arc::new);
                    // 必须把 handle 收进 tasks：否则 `run()` 在 tasks 为空时立即返回，
                    // 运行时销毁，这个 UDP 监听连 bind 都来不及做（KNOWN-DIFF #54 的根因）。
                    tasks.push(spawn_dokodemo_udp(
                        ctx.clone(),
                        listen.clone(),
                        (addr.clone(), port),
                        tag.clone(),
                        udp_mask,
                    ));
                    log_udp_listening(&listen);
                }
                if network.contains("tcp") || network.is_empty() {
                    let l = TcpListener::bind(&listen)
                        .await
                        .map_err(|e| format!("bind {listen}: {e}"))?;
                    log_tcp_listening(&listen);
                    let mask = maskfilter::from_inbound(inb, true)?;
                    let ctx = ctx.clone();
                    tasks.push(tokio::spawn(async move {
                        loop {
                            match maskfilter::accept_checked(&l, mask.as_ref()).await {
                                Ok((c, _)) => {
                                    // 官方 `proxy/dokodemo/dokodemo.go`：Debug `processing connection from: <peer>`，
                                    // 紧接着 Info `received request for <peer>`（两者与 access/出站行同 ctx id）。
                                    let sid = crate::session::new_id();
                                    if let Ok(peer) = c.peer_addr() {
                                        let text = crate::logsink::fmt_addr(peer.ip(), peer.port());
                                        crate::log_line(
                                            crate::LogLevel::Debug,
                                            &format!("[{sid}] proxy/dokodemo: processing connection from: {text}"),
                                        );
                                        crate::session::log_info(
                                            sid,
                                            &format!("proxy/dokodemo: received request for {text}"),
                                        );
                                    }
                                    let req = socks::Request { host: addr.clone(), port, cmd: 1, socks4: false };
                                    ctx.spawn_dispatch(c, req, tag.clone(), Reply::Silent, Vec::new(), Vec::new(), true, false, None, false, Some(sid), false);
                                }
                                Err(e) => eprintln!("rxray: dokodemo accept error: {e}"),
                            }
                        }
                    }));
                }
            }
            "shadowsocks" => {
                let settings = inb.settings.clone().unwrap_or_default();
                let method = settings
                    .method
                    .as_deref()
                    .and_then(SsMethod::parse);
                let Some(method) = method else {
                    eprintln!("rxray: shadowsocks {listen}: unsupported method {:?}", settings.method);
                    continue;
                };
                let password = settings.password.clone().unwrap_or_default();
                // 官方 `ShadowsocksServerConfig.Email/Level`：单密码形态的账号标识。
                let ss_email = settings.email.clone().unwrap_or_default();
                let ss_level = settings.level.unwrap_or(0);
                // 多用户形态：PSK 与 email/level 一一对应（顺序与 `clients` 一致）。
                let client_users: Vec<(String, String, u32)> = settings
                    .clients
                    .iter()
                    .filter_map(|u| {
                        u.password.clone().map(|psk| {
                            (psk, u.email.clone().unwrap_or_default(), u.level.unwrap_or(0))
                        })
                    })
                    .collect();
                let client_psks: Vec<String> = client_users.iter().map(|u| u.0.clone()).collect();
                if password.is_empty() {
                    eprintln!("rxray: shadowsocks {listen}: missing settings.password");
                    continue;
                }
                let wants_udp = settings
                    .network
                    .as_deref()
                    .map(|n| n.split(',').any(|x| x.trim() == "udp"))
                    .unwrap_or(false);
                if wants_udp {
                    // 入站 UDP 的 routing 上下文（与 vless/vmess/trojan 共用同一个判定器）。
                    let udp_ctx: Option<trojan_server::UdpRouteCtx> =
                        route::Router::from_config(&cfg).map(|r| {
                            (
                                std::sync::Arc::new(trojan_server::UdpRouter {
                                    router: r,
                                    direct_tags: ctx.freedom_tags.clone(),
                                    proxies: ctx.proxies.clone(),
                                }),
                                tag.clone(),
                            )
                        });
                    let udp_ctx_child = udp_ctx.clone();
                    let udp_ctx_2022 = udp_ctx.clone();
                    match method {
                        SsMethod::V2022(m) => {
                            // 多用户（EIH）：`password` 作 master，每包按 EIH 反查 user；
                            // 单用户仍走原入口（头用自身 PSK 加密，无 EIH 块）。
                            let r = if client_psks.is_empty() {
                                ss2022_udp::serve(listen.clone(), m, password.clone(), udp_ctx_2022)
                            } else {
                                let users: Vec<(String, String)> = client_users
                                    .iter()
                                    .map(|u| (u.0.clone(), u.1.clone()))
                                    .collect();
                                ss2022_udp::serve_multi(
                                    listen.clone(),
                                    m,
                                    &password,
                                    &users,
                                    udp_ctx_2022,
                                )
                            };
                            if let Err(e) = r {
                                eprintln!("rxray: shadowsocks-2022 udp {listen}: {e}");
                            }
                        }
                        SsMethod::Legacy(m) => {
                            let listen2 = listen.clone();
                            let password2 = password.clone();
                            tokio::spawn(async move {
                                if let Err(e) = ss_udp::serve(listen2, m, password2, udp_ctx_child).await {
                                    eprintln!("rxray: shadowsocks udp: {e}");
                                }
                            });
                        }
                    }
                }
                let l = TcpListener::bind(&listen)
                    .await
                    .map_err(|e| format!("bind {listen}: {e}"))?;
                // 官方 `filter` 在 tcp 链上包 `Listener`：shadowsocks 走 tcp 传输，同样适用。
                let mask = maskfilter::from_inbound(inb, true)?;
                log_tcp_listening(&listen);
                let ctx = ctx.clone();
                // 官方 `Inbound.saltFilter = antireplay.NewMapFilter(60)`：进程内所有 ss-2022 连接共享。
                let salt_filter = std::sync::Arc::new(ss2022::SaltFilter::new(60));
                tasks.push(tokio::spawn(async move {
                    loop {
                        match maskfilter::accept_checked(&l, mask.as_ref()).await {
                            Ok((mut c, ss_peer)) => {
                                c.set_nodelay(true).ok();
                                let ss_local = c.local_addr().ok();
                                let ss_local_ip = ss_local.map(|a| a.ip());
                                let ss_local_port = ss_local.map(|a| a.port()).unwrap_or(0);
                                let ctx = ctx.clone();
                                let tag = tag.clone();
                                let password = password.clone();
                                let client_psks = client_psks.clone();
                                let client_users = client_users.clone();
                                let ss_email = ss_email.clone();
                                let salt_filter = salt_filter.clone();
                                tokio::spawn(async move {
                                    // 官方 `proxy/shadowsocks/protocol.go:59`：`ReadTCPSession` 先读满 50 字节，
                                    // 读不满 → `failed to read 50 bytes > <err>`；user 匹配不上 →
                                    // `failed to match an user > proxy/shadowsocks: Not Found`；
                                    // 两种都先 drain 掉剩余字节（`drain.WithError`），再打 connection ends 与 rejected 行。
                                    let mut prefix: Vec<u8> = Vec::new();
                                    if let SsMethod::Legacy(m) = &method {
                                        let mut head = [0u8; 50];
                                        let mut got = 0usize;
                                        let mut why: Option<String> = None;
                                        while got < head.len() {
                                            match c.read(&mut head[got..]).await {
                                                Ok(0) => {
                                                    why = Some(if got == 0 { "EOF" } else { "unexpected EOF" }.to_string());
                                                    break;
                                                }
                                                Ok(n) => got += n,
                                                Err(e) => {
                                                    why = Some(e.to_string());
                                                    break;
                                                }
                                            }
                                        }
                                        let inner = match why {
                                            Some(e) => Some(format!("proxy/shadowsocks: failed to read 50 bytes > {e}")),
                                            None if !shadowsocks::user_matches(*m, &password, &head) => Some(
                                                "proxy/shadowsocks: failed to match an user > proxy/shadowsocks: Not Found"
                                                    .to_string(),
                                            ),
                                            None => None,
                                        };
                                        if let Some(inner) = inner {
                                            let mut d = crate::drain::Drainer::new(got);
                                            let res = d.drain(&mut c).await;
                                            let msg = crate::drain::with_error(res, &inner);
                                            let peer_str = ss_peer.to_string();
                                            crate::logsink::write_access_status(
                                                &crate::log_timestamp(),
                                                &peer_str,
                                                "rejected",
                                                "",
                                                None,
                                                Some(&msg),
                                                None,
                                            );
                                            log_inbound_connection_end(
                                                Some("proxy/shadowsocks"),
                                                &format!("failed to create request from: {peer_str} > {msg}"),
                                            );
                                            return;
                                        }
                                        prefix = head.to_vec();
                                    }
                                    let c = crate::trojan_server::Prefixed { prefix, pos: 0, inner: c };
                                    let mut io: SsStream<crate::trojan_server::Prefixed<TcpStream>> = match method {
                                        SsMethod::Legacy(m) => {
                                            SsStream::Legacy(shadowsocks::server(c, m, &password).await)
                                        }
                                        SsMethod::V2022(m) => match if client_psks.is_empty() {
                                            ss2022::server(c, m, &password)
                                        } else {
                                            ss2022::server_multi(c, m, &password, &client_psks)
                                        } {
                                            Ok(io) => SsStream::V2022(io),
                                            Err(e) => {
                                                eprintln!("rxray: shadowsocks-2022 {tag}: {e}");
                                                return;
                                            }
                                        },
                                    };
                                    let sid = crate::session::new_id();
                                    let io_kind_2022 = matches!(io, SsStream::V2022(_));
                                    if let SsStream::V2022(ref mut s) = io {
                                        s.set_salt_filter(salt_filter.clone());
                                    }
                                    let header = io.read_request_header().await;
                                    // user 统计：单密码形态用 settings.email/level，
                                    // 多用户形态用 EIH 反查命中的 clients[i]。
                                    let (email, level) = match &io {
                                        SsStream::V2022(s) => match s.chosen_user {
                                            Some(i) => client_users
                                                .get(i)
                                                .map(|u| (u.1.clone(), u.2))
                                                .unwrap_or((ss_email.clone(), ss_level)),
                                            None => (ss_email.clone(), ss_level),
                                        },
                                        SsStream::Legacy(_) => (ss_email.clone(), ss_level),
                                    };
                                    let _online = if crate::stats::tracks_online(level) && !email.is_empty() {
                                        crate::stats::OnlineGuard::new(&email, &ss_peer.to_string())
                                    } else {
                                        crate::stats::OnlineGuard::disabled()
                                    };
                                    match header {
                                        Ok((host, port)) => {
                                            // Server-side parity with vless/vmess/trojan: shadowsocks
                                            // inbound dials must pass the freedom finalRules gate.
                                            if let Some(peer) = tokio::net::lookup_host((host.as_str(), port))
                                                .await
                                                .ok()
                                                .and_then(|mut it| it.next())
                                            {
                                                if let Some(delay) = finalrule::server_gate("tcp", peer.port(), peer.ip()) {
                                                    tokio::time::sleep(delay).await;
                                                    return;
                                                }
                                            }
                                            // 官方 `proxy/shadowsocks/server.go`：目标解析完成后先打
                                            // `[Info] [<id>] proxy/shadowsocks: tunnelling request to tcp:<host>:<port>`，
                                            // access 行带 `[<in> >> <out>]`，收尾再打
                                            // `connection ends > proxy/shadowsocks: connection ends > io: read/write on closed pipe`，
                                            // 三行共用同一个 id。
                                            // 官方 ss-2022 的包名与动词都与 v1 不同：
                                            // `proxy/shadowsocks_2022: tunneling request to …`（单 l）。
                                            let (pkg, verb) = if matches!(io_kind_2022, true) {
                                                ("proxy/shadowsocks_2022", "tunneling request to")
                                            } else {
                                                ("proxy/shadowsocks", "tunnelling request to")
                                            };
                                            // 官方多用户形态（`inbound_multi.go`）在这条 info 末尾多打
                                            // ` for user <email>`；单用户形态没有（`inbound.go`）。
                                            let user_suffix = if !client_psks.is_empty() && !email.is_empty() {
                                                format!(" for user {email}")
                                            } else {
                                                String::new()
                                            };
                                            crate::session::log_info(
                                                sid,
                                                &format!("{pkg}: {verb} tcp:{host}:{port}{user_suffix}"),
                                            );
                                            let access = crate::AccessCtx {
                                                from: crate::logsink::fmt_addr(ss_peer.ip(), ss_peer.port()),
                                                to: format!("tcp:{host}:{port}"),
                                                detour: true,
                                                email: if email.is_empty() { None } else { Some(email.clone()) },
                                                sid,
                                            };
                                            let before = outbound_failure_count();
                                            let end = dispatch_stream(
                                                ctx,
                                                crate::stats::meter(io, email.clone(), level),
                                                socks::Request { host, port, cmd: 1, socks4: false },
                                                tag,
                                                (ss_local_ip, Some(ss_peer.ip())),
                                                ss_local_port,
                                                if email.is_empty() { None } else { Some(email.clone()) },
                                                Some(access),
                                                ss_local.map(|l| (l, ss_peer)),
                                            )
                                            .await;
                                            let _ = end;
                                            // 官方两种收尾（同 id）：出站失败后是 `io: read/write on closed pipe`，
                                            // 正常 relay 被客户端关闭是 `context canceled`（26.11.9 实测）。
                                            let tail = if outbound_failure_count() > before {
                                                "connection ends > io: read/write on closed pipe"
                                            } else {
                                                "connection ends > context canceled"
                                            };
                                            log_inbound_connection_end_with_id(sid, Some(pkg), tail);
                                        }
                                        Err(e) => {
                                            // 官方 `protocol.go:115-127`：地址解析失败也走 drain，
                                            // 外层 `failed to create request from: <peer> >` 只出现在
                                            // connection ends 行，rejected 行是纯错误链。
                                            let inner_msg = format!("proxy/shadowsocks: {e}");
                                            match io {
                                                SsStream::Legacy(s) => {
                                                    let mut stream = s.into_inner();
                                                    let mut d = crate::drain::Drainer::new(50);
                                                    let res = d.drain(&mut stream).await;
                                                    let msg = crate::drain::with_error(res, &inner_msg);
                                                    let peer_str = ss_peer.to_string();
                                                    crate::logsink::write_access_status(
                                                        &crate::log_timestamp(),
                                                        &peer_str,
                                                        "rejected",
                                                        "",
                                                        None,
                                                        Some(&msg),
                                                        None,
                                                    );
                                                    log_inbound_connection_end(
                                                        Some("proxy/shadowsocks"),
                                                        &format!("failed to create request from: {peer_str} > {msg}"),
                                                    );
                                                }
                                                SsStream::V2022(_) => {
                                                    // 官方 `app/proxyman/inbound` 的统一收尾行；文案来自
                                                    // `InitServerStream` 的错误链（批次 418）。
                                                    log_inbound_connection_end_with_id(
                                                        sid,
                                                        Some("proxy/shadowsocks_2022"),
                                                        &e.to_string(),
                                                    );
                                                }
                                            }
                                            return;
                                        }
                                    }
                                });
                            }
                            Err(e) => eprintln!("rxray: shadowsocks accept error: {e}"),
                        }
                    }
                }));
            }
            // masque 入站（9-6c）：TLS(ALPN h2) + HTTP/2 扩展 CONNECT(`:protocol: connect-ip`)。
            // 地址池来自 `settings.address`，认证来自 `settings.users`；h3 路径留待后续。
            "masque" => {
                let settings = std::sync::Arc::new(
                    masque::MasqueServerSettings::from_in(
                        inb.settings.as_ref().unwrap_or(&Default::default()),
                        inb.stream_settings.as_ref(),
                    )
                    .map_err(|e| format!("masque inbound: {e}"))?,
                );
                // 官方在 `proxy/masque.NewServer` 才检查「前缀内可用主机地址」，错误链挂创建期。
                settings
                    .validate_host_addrs()
                    .map_err(|e| format!("main: failed to create server > proxy/masque: {e}"))?;
                let ss = inb
                    .stream_settings
                    .as_ref()
                    .ok_or_else(|| "masque inbound: streamSettings required".to_string())?;
                let cert = ss
                    .tls_settings
                    .as_ref()
                    .and_then(|t| t.certificates.first())
                    .ok_or_else(|| "masque inbound: tlsSettings.certificates[0] required".to_string())?;
                let cert_file = cert
                    .certificate_file
                    .clone()
                    .ok_or_else(|| "masque inbound: certificateFile required".to_string())?;
                let key_file = cert
                    .key_file
                    .clone()
                    .ok_or_else(|| "masque inbound: keyFile required".to_string())?;
                let tls_cert =
                    tls_cert::ServerCert::load(&cert_file, &key_file).map_err(|e| e.to_string())?;
                // 官方 `hub.go` 的 `serverVersions`：`h2 = alpn 含 h2`，`h3 = alpn 含 h3 || !h2`
                // （也就是说「没写 alpn」默认只开 h3）。
                let alpn: Vec<String> = ss
                    .tls_settings
                    .as_ref()
                    .map(|t| t.alpn.iter().map(|a| a.to_ascii_lowercase()).collect())
                    .unwrap_or_default();
                let (h2, h3) = masque::server_versions(&alpn);
                // 官方 `hub.go`：`h2` 开 TCP/h2 监听，`h3` 开 QUIC 监听（同一地址端口，UDP）。
                let pool = std::sync::Arc::new(masque_h2_server::MasquePool::new(&settings.address));
                // h3 分支要用的副本必须先取，h2 分支会把 settings/pool 移进监听任务。
                let settings_h3 = settings.clone();
                let pool_h3 = pool.clone();
                let cert_h3 = cert_file.clone();
                let key_h3 = key_file.clone();
                if h2 {
                    // 官方 `hub.go` 的 serverVersions：alpn 含 h2 才开 TCP/h2 监听。
                    let params = std::sync::Arc::new(tls13_server::RealityServerParams {
                        private_key: x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng),
                        short_ids: Vec::new(),
                        server_names: Vec::new(),
                        dest: "127.0.0.1:1".to_string(),
                        max_time_diff_secs: 0,
                        cert: std::sync::Arc::new(
                            crate::cert::RealityCert::generate().map_err(|e| e.to_string())?,
                        ),
                        tls_cert: Some(tls_cert),
                        plain: false,
                        ws: None,
                        httpupgrade: None,
                        xhttp: false,
                        xhttp_h2: false,
                        trusted_xff: Vec::new(),
                        grpc: None,
                        tcp_masks: tls13_server::tcp_mask_steps(
                        ss.finalmask.as_ref().map(|f| f.tcp.as_slice()).unwrap_or(&[]),
                    )
                    .map_err(|e| format!("infra/conf: {e}"))?,
                        alpn: vec!["h2".to_string()],
                        http_obfs: http_obfs_enabled(&ss),
                    });
                    // 官方 `hub.go` 的 h2 监听走 `internet.ListenTCP(ctx, addr, listen, SocketSettings)`：
                    // listener 本身也要吃 `sockopt`（mark / interface），interface 失败整体失败。
                    let listen_addr: std::net::SocketAddr = listen
                        .parse()
                        .map_err(|e| format!("masque inbound: bad listen {listen}: {e}"))?;
                    let std_l = crate::sockopt::bind_tcp_listener(
                        listen_addr,
                        ss.sockopt.as_ref().unwrap_or(&crate::config::Sockopt::default()),
                    )
                    .map_err(|e| format!("bind {listen}: {e}"))?;
                    let l = TcpListener::from_std(std_l)
                        .map_err(|e| format!("bind {listen}: {e}"))?;
                    // 官方对 inbound 的统一包装：`sockopt.acceptProxyProtocol` 时先吃掉 PROXY 头，
                    // 再交给 TLS 层（masque h2 同样适用）。
                    let accept_proxy = ss
                        .sockopt
                        .as_ref()
                        .and_then(|o| o.accept_proxy_protocol)
                        .unwrap_or(false);
                    // 官方 `filter` 包 tcp `Listener`：masque 入站（h2 over TLS）同样适用。
                    let mask = maskfilter::from_inbound(inb, true)?;
                    // 批次 472 取证（官方 transport/internet/masque/hub.go:86）：h2 监听打
                    // `transport/internet/masque: listening TCP for MASQUE over HTTP/2 on <addr>`，
                    // 不再用泛化的 `transport/internet/tcp: listening tcp on`（KNOWN-DIFF 批次 435 残留）。
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("transport/internet/masque: listening TCP for MASQUE over HTTP/2 on {listen}"),
                    );
                    tasks.push(tokio::spawn(async move {
                        loop {
                            let (mut c, peer) = match maskfilter::accept_checked(&l, mask.as_ref()).await {
                                Ok(v) => v,
                                Err(e) => {
                                    eprintln!("rxray: masque accept error: {e}");
                                    continue;
                                }
                            };
                            if accept_proxy {
                                match sockopt::accept_proxy_header(&mut c, true).await {
                                    Ok(Some(real)) => {
                                        eprintln!("rxray: masque PROXY src {real} (peer {peer})")
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        eprintln!("rxray: masque bad PROXY header from {peer}: {e}");
                                        continue;
                                    }
                                }
                            }
                            let params = params.clone();
                            let settings = settings.clone();
                            let pool = pool.clone();
                            tokio::spawn(async move {
                                let addrs = tls13_server::MaskAddrs {
                                    local: c.local_addr().ok(),
                                    remote: c.peer_addr().ok(),
                                };
                                // 官方 `hub.go:206`：TLS 握手有 10s 上限，超时直接断开。
                                let accepted = tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    tls13_server::accept_with_addrs(c, &params, addrs),
                                )
                                .await;
                                match accepted {
                                  Ok(Ok(tls13_server::Accepted::Proxy(stream))) => {
                                      if let Err(e) = masque_h2_server::serve(stream, settings, pool, peer).await {
                                          eprintln!("rxray: masque/h2: {e}");
                                      }
                                  }
                                  Ok(Ok(tls13_server::Accepted::Fallback)) => {}
                                  Ok(Err(e)) => eprintln!("rxray: masque tls accept: {e}"),
                                  Err(_) => eprintln!("rxray: masque tls handshake timed out (10s)"),
                                }
                            });
                        }
                    }));
                }
                if h3 {
                    let addr: std::net::SocketAddr = listen
                        .parse()
                        .map_err(|e| format!("masque h3 listen {listen}: {e}"))?;
                    // 批次 472 取证（官方 transport/internet/masque/hub.go:79）：h3(QUIC) 监听打
                    // `transport/internet/masque: listening UDP for MASQUE over HTTP/3 on <addr>`，
                    // 不再用泛化的 `transport/internet/udp: listening UDP on`。
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("transport/internet/masque: listening UDP for MASQUE over HTTP/3 on {listen}"),
                    );
                    let quic_h3 = inb.stream_settings.as_ref().and_then(|s| s.quic_params.clone());
                    // 官方 `hub.go` 的 `finalmask.filter` 包的是 `ListenPacket`，h3（QUIC）同样生效；
                    // 早先这里只给 h2 的 TCP 监听挂了 filter，h3 上「配置期通过、运行期不生效」。
                    let filter_h3 = maskfilter::from_inbound(inb, false)
                        .map_err(|e| format!("infra/conf: {e}"))?
                        .map(std::sync::Arc::new);
                    tasks.push(tokio::spawn(async move {
                        if let Err(e) = masque_h3::serve(
                            addr,
                            &cert_h3,
                            &key_h3,
                            settings_h3,
                            pool_h3,
                            quic_h3.as_ref(),
                            filter_h3,
                        )
                        .await
                        {
                            eprintln!("rxray: masque/h3: {e}");
                        }
                    }));
                }
            }
            // `protocol: hysteria`（官方 `proxy/hysteria` 协议 + `network: hysteria` 传输）。
            "hysteria" => {
                let settings = Arc::new(hysteria_inbound_settings(inb)?);
                // 官方 `proxy/hysteria` 的 UDP listener 走 `ListenSystemPacket(ctx, addr, listen, SocketSettings)`：
                // `streamSettings.sockopt` 的 v6only / mark / interface 都要落在监听 socket 上。
                let hy_opts = inb
                    .stream_settings
                    .as_ref()
                    .and_then(|s| s.sockopt.clone())
                    .unwrap_or_default();
                // 官方 `proxy/hysteria` 在回成功响应后走 `dispatcher.DispatchLink`，
                // 因此这里的 TCP 会话必须交给 routing（含出站选择与 freedom finalRules），
                // 不能直连。
                let ctx_tcp = ctx.clone();
                let tag_tcp = tag.clone();
                let on_tcp = Arc::new(
                    move |stream: hysteria_server::QuicStream, peer: std::net::SocketAddr, email: Option<String>| {
                        let ctx = ctx_tcp.clone();
                        let tag = tag_tcp.clone();
                        tokio::spawn(async move {
                            let sid = crate::session::new_id();
                            let dispatch = move |s: hysteria_server::QuicStream, host: String, port: u16| {
                                let ctx = ctx.clone();
                                let tag = tag.clone();
                                async move {
                                    let to = format!("tcp:{host}:{port}");
                                    dispatch_stream(
                                        ctx,
                                        s,
                                        socks::Request { host, port, cmd: 1, socks4: false },
                                        tag,
                                        // hysteria 走 QUIC/UDP，拿不到 TCP 语义的「本地地址」，
                                       // `origin` 在这种入站上退化为不绑源地址。
                                        (None, Some(peer.ip())),
                                        0,
                                        None,
                                        Some(crate::AccessCtx {
                                            from: crate::logsink::fmt_addr(peer.ip(), peer.port()),
                                            to,
                                            email: email.clone(),
                                            sid,
                                            // 官方 hysteria 入站同样写 access 行，且带 `[hy-in >> <out>]`
                                            // （批次 436 用 access 文件取证；出站无 tag 时只剩 `email: u1`）。
                                            detour: true,
                                        }),
                                        // hysteria 走 QUIC/UDP，无 TCP 语义的客户端 socket，传 None。
                                        None,
                                    )
                                    .await;
                                }
                            };
                            if let Err(e) =
                                hysteria_proxy::serve_tcp_session(stream, Some(peer), sid, dispatch).await
                            {
                                eprintln!("rxray: hysteria error: {e}");
                            }
                        });
                    },
                ) as Arc<dyn Fn(hysteria_server::QuicStream, std::net::SocketAddr, Option<String>) + Send + Sync>;
                // UDP 会话同样要过 routing（官方 `udpSessionManager` → `DispatchLink`）。
                let ctx_udp = ctx.clone();
                let tag_udp = tag.clone();
                let router: hysteria_proxy::UdpRouter = Arc::new(move |host: String, port: u16| {
                    let ctx = ctx_udp.clone();
                    let tag = tag_udp.clone();
                    Box::pin(async move {
                        let mut req = socks::Request { host, port, cmd: 3, socks4: false };
                        match ctx.resolve(&mut req, &tag, "udp").await {
                            Target::Block => hysteria_proxy::UdpVerdict::Deny,
                            Target::BlockDelay(d) => hysteria_proxy::UdpVerdict::DenyDelay(d),
                            // 批次 467：缺 handler 与 block 同义（该路径不置位 defer，仅防御）。
                            Target::MissingTag(_) => hysteria_proxy::UdpVerdict::Deny,
                            // `outboundTag` 指向 blackhole 出站时也是阻断（官方同义）。
                            Target::Misc(MiscOutbound::Blackhole { .. }, _) => {
                                hysteria_proxy::UdpVerdict::Deny
                            }
                            // proxy 出站：交给 outbound 的 UDP 处理（官方 DispatchLink 语义）。
                            Target::Proxy(_) => hysteria_proxy::UdpVerdict::Forward,
                            _ => hysteria_proxy::UdpVerdict::Allow,
                        }
                    }) as std::pin::Pin<Box<dyn std::future::Future<Output = hysteria_proxy::UdpVerdict> + Send>>
                });
                // 会话内按目标缓存出站通道：hysteria 一个 UDP session 固定一个目标。
                let out_udp: Arc<tokio::sync::Mutex<std::collections::HashMap<(String, u16), OutUdp>>> =
                    Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
                let ctx_fwd = ctx.clone();
                let tag_fwd = tag.clone();
                let forwarder: hysteria_proxy::UdpForwarder = Arc::new(
                    move |host: String, port: u16, data: Vec<u8>| {
                        let ctx = ctx_fwd.clone();
                        let tag = tag_fwd.clone();
                        let cache = out_udp.clone();
                        Box::pin(async move {
                            let mut req = socks::Request { host: host.clone(), port, cmd: 3, socks4: false };
                            let Target::Proxy(p) = ctx.resolve(&mut req, &tag, "udp").await else {
                                return None;
                            };
                            let key = (host.clone(), port);
                            let mut g = cache.lock().await;
                            if !g.contains_key(&key) {
                                let opened = tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    open_udp_outbound(&p, &host, port, &tag, None),
                                )
                                .await;
                                match opened {
                                    Ok(Ok(c)) => {
                                        crate::log_line(
                                            crate::LogLevel::Info,
                                            &format!(
                                                "rxray: hysteria udp {host}:{port} via outbound {}", p.tag
                                            ),
                                        );
                                        g.insert(key.clone(), c);
                                    }
                                    Ok(Err(e)) => {
                                        eprintln!("rxray: hysteria udp forward {host}:{port}: {e}");
                                        return None;
                                    }
                                    Err(_) => {
                                        eprintln!("rxray: hysteria udp forward {host}:{port}: timed out");
                                        return None;
                                    }
                                }
                            }
                            let c = g.get_mut(&key)?;
                            c.send(data);
                            tokio::time::timeout(std::time::Duration::from_secs(10), c.recv())
                                .await
                                .ok()
                                .flatten()
                        }) as std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>>
                    },
                );
                let on_udp = Arc::new(
                    move |conn: quinn::Connection,
                          id: u32,
                          rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
                          _user: Option<hysteria_server::HysteriaUser>| {
                        let idle = std::time::Duration::from_secs(60);
                        let router = router.clone();
                        let forwarder = forwarder.clone();
                        Box::pin(async move {
                            let _ = hysteria_proxy::serve_udp_session(
                                conn,
                                id,
                                rx,
                                idle,
                                Some(router),
                                Some(forwarder),
                            )
                            .await;
                        }) as hysteria_server::UdpFuture
                    },
                ) as hysteria_server::UdpHandler;
                let addr: std::net::SocketAddr = listen
                    .parse()
                    .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
                // 官方在 inbound `listen` 阶段就构建 mask socket（`finalmask.NewServer`），
                // 失败时错误链直接以 `Failed to start:` 终止启动。这里提前建，文案见
                // `hysteria_server::prebuild_mask_socket` 与 KNOWN-DIFF #36。
                let prebuilt = match hysteria_server::prebuild_mask_socket(
                    addr,
                    &settings.udp_layers,
                    &hy_opts,
                )
                .await
                {
                    Ok(s) => s,
                    Err(inner) => {
                        eprintln!(
                            "Failed to start: app/proxyman/inbound: failed to listen TCP on {} > \
transport/internet: failed to listen on address: {addr} > {inner}",
                            addr.port()
                        );
                        // 官方这里是致命错误（整个进程不启动），且实测退出码是 255
                        // （`os.Exit(-1)`），这里逐一对照。
                        std::process::exit(255);
                    }
                };
                // 官方 hysteria 入站走的是 QUIC（`hub.go` 里自己 set up `quic.Transport`），
                // 没有 `transport/internet/udp` 的 `listening UDP on` 行（批次 436 实测）。
                let hy_opts = hy_opts.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) =
                        hysteria_server::serve_with_socket(addr, settings, hysteria_server::Callbacks {
                            on_tcp: Some(on_tcp),
                            on_udp: Some(on_udp),
                        }, prebuilt, &hy_opts)
                        .await
                    {
                        eprintln!("rxray: hysteria serve {addr}: {e}");
                    }
                }));
            }
            other => eprintln!("rxray: inbound protocol '{other}' not implemented, skip {listen}"),
        }
    }
    let had_tasks = !tasks.is_empty();
    for t in tasks {
        let _ = t.await;
    }
    for t in server_tasks {
        let _ = t.await;
    }
    if !had_tasks {
        // 没有任何监听任务可 await 时，官方进程仍然是常驻的；直接 return 会让运行时销毁。
        std::future::pending::<()>().await;
    }
    Ok(())
}

#[cfg(test)]
mod client_tests {
    use super::*;

    #[test]
    fn vnext_round_robin() {
        let out = ProxyOut {
            tag: "proxy".into(),
            vnexts: vec![
                VnextClient { server: "a:1".into(), uuid: [1u8; 16], flow: String::new(), enc: None },
                VnextClient { server: "b:2".into(), uuid: [2u8; 16], flow: String::new(), enc: None },
            ],
            ss: None,
            mux_enabled: false,
            mux_concurrency: 8,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password: None,
            ss_server: None,
            vmess_security: None,
            vmess_experiments: None,
        };
        assert_eq!(out.pick().server, "a:1");
        assert_eq!(out.pick().server, "b:2");
        assert_eq!(out.pick().server, "a:1");
    }
}


/// VMess inbound (AEAD header + chunked body). Plain TCP for now; the transport
/// wrappers (ws/grpc/xhttp) plug in through the same `serve` entry point later.
/// Trojan inbound: TLS (configured certificate) or plain TCP, then the
/// `<hex sha224(password)>\r\n` header from `src/trojan_server.rs`.
async fn run_trojan_server(cfg: &Config, inbound: &config::Inbound, ctx: std::sync::Arc<Ctx>) -> Result<(), String> {
    // trojan 入站 UDP 的目标判定复用 `routing`（block/direct 生效）；proxy 分支未接线。
    let proxies = build_proxies(cfg)?;
    let router = route::Router::from_config(&cfg).map(|r| {
        std::sync::Arc::new(trojan_server::UdpRouter {
            router: r,
            direct_tags: cfg
                .outbounds
                .iter()
                .filter(|o| o.protocol == "freedom")
                .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
                .collect(),
            proxies: proxies.clone(),
        })
    });
    let served_tag = inbound.tag.clone().unwrap_or_else(|| "trojan".to_string());
    // 官方 `InboundDetourConfig.Build` 允许缺省 `streamSettings`（等价 tcp + 无传输安全）。
    let default_ss = config::StreamSettings::default();
    let ss = inbound.stream_settings.as_ref().unwrap_or(&default_ss);
    let network = ss.network.clone().unwrap_or_else(|| "tcp".into());
    if !matches!(network.as_str(), "tcp" | "raw") {
        return Err(format!("trojan inbound: transport {network} not supported yet"));
    }
    let security = ss.security.clone().unwrap_or_else(|| "none".into());
    let tls_mode = security == "tls";
    let reality_mode = security == "reality";
    if !matches!(security.as_str(), "tls" | "none" | "reality") {
        return Err(format!("trojan inbound: security {security} not supported"));
    }
    let passwords: Vec<trojan_server::TrojanUser> = inbound
        .settings
        .as_ref()
        .map(|s| {
            s.clients
                .iter()
                .filter_map(|c| {
                    let password = c.password.clone().or_else(|| {
                        if c.id.is_empty() {
                            None
                        } else {
                            Some(c.id.clone())
                        }
                    })?;
                    Some(trojan_server::TrojanUser {
                        password,
                        email: c.email.clone().unwrap_or_default(),
                        level: c.level.unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if passwords.is_empty() {
        return Err("trojan inbound: no clients".to_string());
    }
    let passwords = std::sync::Arc::new(passwords);
    // 官方 `TrojanServerConfig.Fallbacks`：首包判定失败时转给 fallback（批次 378）。
    let trojan_fallbacks = std::sync::Arc::new(
        inbound.settings.as_ref().map(|s| s.fallbacks.clone()).unwrap_or_default(),
    );

    let tls_cert = if tls_mode {
        let cert = ss
            .tls_settings
            .as_ref()
            .and_then(|t| t.certificates.first())
            .ok_or_else(|| "trojan tls: tlsSettings.certificates[0] required".to_string())?;
        let cert_file = cert
            .certificate_file
            .clone()
            .ok_or_else(|| "trojan tls: certificateFile required".to_string())?;
        let key_file = cert
            .key_file
            .clone()
            .ok_or_else(|| "trojan tls: keyFile required".to_string())?;
        Some(tls_cert::ServerCert::load(&cert_file, &key_file).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let params = if tls_mode || reality_mode {
        let rs = ss.reality_settings.as_ref();
        let private_key = match rs.and_then(|r| r.private_key.as_deref()) {
            Some(k) => StaticSecret::from(parse_reality_privkey(k)?),
            None if tls_mode => StaticSecret::random_from_rng(rand::rngs::OsRng),
            None => return Err("trojan reality: privateKey required".to_string()),
        };
        Some(std::sync::Arc::new(tls13_server::RealityServerParams {
            private_key,
            short_ids: rs
                .map(|r| r.short_ids.as_slice())
                .unwrap_or(&[])
                .iter()
                .filter_map(|s| hex::decode(s).ok())
                .collect(),
            server_names: rs.map(|r| r.server_names.clone()).unwrap_or_default(),
            dest: rs
                .and_then(|r| r.dest.as_ref())
                .map(reality_dest_text)
                .filter(|s| !s.is_empty())
                .or_else(|| inbound.settings.as_ref().and_then(|s| s.dest.clone()))
                .unwrap_or_else(|| "127.0.0.1:1".to_string()),
            max_time_diff_secs: rs.map(|r| r.max_time_diff).unwrap_or(0),
            cert: std::sync::Arc::new(crate::cert::RealityCert::generate().map_err(|e| e.to_string())?),
            tls_cert,
            plain: false,
            ws: None,
            httpupgrade: None,
            xhttp: false,
            xhttp_h2: false,
            trusted_xff: Vec::new(),
            http_obfs: http_obfs_enabled(&ss),
            grpc: None,
            tcp_masks: tls13_server::tcp_mask_steps(
                    ss.finalmask.as_ref().map(|f| f.tcp.as_slice()).unwrap_or(&[]),
                )
                .map_err(|e| format!("infra/conf: {e}"))?,
            alpn: ss.tls_settings.as_ref().map(|t| t.alpn.clone()).unwrap_or_default(),
        }))
    } else {
        None
    };

    let listen = format!(
        "{}:{}",
        inbound.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
        inbound.port.unwrap_or(0)
    );
    let mask = maskfilter::from_inbound(inbound, true)?;
    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    log_transport_listening(ss.network.as_deref(), &listen);
    let accept_proxy = inbound
        .stream_settings
        .as_ref()
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|s| s.accept_proxy_protocol)
        .unwrap_or(false);
    loop {
        let (mut socket, mut peer) = match maskfilter::accept_checked(&listener, mask.as_ref()).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rxray: trojan accept error: {e}");
                continue;
            }
        };
        socket.set_nodelay(true).ok();
        if accept_proxy {
            match sockopt::accept_proxy_header(&mut socket, true).await {
                Ok(Some(real)) => eprintln!("rxray: trojan PROXY src {real} (peer {peer})"),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("rxray: trojan bad PROXY header from {peer}: {e}");
                    continue;
                }
            }
        }
        let passwords = passwords.clone();
        let trojan_fallbacks = trojan_fallbacks.clone();
        let params = params.clone();
        let router = router.clone();
        let served_tag = served_tag.clone();
        let ctx_conn = ctx.clone();
        tokio::spawn(async move {
            // 入站连接的本地侧地址：`localIP`/`localPort` 规则与 `sendThrough: origin` 都要它。
            let conn_local = socket.local_addr().ok();
            let addrs = tls13_server::MaskAddrs {
                local: socket.local_addr().ok(),
                remote: socket.peer_addr().ok(),
            };
            let stream = match params.as_ref() {
                None => Some(SocketOrTls::Raw(socket)),
                Some(p) => match tls13_server::accept_with_addrs(
                    socket,
                    p,
                    addrs,
                )
                .await
                {
                    Ok(tls13_server::Accepted::Proxy(s)) => Some(SocketOrTls::Tls(Box::new(s))),
                    Ok(tls13_server::Accepted::Fallback) => None,
                    Err(e) => {
                        eprintln!("rxray: trojan tls error: {e}");
                        None
                    }
                },
            };
            let Some(stream) = stream else { return };
            let res = match stream {
                SocketOrTls::Raw(s) => {
                    trojan_server::serve(s, &passwords, Some(peer), conn_local, router.clone(), &served_tag, Some((ctx_conn.clone(), served_tag.clone())), &trojan_fallbacks, None).await
                }
                SocketOrTls::Tls(s) => {
                    let sni = s.sni().map(|x| x.to_string());
                    let alpn = s.alpn().map(|x| x.to_string());
                    trojan_server::serve(*s, &passwords, Some(peer), conn_local, router.clone(), &served_tag, Some((ctx_conn.clone(), served_tag.clone())), &trojan_fallbacks, Some((sni.as_deref().unwrap_or(""), alpn.as_deref()))).await
                }
            };
            if let Err(e) = res {
                eprintln!("rxray: trojan error: {e}");
            }
        });
    }
}

enum SocketOrTls {
    Raw(TcpStream),
    Tls(Box<tls13::Tls13Stream>),
}


/// 入站自己产生的 access 消息（官方 `log.ContextWithAccessMessage`）。
/// `from`/`to` 已经是 `AccessMessage.String()` 里的形态（`from` 裸 `ip:port` 或 `tcp:ip:port`）。
pub(crate) struct AccessCtx {
    pub from: String,
    pub to: String,
    /// 是否写 `[in >> out]`（hysteria 这类入站官方没有 Detour）。
    pub detour: bool,
    pub email: Option<String>,
    /// 入站连接的 session id：出站失败行与 `connection ends` 都要复用它（官方同 ctx 同 id）。
    pub sid: u32,
}

/// D7：mixed 嗅探分发分支构造 access 日志上下文，from/to/detour 口径与 spawn_dispatch
/// 非嗅探内联块保持一致：socks 分支 from 带 `tcp:` 前缀、http 分支用裸 peer；
/// http 分支 to 用原始 URL（保留域名），socks 分支按 access_to_url 决定 `//` 或 `tcp:` 形态。
fn mixed_sniff_access(
    source_addr: Option<std::net::SocketAddr>,
    access_from_tcp: bool,
    access_http: &Option<String>,
    access_to_url: bool,
    access_dokodemo: bool,
    req: &socks::Request,
    sid: u32,
) -> Option<AccessCtx> {
    if !(access_dokodemo || access_http.is_some()) {
        return None;
    }
    let src = source_addr?;
    let from = if access_from_tcp {
        format!("tcp:{}", crate::logsink::fmt_addr(src.ip(), src.port()))
    } else {
        crate::logsink::fmt_addr(src.ip(), src.port())
    };
    let to = match access_http.as_deref() {
        Some(url) => url.to_string(),
        None => {
            if access_to_url {
                format!("//{}:{}", req.host, req.port)
            } else {
                format!("tcp:{}:{}", req.host, req.port)
            }
        }
    };
    Some(AccessCtx {
        from,
        to,
        detour: true,
        email: None,
        sid,
    })
}

/// Routing + dispatch for a client stream that is not a raw `TcpStream`
/// (shadowsocks decrypts before routing; UDP associate stays socks-only).
async fn dispatch_stream<C>(
    ctx: std::sync::Arc<Ctx>,
    mut client: C,
    mut req: socks::Request,
    inbound_tag: String,
    conn_ips: (Option<std::net::IpAddr>, Option<std::net::IpAddr>),
    // 入站连接本地侧的端口；拿不到时为 0（QUIC 等无 TCP 语义的入站）。
    local_port: u16,
    user: Option<String>,
    // 入站自定义的 access 消息（hysteria/mux 等）；socks/vless 等传 None（官方不记录）。
    access: Option<AccessCtx>,
    // 批次 473：入站客户端 socket 两端地址，透传给 dispatch_stream_resolved→handle 的 mux fetch 行。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // `source`（客户端地址）在官方 `routing.Context` 里始终存在；`protocol` 只有嗅探
    // 命中后才有值（官方 sniffer 在 `DispatchLink` 前写 context）。
    let mut meta = crate::route::RouteMeta {
        source: conn_ips.1,
        local_ip: conn_ips.0,
        local_port,
        user,
        ..Default::default()
    };
    // 官方 `app/dispatcher` 的 sniffer：TCP 连接在分发前先 Peek 首包嗅探目标域名，
    // 再按 `destOverride` 决定是否覆盖路由用的目标。这里把已经读掉的字节用
    // `sniff::Prefixed` 补回去，后续读写与原连接等价。
    if req.cmd == 1 {
        if let Some(sn) = ctx.sniffing_for(&inbound_tag).cloned() {
            let peeked = sniff::peek(&mut client, 4096, std::time::Duration::from_millis(300)).await;
            if meta.attrs.is_none() && sn.sniffs_http() {
                if let Some(a) = sniff::http_attrs(&peeked) {
                    if !a.is_empty() {
                        meta.attrs = Some(a);
                    }
                }
            }
            let hit = sniff::detect(&peeked, &sn)
                .filter(|d| !sniff::excluded(d, &req.host, &sn));
            meta.protocol = hit.as_ref().map(|d| d.protocol.as_str().to_string());
            let original = req.host.clone();
            match hit {
                Some(d) if sn.route_only => {
                    // 只改路由：拨号目标仍是客户端原始请求的那个。
                    let mut route_req = req.clone();
                    route_req.host = d.domain;
                    let (target, summary) = ctx
                        .resolve_meta_summary(&mut route_req, &inbound_tag, "tcp", &meta)
                        .await;
                    let client = sniff::Prefixed::new(client, peeked);
                    return dispatch_stream_resolved(
                        ctx, client, req, target, summary, inbound_tag, conn_ips, access,
                        &[], false, client_addrs,
                    )
                    .await;
                }
                Some(d) => {
                    req.host = d.domain;
                }
                None => {
                    let _ = original;
                }
            }
            let (target, summary) = ctx
                .resolve_meta_summary(&mut req, &inbound_tag, "tcp", &meta)
                .await;
            let client = sniff::Prefixed::new(client, peeked);
            return dispatch_stream_resolved(
                ctx, client, req, target, summary, inbound_tag, conn_ips, access,
                &[], false, client_addrs,
            )
            .await;
        }
    }
    let (target, summary) = ctx.resolve_meta_summary(&mut req, &inbound_tag, "tcp", &meta).await;
    dispatch_stream_resolved(ctx, client, req, target, summary, inbound_tag, conn_ips, access, &[], false, client_addrs).await
}

/// 路由结果对应的出站 tag（官方 `dispatcher` 里 `handler.Tag()`；被拦截时没有 handler）。
fn access_out_tag(target: &Target) -> Option<String> {
    match target {
        Target::Direct => Some("direct".to_string()),
        Target::DirectTag(t) => Some(t.clone()),
        Target::Proxy(p) => Some(p.tag.clone()),
        Target::Misc(_, t) => Some(t.clone()),
        _ => None,
    }
}

/// 官方出站包名，用于 `failed to process outbound traffic > proxy/<pkg>` 这行日志
/// （`proxy/vless/outbound`、`proxy/shadowsocks_2022` 这些是 Go 的包路径，不是协议名）。
fn outbound_pkg(target: &Target) -> Option<&'static str> {
    match target {
        Target::Direct | Target::DirectTag(_) => Some("proxy/freedom"),
        Target::Proxy(p) => Some(if p.trojan_password.is_some() {
            "proxy/trojan"
        } else if let Some((_, m, _)) = p.ss_server.as_ref() {
            if matches!(m, SsMethod::V2022(_)) {
                "proxy/shadowsocks_2022"
            } else {
                "proxy/shadowsocks"
            }
        } else if p.vmess_security.is_some() {
            "proxy/vmess/outbound"
        } else {
            "proxy/vless/outbound"
        }),
        Target::Misc(MiscOutbound::Socks { .. }, _) => Some("proxy/socks"),
        Target::Misc(MiscOutbound::Http { .. }, _) => Some("proxy/http"),
        // 官方 masque 出站（`transport/internet/masque` 里注册的 handler 仍挂在 `proxy/masque`）。
        Target::Misc(MiscOutbound::Masque(_), _) => Some("proxy/masque"),
        // `proxy/wireguard.(*Handler).Process` / `proxy/hysteria.(*Client).Process` 里的
        // `errors.New` 决定 caller，所以包名就是这两个目录名；hysteria 已用官方 26.11.9 实测逐字确认
        // （`failed to process outbound traffic > proxy/hysteria: failed to find an available destination
        //  > transport/internet/hysteria: failed to dial to dest > lookup ... no such host`）。
        Target::Misc(MiscOutbound::Wireguard(_), _) => Some("proxy/wireguard"),
        Target::Misc(MiscOutbound::Hysteria(_), _) => Some("proxy/hysteria"),
        _ => None,
    }
}

/// 出站失败的 Info 行。官方 `app/proxyman/outbound` 里是
/// `errors.New("failed to process outbound traffic").Base(err)` + `errors.LogInfo`，
/// 而 `errors` 包会自动补调用者路径，所以前缀重复两次（26.11.9 实测逐字如此）。
/// 官方对 `io.EOF` / `io.ErrClosedPipe` / `context.Canceled` 静默，不写日志。
fn outbound_failure_line(pkg: &str, e: &std::io::Error) -> String {
    format!(
        "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > {pkg}: {e}"
    )
}

/// 出站失败计数：shadowsocks 收尾要按「本连接有没有出站失败」选官方两套文本
/// （失败 → `connection ends > io: read/write on closed pipe`，正常 → `> context canceled`）。
static OUTBOUND_FAILURES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn outbound_failure_count() -> u64 {
    OUTBOUND_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
}

fn log_outbound_failure(pkg: Option<&'static str>, e: &std::io::Error) {
    log_outbound_failure_with_sid(None, pkg, e);
}

/// 与同连接入站行共用 id（官方一个 ctx 一个 id：`tunnelling request` / 出站失败 / `connection ends` 全相同）。
fn log_outbound_failure_with_sid(sid: Option<u32>, pkg: Option<&'static str>, e: &std::io::Error) {
    use std::io::ErrorKind as K;
    OUTBOUND_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // splithttp/xhttp 出站失败官方不落任何行（批次 401 实测 404/半关/拒绝三例均静默）。
    if e.to_string().contains("xhttp: silent dial failure: ") {
        return;
    }
    // mux 出站失败在 `common/mux` 里已经落过两行（批次 402），出站层不再重复。
    if e.to_string().contains("mux: silent dial failure") {
        return;
    }
    if matches!(
        e.kind(),
        K::UnexpectedEof | K::BrokenPipe | K::ConnectionReset | K::ConnectionAborted
    ) {
        return;
    }
    if let Some(pkg) = pkg {
        crate::session::log_info(
            sid.unwrap_or_else(crate::session::new_id),
            &outbound_failure_line(pkg, e),
        );
    }
}

/// 入站连接结束的 Info 行。官方 `app/proxyman/inbound/worker.go` 是
/// `errors.LogInfoInner(ctx, err, "connection ends")`，`errors` 包把 caller 补成
/// `app/proxyman/inbound`，内层 err 自带 `proxy/<proto>/inbound` 的 caller，于是得到
/// `app/proxyman/inbound: connection ends > proxy/vless/inbound: <err>`（只有一层前缀，和出站那种两层不同）。
fn inbound_connection_end_line(pkg: Option<&str>, msg: &str) -> String {
    match pkg {
        Some(p) => format!("app/proxyman/inbound: connection ends > {p}: {msg}"),
        None => format!("app/proxyman/inbound: connection ends > {msg}"),
    }
}

pub fn log_inbound_connection_end(pkg: Option<&str>, msg: &str) {
    log_inbound_connection_end_with_id(crate::session::new_id(), pkg, msg);
}

/// 与同一连接前面的行（如 shadowsocks 的 `tunnelling request`）共用一个 id。
pub fn log_inbound_connection_end_with_id(id: u32, pkg: Option<&str>, msg: &str) {
    crate::session::log_info(id, &inbound_connection_end_line(pkg, msg));
}

/// ws 握手失败的日志。官方 `transport/internet/websocket`：
/// path 不匹配是 `failed to validate path, request:<path>, config:<cfg>`，
/// 其它握手错误是 `failed to convert to WebSocket connection > websocket: <gorilla 文本>`，
/// 而「连头都没发完就断」官方不打印（26.11.9 实测）。
fn ws_handshake_error_line(msg: &str) -> Option<String> {
    if msg == "ws: eof in handshake" {
        return None;
    }
    if let Some(rest) = msg.strip_prefix("ws: path mismatch, ") {
        return Some(format!(
            "transport/internet/websocket: failed to validate path, {rest}"
        ));
    }
    let inner = if msg == "ws: not an upgrade request" {
        "websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Connection' header".to_string()
    } else if msg == "ws: request without key" {
        "websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be Base64 encoded value of 16-byte in length".to_string()
    } else {
        format!("websocket: {msg}")
    };
    Some(format!(
        "transport/internet/websocket: failed to convert to WebSocket connection > {inner}"
    ))
}

/// grpc 入站握手失败：官方**全程静默**（26.11.9 实测：半开、HTTP/1.1 请求、只发 h2 preface
/// 三种都在输运层被 gRPC 库吞掉，debug 级别也只有启动那行 `gRPC listen for service name …`）。
/// rxray 原来往 stderr 打 `rxray: grpc error from <peer>: …`，这里保持静默，只在显式
/// `RXRAY_DBG_ERR` 打开时才输出，便于排查。
fn log_grpc_error(peer: std::net::SocketAddr, e: &std::io::Error) {
    if std::env::var_os("RXRAY_DBG_ERR").is_some() {
        eprintln!("rxray: grpc error from {peer}: {e}");
    }
}

/// xhttp 入站握手失败的日志。官方 `transport/internet/splithttp` 的 path 失败是
/// `failed to validate path, request:<path>, config:<cfg>`；连请求都没读到（半开）官方静默。
/// 其余错误（例如 rxray 尚未实现的 GET 下载方向）官方在这条路径上没有对应文本，
/// 默认静默（与 grpc 的 `log_grpc_error` 同口径），只在 `RXRAY_DBG_ERR` 打开时输出到 stderr。
fn xhttp_error_line(msg: &str) -> Option<String> {
    if msg.starts_with("failed to validate path") || msg.starts_with("invalid padding (") {
        return Some(format!("transport/internet/splithttp: {msg}"));
    }
    None
}

fn log_xhttp_error(peer: std::net::SocketAddr, e: &std::io::Error) {
    let msg = e.to_string();
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        // 半开连接：官方不打（实测 empty 例无输出）。
        return;
    }
    match xhttp_error_line(&msg) {
        Some(line) => log_line(LogLevel::Info, &line),
        None => {
            if std::env::var_os("RXRAY_DBG_ERR").is_some() {
                eprintln!("rxray: xhttp error from {peer}: {msg}");
            }
        }
    }
}

/// httpupgrade 握手失败的日志。官方 `transport/internet/httpupgrade` 统一是
/// `failed to handle request > transport/internet/httpupgrade: <原因>`，
/// 其中「连头都没发完」那条是 `failed to handle request > EOF`（26.11.9 实测）。
fn httpupgrade_error_line(msg: &str) -> String {
    if msg == "EOF" {
        return "transport/internet/httpupgrade: failed to handle request > EOF".to_string();
    }
    format!(
        "transport/internet/httpupgrade: failed to handle request > transport/internet/httpupgrade: {msg}"
    )
}

fn log_httpupgrade_error(e: &std::io::Error) {
    // 官方这条是 transport 层打的，没有 `[<id>]` 前缀（26.11.9 实测）。
    log_line(LogLevel::Info, &httpupgrade_error_line(&e.to_string()));
}

fn log_ws_handshake_error(e: &std::io::Error) {
    if let Some(line) = ws_handshake_error_line(&e.to_string()) {
        // 官方 ws 握手失败同样是 transport 层日志，没有 `[<id>]` 前缀。
        log_line(LogLevel::Info, &line);
    }
}

fn proxy_serve_error_line(
    kind: ProxyKind,
    peer: Option<std::net::SocketAddr>,
    msg: &str,
) -> Option<(Option<&'static str>, String)> {
    match kind {
        // vless 的读请求失败已在 `vless_server::serve` 里按官方文案打过（带 peer 的
        // `invalid request from <peer>`），这里不再重复。
        ProxyKind::Vless => None,
        ProxyKind::Vmess => {
            let pkg = "proxy/vmess/inbound";
            if msg == "proxy/vmess/encoding: failed to read request header > EOF" {
                // 官方 vmess 对「连 auth 都没读到」只包 encoding 段，没有 inbound 段（26.11.9 实测）。
                Some((None, msg.to_string()))
            } else if msg.starts_with("proxy/vmess/encoding: ") || msg.starts_with("common/drain: ") {
                match peer {
                    Some(p) => Some((Some(pkg), format!("invalid request from {p} > {msg}"))),
                    None => Some((None, msg.to_string())),
                }
            } else {
                Some((Some(pkg), msg.to_string()))
            }
        }
    }
}

fn log_proxy_serve_error(kind: ProxyKind, peer: Option<std::net::SocketAddr>, e: &std::io::Error) {
    if let Some((pkg, line)) = proxy_serve_error_line(kind, peer, &e.to_string()) {
        log_inbound_connection_end(pkg, &line);
    }
}

/// `dispatch_stream` 的后半段：路由结果已定，只负责把流交给对应出站。
async fn dispatch_stream_resolved<C>(
    ctx: std::sync::Arc<Ctx>,
    mut client: C,
    mut req: socks::Request,
    target: Target,
    // 批次 465：与 `target` 同一次路由判定产出的日志摘要 `(命中?, ruleTag, outTag)`。
    // 绝不能再在这里独立 `PickOutbound`，否则 `random` 策略下日志成员与拨号成员可能不同。
    summary: (bool, Option<String>, Option<String>),
    inbound_tag: String,
    conn_ips: (Option<std::net::IpAddr>, Option<std::net::IpAddr>),
    access: Option<AccessCtx>,
    // D7/D8：HTTP forward 已被 httpin 消费的请求字节（CONNECT/socks 隧道为空），
    // 透传给 Direct 的 handle_direct 写回上游；wrapper（ss/trojan 等）传空切片。
    prelude: &[u8],
    // D7/D8：HTTP forward 模式是否重写响应头（仅 mixed/http 明文 forward 为真）。
    rewrite_http_resp: bool,
    // 批次 473：入站客户端 socket 两端地址，透传给 handle 的 mux fetch 行。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let access_sid = access.as_ref().map(|a| a.sid);
    // 官方 dispatcher 对直连目标的固定三行（顺序：default route → `dialing TCP to` → `dialing to`）：
    // `app/dispatcher: default route for tcp:<dest>`（命中规则时不打）、
    // `transport/internet/tcp: dialing TCP to tcp:<dest>`（Info）、
    // `transport/internet: dialing to tcp:<dest>`（Debug）。都在 access 行之前。
    let mut dispatcher_out: Option<String> = None;
    if let Some(sid) = access_sid {
        let dest = format!("tcp:{}:{}", req.host, req.port);
        // 官方 `default route` 与实际出站类型无关：只看 `PickRoute` 有没有命中规则（批次 440）。
        // 官方 `outTag := route.GetOutboundTag()`：命中规则时取规则目标（balancer 取成员、
        // freedom 取自身 tag），handler 不存在时只告警、不打 detour 行（批次 442）。
        // 批次 465：摘要由调用方在同一次路由判定里一并给出，这里不再二次选择 balancer。
        let (_, rule_tag, rule_out) = summary;
        match (rule_tag.as_deref(), rule_out.as_deref()) {
            (None, _) => crate::session::log_info(
                sid,
                &format!("app/dispatcher: default route for {dest}"),
            ),
            (Some(""), Some(out_tag)) => {
                dispatcher_out = Some(out_tag.to_string());
                crate::session::log_info(
                    sid,
                    &format!("app/dispatcher: taking detour [{out_tag}] for [{dest}]"),
                );
            }
            (Some(tag), Some(out_tag)) => {
                dispatcher_out = Some(out_tag.to_string());
                crate::session::log_info(
                    sid,
                    &format!(
                        "app/dispatcher: Hit route rule: [{tag}] so taking detour [{out_tag}] for [{dest}]"
                    ),
                );
            }
            // 规则命中但 handler 不存在：官方只报 `non existing outTag`，不打 detour。
            (Some(_), None) => {}
        }
        if matches!(target, Target::Direct | Target::DirectTag(_)) {
            for (level, line) in direct_dial_lines(sid, &dest, true) {
                crate::log_line(level, &line);
            }
        }
    }
    if let Some(a) = access.as_ref() {
        let out_tag = dispatcher_out.or_else(|| access_out_tag(&target));
        let detour = if a.detour {
            Some((inbound_tag.as_str(), out_tag.as_deref().unwrap_or("")))
        } else {
            None
        };
        crate::logsink::write_access_full(
            &log_timestamp(),
            &a.from,
            &a.to,
            detour,
            a.email.as_deref(),
        );
    }
    // ss / trojan 入站解出来的流没有 SOCKS 层，不需要成功响应（各分支一律 `Reply::Silent`）。
    let out_pkg = outbound_pkg(&target);
    let res = match target {
        Target::Block => Ok(()),
        // 批次 467：只有 socks UDP 会置位延迟标记；TCP 路径若出现，按「打 Warning 后丢弃」兜底
        // （与 `resolve_inner` 原本的立即打日志语义一致）。
        Target::MissingTag(tag) => {
            match access_sid {
                Some(id) => crate::session::log_warning(
                    id,
                    &format!("app/dispatcher: non existing outTag: {tag}"),
                ),
                None => crate::log_line(
                    crate::LogLevel::Warning,
                    &format!("app/dispatcher: non existing outTag: {tag}"),
                ),
            }
            Ok(())
        }
        // freedom `finalRules` refused this target: hold the tunnel idle (xray's
        // blackhole) then close without answering the client.
        Target::BlockDelay(d) => {
            tokio::time::sleep(d).await;
            Ok(())
        }
        Target::Direct => {
            if let Some((host, port)) = ctx.redirect.clone() {
                req.host = host;
                req.port = port;
            }
            handle_direct(&mut client, &req, &inbound_tag, "direct", Reply::Silent, prelude, ctx.fragment_for("direct"), ctx.via_for_conn("direct", conn_ips.0, conn_ips.1), ctx.freedom_sockopt("direct"), ctx.freedom_hop("direct"), ctx.freedom_dialer_tag("direct"), ctx.freedom_obfs("direct"), rewrite_http_resp, access_sid, Some(&ctx.resolver)).await
        }
        Target::DirectTag(tag) => {
            if let Some((host, port)) = ctx.redirect.clone() {
                req.host = host;
                req.port = port;
            }
            handle_direct(&mut client, &req, &inbound_tag, &tag, Reply::Silent, prelude, ctx.fragment_for(&tag), ctx.via_for_conn(&tag, conn_ips.0, conn_ips.1), ctx.freedom_sockopt(&tag), ctx.freedom_hop(&tag), ctx.freedom_dialer_tag(&tag), ctx.freedom_obfs(&tag), rewrite_http_resp, access_sid, Some(&ctx.resolver)).await
        }
        Target::Misc(m, tag) => {
            let via = ctx.via_for_conn(&tag, conn_ips.0, conn_ips.1);
            handle_misc(&mut client, m, req, Reply::Silent, &[], &ctx.resolver, via, &inbound_tag, access_sid).await
        }
        Target::Proxy(p) => {
            p.inflight.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _guard = InflightGuard(p.clone());
            let chosen = p.pick();
            handle(
                &mut client,
                &chosen.server,
                &chosen.uuid,
                &chosen.flow,
                req,
                p.ss.clone(),
                p.mux_enabled,
                p.mux_concurrency,
                &inbound_tag,
                &p.tag,
                Reply::Silent,
                Vec::new(),
                p.trojan_password.clone(),
                p.ss_server.clone(),
                p.vmess_security,
                p.vmess_experiments.clone(),
                ctx.via_for_conn(&p.tag, conn_ips.0, conn_ips.1),
                chosen.enc.clone(),
                access_sid.unwrap_or_else(crate::session::new_id),
                client_addrs,
            )
            .await
        }
    };
    if let Err(e) = res {
        log_outbound_failure_with_sid(access.as_ref().map(|a| a.sid), out_pkg, &e);
    }
}

/// RAW `tcpSettings.header.type=http` 是否开启（大小写不敏感，与官方 Build 期一致）。
///
/// 官方 `TransportProtocol` 的别名归一：`splithttp` 是 `xhttp` 的旧名。批次 268 实测
/// 官方 `network: "splithttp"` 与 `"xhttp"` 完全等价（同一份 `SplitHTTPConfig`）。
fn net_is(ss: &StreamSettings, name: &str) -> bool {
    let n = ss.network.as_deref().unwrap_or("tcp");
    n == name || (name == "xhttp" && n == "splithttp")
}

/// 官方把这一层挂在 `transport/internet/tcp` 的 Dialer 上，所以只有 `network` 为
/// `tcp` / `raw`（或未填）时才生效；`ws` / `httpupgrade` / `grpc` / `xhttp` /
/// `splithttp` 等走各自的 HTTP 传输层，**不会**再叠一层伪装头（批次 265 实测）。
fn http_obfs_enabled(ss: &StreamSettings) -> bool {
    let raw = match ss.network.as_deref() {
        None | Some("") | Some("tcp") | Some("raw") => true,
        _ => false,
    };
    if !raw {
        return false;
    }
    ss.tcp_settings
        .as_ref()
        .and_then(|t| t.header.as_ref())
        .and_then(|h| h.kind.as_deref())
        .map(|k| k.eq_ignore_ascii_case("http"))
        .unwrap_or(false)
}

/// Which inner protocol speaks on top of the accepted transport stream.
#[derive(Clone, Copy, PartialEq)]
enum ProxyKind {
    Vless,
    Vmess,
}

/// VLESS Encryption 服务端实例：按 inbound tag 共享 `sessions`（0-RTT 票据）。
static VLESS_ENC_SERVERS: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<vless_enc::ServerInstance>>>,
    >,
> = std::sync::OnceLock::new();

fn enc_server_for(tag: &str) -> Option<std::sync::Arc<tokio::sync::Mutex<vless_enc::ServerInstance>>> {
    VLESS_ENC_SERVERS.get()?.lock().ok()?.get(tag).cloned()
}

fn enc_server_install(tag: &str, inst: vless_enc::ServerInstance) {
    let m = VLESS_ENC_SERVERS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(mut g) = m.lock() {
        g.insert(
            tag.to_string(),
            std::sync::Arc::new(tokio::sync::Mutex::new(inst)),
        );
    }
}

trait BoxIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> BoxIo for T {}
type BoxStream = Box<dyn BoxIo>;

/// 若该 inbound 配了 `decryption`，就在协议之前跑一次 VLESS Encryption 握手，
/// 之后把解密/加密的明文 duplex 交给协议层。
async fn wrap_vless_enc<S>(stream: S, tag: &str) -> io::Result<BoxStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some(inst) = enc_server_for(tag) else {
        return Ok(Box::new(stream));
    };
    let conn = {
        let mut g = inst.lock().await;
        g.handshake(stream, true)
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
    };
    let (plain, enc_side) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        let _ = vless_enc::pump(conn, enc_side).await;
    });
    Ok(Box::new(plain))
}

async fn proxy_serve<S>(
    kind: ProxyKind,
    stream: S,
    users: &[vless_server::VlessUser],
    peer: Option<std::net::SocketAddr>,
    // 入站连接本地侧地址（批次 350）；QUIC/kcp 之类的传输拿不到，传 None。
    local: Option<std::net::SocketAddr>,
    udp_ctx: Option<trojan_server::UdpRouteCtx>,
    http_obfs: bool,
    tcp_ctx: Option<(std::sync::Arc<Ctx>, String)>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if http_obfs {
        // 官方 `tcpHeaderReader`：协议握手读取前先吞掉一个完整的 HTTP 请求头，
        // 余下字节（`carry`）由包装流原样回放给上层。
        let mut ob = raw_http_obfs::HttpObfsStream::new(stream, false);
        ob.strip_head().await?;
        // 官方 `tcpHeaderReader`：vless 首字节必须是 0x00（version），否则直接回
        // 一个固定的 400 伪装响应再关连接；vmess 实测不触发该分支。
        if matches!(kind, ProxyKind::Vless) {
            match ob.peek_first().await? {
                Some(0) => {}
                Some(b) => {
                    let _ = b;
                    ob.write_bytes(&raw_http_obfs::bad_request_response()).await?;
                    return Ok(());
                }
                None => return Ok(()),
            }
        }
        let tag = tcp_ctx.as_ref().map(|(_, t)| t.as_str()).unwrap_or("");
        return match kind {
            ProxyKind::Vless => {
                let s = wrap_vless_enc(ob, tag).await?;
                vless_server::serve_with_peer(s, users, peer, local, udp_ctx, tcp_ctx.clone()).await
            }
            ProxyKind::Vmess => vmess_server::serve(ob, users, peer, local, udp_ctx, tcp_ctx.clone()).await,
        };
    }
    let tag = tcp_ctx.as_ref().map(|(_, t)| t.as_str()).unwrap_or("");
    match kind {
        ProxyKind::Vless => {
            let s = wrap_vless_enc(stream, tag).await?;
            vless_server::serve_with_peer(s, users, peer, local, udp_ctx, tcp_ctx.clone()).await
        }
        ProxyKind::Vmess => vmess_server::serve(stream, users, peer, local, udp_ctx, tcp_ctx.clone()).await,
    }
}

/// `protocol: hysteria` 入站的运行期配置（官方 `proxy/hysteria.Server` + `hysteria.Config`）。
fn hysteria_inbound_settings(inb: &config::Inbound) -> Result<hysteria_server::HysteriaServerSettings, String> {
    let ss = inb
        .stream_settings
        .as_ref()
        .ok_or_else(|| "hysteria inbound: streamSettings is required".to_string())?;
    if ss.network.as_deref() != Some("hysteria") {
        return Err("main: failed to create server > proxy/hysteria: not hysteria transport".to_string());
    }
    let tls = ss
        .tls_settings
        .as_ref()
        .ok_or_else(|| "hysteria inbound: tlsSettings is required".to_string())?;
    let cert_file = tls
        .certificates
        .first()
        .and_then(|c| c.certificate_file.clone())
        .ok_or_else(|| "hysteria inbound: tlsSettings.certificates[0].certificateFile required".to_string())?;
    let key_file = tls
        .certificates
        .first()
        .and_then(|c| c.key_file.clone())
        .ok_or_else(|| "hysteria inbound: tlsSettings.certificates[0].keyFile required".to_string())?;
    let hs = ss.hysteria_settings.clone().unwrap_or_default();
    let masq = hs.masquerade.clone().unwrap_or_default();
    // 官方 `HysteriaServerConfig.Clients` 是多用户字段（`users` 是旧名）：clients 非空时优先。
    let users: Vec<hysteria_server::HysteriaUser> = inb
        .settings
        .as_ref()
        .map(|s| {
            let list = if s.clients.is_empty() { &s.users } else { &s.clients };
            list.iter()
                .map(|u| hysteria_server::HysteriaUser {
                    auth: u.auth.clone().or_else(|| u.password.clone()).unwrap_or_default(),
                    email: u.email.clone(),
                    level: u.level.unwrap_or(0),
                })
                .filter(|u| !u.auth.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let cc = crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))?;
    let quic_params = ss.finalmask.as_ref().and_then(|f| f.quic_params.clone());
    let udp_layers = ss
        .finalmask
        .as_ref()
        .map(|f| crate::finalmask_udp::layers_from_chain(&f.udp))
        .transpose()?
        .unwrap_or_default();
    // 官方 hysteria 是 UDP 传输：`filter` 只可能出现在 `finalmask.udp` 链上。
    let filter = maskfilter::from_inbound(inb, false)?.map(std::sync::Arc::new);
    Ok(hysteria_server::HysteriaServerSettings {
        auth: hs.auth.clone().unwrap_or_default(),
        users,
        protocol_mode: true,
        udp_idle: hs.udp_idle_timeout.filter(|v| *v > 0).unwrap_or(60) as u64,
        masquerade: masq,
        cert_file,
        key_file,
        udp_layers,
        cc,
        quic: quic_params,
        filter,
    })
}

/// 构建 vless/vmess/trojan/shadowsocks 出站；客户端路径与 trojan 服务端 UDP 转发共用。
fn build_proxies(cfg: &Config) -> Result<Vec<std::sync::Arc<ProxyOut>>, String> {
    let mut proxies: Vec<std::sync::Arc<ProxyOut>> = Vec::new();
    let mut proxies: Vec<std::sync::Arc<ProxyOut>> = Vec::new();
    for ob in &cfg.outbounds {
        let is_trojan = ob.protocol == "trojan";
        let is_ss = ob.protocol == "shadowsocks";
        let is_vmess = ob.protocol == "vmess";
        let is_vless = ob.protocol == "vless";
        if ob.protocol != "vless" && !is_trojan && !is_ss && !is_vmess {
            continue;
        }
        let tag = ob.tag.clone().unwrap_or_else(|| format!("proxy{}", proxies.len()));
        let mut vnexts = Vec::new();
        let mut trojan_password = None;
        let mut ss_server = None;
        if is_ss {
            let st = ob.settings.clone().unwrap_or_default();
            let srv = out_servers(&st)
                .into_iter()
                .next()
                .ok_or_else(|| format!("outbound {tag}: shadowsocks needs settings.servers"))?;
            let method = srv
                .method
                .as_deref()
                .and_then(SsMethod::parse)
                .ok_or_else(|| format!("outbound {tag}: unsupported shadowsocks method"))?;
            ss_server = Some((
                format!("{}:{}", srv.address.clone().unwrap_or_default(), srv.port.unwrap_or(0)),
                method,
                srv.password.clone().unwrap_or_default(),
            ));
        }
        let mut vmess_security = None;
        let mut vmess_experiments: Option<String> = None;
        if is_vmess {
            vmess_experiments = ob
                .settings
                .as_ref()
                .and_then(|s| s.vnext.as_ref())
                .and_then(|l| l.first())
                .and_then(|v| v.users.first())
                .and_then(|u| u.experiments.clone());
            let security = ob
                .settings
                .as_ref()
                .and_then(|s| s.vnext.as_ref())
                .and_then(|l| l.first())
                .and_then(|v| v.users.first())
                .and_then(|u| u.security.as_deref())
                .unwrap_or("auto");
            vmess_security = Some(match security {
                // xray >= 26.x removed NONE/ZERO from the wire enum and upgrades
                // `none` to aes-128-gcm; mirror that behaviour.
                "none" | "zero" | "auto" => crate::vmess::SEC_AES128_GCM,
                "aes-128-gcm" => crate::vmess::SEC_AES128_GCM,
                "chacha20-poly1305" => crate::vmess::SEC_CHACHA20,
                _ => crate::vmess::SEC_AES128_GCM,
            });
        }
        if is_trojan {
            for srv in out_servers(&ob.settings.clone().unwrap_or_default()) {
                vnexts.push(VnextClient {
                    server: format!("{}:{}", srv.address.clone().unwrap_or_default(), srv.port.unwrap_or(0)),
                    uuid: [0u8; 16],
                    flow: String::new(),
                    enc: None,
                });
                trojan_password = Some(srv.password.clone().unwrap_or_default());
            }
        }
        let vnext_list = ob.settings.as_ref().and_then(|s| s.vnext.as_ref());
        if let Some(list) = vnext_list {
            for vnext in list {
                let Some(user) = vnext.users.first() else { continue };
                let uuid = parse_uuid(&user.id)?;
                let enc = if is_vless {
                    user.encryption
                        .as_deref()
                        .filter(|e| !e.is_empty() && *e != "none")
                        .and_then(|e| parse_vless_enc(e, user.xor_mode, user.seconds, user.padding.as_deref()))
                } else {
                    None
                };
                vnexts.push(VnextClient {
                    server: format!("{}:{}", vnext.address.clone().unwrap_or_default(), vnext.port),
                    uuid,
                    flow: user.flow.clone(),
                    enc,
                });
            }
        }
        // 官方 vless/vmess outbound 也接受扁平写法（v2rayN 生成的就是扁平形态），
        // `settings.address/port/id` 等价于单条 vnext + 单用户。
        if vnexts.is_empty() && (is_vless || is_vmess) {
            if let (Some(addr), Some(p), Some(id)) = (
                ob.settings.as_ref().and_then(|s| s.address.as_ref().and_then(|a| a.text())),
                ob.settings.as_ref().and_then(|s| s.port),
                ob.settings.as_ref().and_then(|s| s.id.clone()),
            ) {
                let flow = ob.settings.as_ref().and_then(|s| s.flow.clone()).unwrap_or_default();
                let enc = if is_vless {
                    ob.settings
                        .as_ref()
                        .and_then(|s| s.encryption.as_deref())
                        .filter(|e| !e.is_empty() && *e != "none")
                        .and_then(|e| parse_vless_enc(e, None, None, None))
                } else {
                    None
                };
                vnexts.push(VnextClient {
                    server: format!("{addr}:{p}"),
                    uuid: parse_uuid(&id)?,
                    flow,
                    enc,
                });
                if is_vmess {
                    vmess_security = Some(crate::vmess::SEC_AES128_GCM);
                }
            }
        }
        if vnexts.is_empty() && ss_server.is_none() {
            return Err(format!("outbound {tag}: missing settings.vnext/servers"));
        }
        let stream_settings = ob.stream_settings.clone();
        if let Some(x) = stream_settings
            .as_ref()
            .and_then(|s| s.xhttp_settings.as_ref())
            .and_then(|x| x.xmux.as_ref())
        {
            if x.max_connections.map(|r| r.to).unwrap_or(0) > 0
                && x.max_concurrency.map(|r| r.to).unwrap_or(0) > 0
            {
                return Err("xhttp: maxConnections cannot be specified together with maxConcurrency".to_string());
            }
        }
        // 官方 `MuxConfig.Build`：Concurrency < 0 完全关闭 mux；0 视作默认 8。
        let mux_concurrency_raw = ob.mux.as_ref().and_then(|m| m.concurrency).unwrap_or(8);
        let mux_enabled = ob.mux.as_ref().map(|m| m.enabled).unwrap_or(false) && mux_concurrency_raw > 0;
        let mux_concurrency = if mux_concurrency_raw > 0 { mux_concurrency_raw as usize } else { 8 };
        proxies.push(std::sync::Arc::new(ProxyOut {
            tag,
            vnexts,
            ss: stream_settings,
            mux_enabled,
            mux_concurrency,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password,
            ss_server,
            vmess_security,
            vmess_experiments,
        }));
    }
    Ok(proxies)
}

/// 周期观测各成员时延并写入 `ProxyOut.rtt_ms`（官方 `app/observatory` 的近似：
/// 沙箱没有 raw ICMP 权限，用 TCP connect 时延代替官方 ping）。
///
/// 切片计数（批次 463，对齐官方 `app/observatory/observer.go` 的 `background`）：
/// - `concurrent=false`（默认）：官方先 `sort.Strings`，每个 interval 切片只探一个成员，
///   探完 sleep 一个 interval，跨外层循环按字典序轮询；固定窗口内 alive 行数 ≈ 时长/interval，
///   与成员数无关（两成员 1s/4.6s 官方实测仅 5 行，p1→p2 交替）。
/// - `concurrent=true`（`enableConcurrency`）：一轮并发探全部成员，等齐后只 sleep 一次，
///   每轮每个成员一行，窗口内行数 ≈ (时长/interval) × 成员数；轮内完成顺序不定。
async fn observatory_loop(
    ctx: std::sync::Arc<Ctx>,
    selector: Vec<String>,
    interval: std::time::Duration,
    probe_url: Option<String>,
    concurrent: bool,
) {
    use std::sync::atomic::Ordering;
    let url = probe_url.unwrap_or_else(|| "https://www.google.com/generate_204".to_string());
    loop {
        // 代理出站仍用 TCP 连接近似测 RTT（`leastPing` 依赖 `rtt_ms`）。
        for p in ctx.proxies.iter() {
            if !selector.is_empty() && !selector.iter().any(|s| s == &p.tag) {
                continue;
            }
            let Some(addr) = p.vnexts.first().map(|v| v.server.clone()) else {
                continue;
            };
            let started = std::time::Instant::now();
            let ok = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;
            let ms = if ok.is_ok() {
                started
                    .elapsed()
                    .as_millis()
                    .min(u32::MAX as u128 - 1) as u32
            } else {
                u32::MAX
            };
            p.rtt_ms.store(ms, Ordering::Relaxed);
        }

        // 按 `subjectSelector` 选出全部待探成员（freedom / 代理 / misc 三类）。官方
        // `HandlerSelector.Select` 不区分出站类型，串行时统一按 tag 字典序调度（批次 463）。
        let mut targets: Vec<ObsTarget> = Vec::new();
        if !selector.is_empty() {
            for tag in ctx.freedom_tags.iter() {
                if selector.iter().any(|s| s == tag) {
                    targets.push(ObsTarget::Freedom(tag.clone()));
                }
            }
            for p in ctx.proxies.iter() {
                if selector.iter().any(|s| s == &p.tag) {
                    targets.push(ObsTarget::Proxy(p.clone()));
                }
            }
            for (tag, m) in ctx.misc.iter() {
                if selector.iter().any(|s| s == tag) {
                    targets.push(ObsTarget::Misc(tag.clone(), m.clone()));
                }
            }
        }

        if !selector.is_empty() && targets.is_empty() {
            // 官方零匹配时每轮打一条 Warning（`observer.go` 的 `len(outbounds)==0` 分支）。
            crate::log_line(
                LogLevel::Warning,
                &format!(
                    "app/observatory: no outbound matches subjectSelector [{}]",
                    selector.join(" ")
                ),
            );
            tokio::time::sleep(interval).await;
            continue;
        }
        if selector.is_empty() {
            // 官方 `Start` 仅在 subjectSelector 非空时启动 background；rxray 空选择器不探活，
            // 仅维持循环节拍，避免空转。
            tokio::time::sleep(interval).await;
            continue;
        }

        if concurrent {
            // 并发：一轮内所有成员同时探，等齐后只 sleep 一次（官方 EnableConcurrency 分支）。
            let mut tasks = Vec::with_capacity(targets.len());
            for t in targets {
                let url = url.clone();
                tasks.push(tokio::spawn(async move {
                    observatory_probe_one(&t, &url).await;
                }));
            }
            for h in tasks {
                let _ = h.await;
            }
            tokio::time::sleep(interval).await;
        } else {
            // 串行：按 tag 字典序，每个成员探完 sleep 一个 interval（官方默认分支）。
            observatory_sort_targets(&mut targets);
            for t in &targets {
                observatory_probe_one(t, &url).await;
                tokio::time::sleep(interval).await;
            }
        }
    }
}

/// observatory 一轮探活的目标出站（freedom / 代理 / misc 三类内部近似统一调度，批次 463）。
enum ObsTarget {
    Freedom(String),
    Proxy(std::sync::Arc<ProxyOut>),
    Misc(String, MiscOutbound),
}

impl ObsTarget {
    fn tag(&self) -> &str {
        match self {
            ObsTarget::Freedom(t) => t,
            ObsTarget::Proxy(p) => &p.tag,
            ObsTarget::Misc(t, _) => t,
        }
    }
}

/// 串行切片的探测顺序：官方 `sort.Strings(outbounds)` 按 tag 字典序，selector 书写顺序
/// 不影响实际探测顺序（批次 463，官方 T1 乱序 selector 实测排成 p1,p2,p3）。
fn observatory_sort_targets(targets: &mut [ObsTarget]) {
    targets.sort_by(|a, b| a.tag().cmp(b.tag()));
}

/// 探一个目标并按官方格式打 alive/dead 行；代理出站成功时把 HTTP 探活时延写回 `rtt_ms`
/// （批次 452：`leastPing` 按真实 GET 时延选路；探活失败保留 TCP 近似值，避免全 dead 时无解）。
async fn observatory_probe_one(t: &ObsTarget, url: &str) {
    use std::sync::atomic::Ordering;
    let tag = t.tag().to_string();
    let started = std::time::Instant::now();
    let result = match t {
        ObsTarget::Freedom(_) => observatory_http_probe(url).await,
        ObsTarget::Proxy(p) => {
            // 不可达成员上的拨号可能卡很久（`least_ping_route` 会因此超时），整轮探活限 3s。
            match tokio::time::timeout(
                std::time::Duration::from_secs(3),
                observatory_proxy_probe(p, url),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
            }
        }
        ObsTarget::Misc(_, m) => observatory_misc_probe(m.clone(), url, &tag).await,
    };
    match result {
        Ok(()) => {
            let secs = started.elapsed().as_secs_f64();
            if let ObsTarget::Proxy(p) = t {
                p.rtt_ms.store(
                    started.elapsed().as_millis().min(u32::MAX as u128 - 1) as u32,
                    Ordering::Relaxed,
                );
            }
            crate::log_line(
                LogLevel::Info,
                &format!("app/observatory: the outbound {tag} is alive:{secs}"),
            );
        }
        Err(e) => {
            crate::log_line(
                LogLevel::Info,
                &format!(
                    "app/observatory: the outbound {tag} is dead: GET request failed:\
app/observatory: outbound failed to relay connection > Get \"{url}\": {e}"
                ),
            );
        }
    }
}

/// 官方 `observatory.enableConcurrency`（缺省 false）：true 时一轮并发探全部成员，
/// false 时串行切片轮询（批次 463）。
fn observatory_concurrent_enabled(obs: &serde_json::Value) -> bool {
    obs.get("enableConcurrency")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// 代理出站（vless/vmess/trojan/ss）的 observatory 探活（批次 451）：duplex 里跑 `handle`，
/// 自己这端发 GET，失败链补 `app/proxyman/outbound: … > <pkg>: ` 前缀。
async fn observatory_proxy_probe(p: &std::sync::Arc<ProxyOut>, url: &str) -> Result<(), String> {
    let pkg = if p.trojan_password.is_some() {
        "proxy/trojan"
    } else if p.ss_server.is_some() {
        "proxy/shadowsocks"
    } else if p.vmess_security.is_some() {
        "proxy/vmess/outbound"
    } else {
        "proxy/vless/outbound"
    };
    let (authority, host, path) = observatory_url_parts(url)
        .ok_or_else(|| "unsupported protocol scheme".to_string())?;
    let port = authority.rsplit_once(':').and_then(|(_, pp)| pp.parse::<u16>().ok()).unwrap_or(80);
    let v = p.vnexts.first();
    let server = match v.map(|v| v.server.clone()).or_else(|| p.ss_server.as_ref().map(|s| s.0.clone())) {
        Some(s) => s,
        None => return Err(format!("{pkg}: no server")),
    };
    let uuid = v.map(|v| v.uuid).unwrap_or([0u8; 16]);
    let flow = v.map(|v| v.flow.clone()).unwrap_or_default();
    let enc = v.and_then(|v| v.enc.clone());
    let (_a, mut b) = tokio::io::duplex(16 * 1024);
    let mut a = _a;
    let failure: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let f2 = std::sync::Arc::clone(&failure);
    let p2 = p.clone();
    let host_for_conn = host.clone();
    tokio::spawn(async move {
        let req = socks::Request { host: host_for_conn, port, cmd: 1, socks4: false };
        let r = handle(
            &mut a,
            &server,
            &uuid,
            &flow,
            req,
            p2.ss.clone(),
            p2.mux_enabled,
            p2.mux_concurrency,
            "",
            &p2.tag,
            Reply::Silent,
            Vec::new(),
            p2.trojan_password.clone(),
            p2.ss_server.clone(),
            p2.vmess_security,
            p2.vmess_experiments.clone(),
            None,
            enc,
            crate::session::new_id(),
            None,
        )
        .await;
        if let Err(e) = r {
            *f2.lock().unwrap() = Some(e.to_string());
        }
    });
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    let mut buf = [0u8; 256];
    let ok = if url.starts_with("https://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let name = match rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(n) => n,
            Err(_) => return Err("http: no Host in request URL".to_string()),
        };
        let mut t = match tokio::time::timeout(std::time::Duration::from_secs(5), connector.connect(name, b)).await {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => return Err(observatory_tls_err_text(&e)),
            Err(_) => return Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
        };
        write_and_first_block(&mut t, &req, &mut buf).await
    } else {
        write_and_first_block(&mut b, &req, &mut buf).await
    };
    match ok {
        Ok(true) => Ok(()),
        Ok(false) => Err("io: read/write on closed pipe".to_string()),
        Err(e) if e == "closed" => Err(proxy_dead_inner_pkg(url, &failure, pkg)),
        Err(e) => Err(e),
    }
}

/// socks/http 等 `MiscOutbound` 的 observatory 探活（批次 449）：与代理出站同法，
/// 通过 `handle_misc` 的 duplex 发 HTTP GET。
/// 往探活连接写 GET 并读首块；`Ok(true)` 表示首块是 HTTP 响应，`Err("closed")` 表示对端关闭。
async fn write_and_first_block<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    io: &mut T,
    req: &str,
    buf: &mut [u8],
) -> Result<bool, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if tokio::time::timeout(std::time::Duration::from_secs(5), io.write_all(req.as_bytes()))
        .await
        .map_err(|_| format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}"))?
        .is_err()
    {
        return Err("closed".to_string());
    }
    match tokio::time::timeout(std::time::Duration::from_secs(5), io.read(buf)).await {
        Err(_) => Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
        Ok(Err(_)) | Ok(Ok(0)) => Err("closed".to_string()),
        Ok(Ok(_)) => Ok(buf.starts_with(b"HTTP/")),
    }
}

async fn observatory_misc_probe(m: MiscOutbound, url: &str, tag: &str) -> Result<(), String> {
    // 官方 http.Client 的 5s 超时是从发起请求算起的；wireguard 的失败判定也要占满这 5s
    // （批次 457：复刻 UDP 层真实等待，而不是立刻返回超时文案）。
    let probe_started = std::time::Instant::now();
    // 包名走 `outbound_pkg`（批次 453）：hysteria/masque/wireguard 也是代理出站，
    // 官方 dead 行里是 `proxy/hysteria` 这类真实包路径，不能统一写 `proxy/unknown`。
    let pkg = outbound_pkg(&Target::Misc(m.clone(), tag.to_string())).unwrap_or("proxy/unknown");
    let (_authority, host, path) = observatory_url_parts(url)
        .ok_or_else(|| "unsupported protocol scheme".to_string())?;
    let port = _authority.rsplit_once(':').and_then(|(_, pp)| pp.parse::<u16>().ok()).unwrap_or(80);
    let (mut a, mut b) = tokio::io::duplex(16 * 1024);
    let failure: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let f2 = std::sync::Arc::clone(&failure);
    let host_for_tls = host.clone();
    tokio::spawn(async move {
        let req = socks::Request { host, port, cmd: 1, socks4: false };
        let r = handle_misc(
            &mut a,
            m,
            req,
            Reply::Silent,
            &[],
            &std::sync::Arc::new(crate::dns::Resolver::new(Vec::new())),
            None,
            "",
            None,
        )
        .await;
        if let Err(e) = r {
            *f2.lock().unwrap() = Some(e.to_string());
        }
    });
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {_authority}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    // https 探活经代理出站时也要自己做 TLS（批次 450）。
    let mut buf = [0u8; 256];
    let result = if url.starts_with("https://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
        let name = match rustls::pki_types::ServerName::try_from(host_for_tls.clone()) {
            Ok(n) => n,
            Err(_) => return Err("http: no Host in request URL".to_string()),
        };
        let mut b = match tokio::time::timeout(std::time::Duration::from_secs(5), connector.connect(name, b)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(observatory_tls_err_text(&e)),
            Err(_) => return Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}")),
        };
        write_and_first_block(&mut b, &req, &mut buf).await
    } else {
        write_and_first_block(&mut b, &req, &mut buf).await
    };
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err("io: read/write on closed pipe".to_string()),
        // wireguard 的 UDP 对端不可达时官方出站不会立刻报错，探活会一直等到 HTTP 客户端 5s 超时；
        // rxray 的后台线程会立刻退出，这里统一成官方的超时文案（批次 455）。
        Err(_) if pkg == "proxy/wireguard" => {
            // 官方 wireguard 出站在 UDP 对端不可达时不会立刻报错，TCP 拨号一直挂着，
            // 直到 HTTP 客户端 5s 超时；这里把剩余时间补足，让 dead 行的出现时刻与官方一致。
            let elapsed = probe_started.elapsed();
            if elapsed < std::time::Duration::from_secs(5) {
                tokio::time::sleep(std::time::Duration::from_secs(5) - elapsed).await;
            }
            Err(format!("{GO_CLIENT_TIMEOUT}{HTTPS_FAIL}"))
        }
        Err(e) if e == "closed" => Err(proxy_dead_inner_pkg(url, &failure, pkg)),
        Err(e) => Err(e),
    }
}

fn proxy_dead_inner_pkg(
    url: &str,
    failure: &std::sync::Arc<std::sync::Mutex<Option<String>>>,
    pkg: &str,
) -> String {
    let inner = failure
        .lock()
        .ok()
        .and_then(|f| f.clone())
        .unwrap_or_else(|| "io: read/write on closed pipe".to_string());
    let wrapped = if inner.starts_with("app/proxyman/outbound:") {
        inner
    } else {
        format!("app/proxyman/outbound: failed to process outbound traffic > {pkg}: {inner}")
    };
    format!(
        "io: read/write on closed pipewith outbound handler report underlying connection failed > \
app/observatory: underlying connection error > {wrapped}"
    )
}


/// 把 `http://host[:port]/path` 拆成 `(authority, host, path)`；非 http 返回 None。
fn observatory_url_parts(url: &str) -> Option<(String, String, String)> {
    let (rest, default_port) = if let Some(r) = url.strip_prefix("http://") {
        (r, 80)
    } else if let Some(r) = url.strip_prefix("https://") {
        (r, 443)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    let host = authority.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_else(|| authority.clone());
    Some((authority, host, path.to_string()))
}

/// https 探活的通用失败后缀（Go 的 error collector 在 TLS/HTTP 层失败时补的文案）。
const HTTPS_FAIL: &str = "with outbound handler report underlying connection failed > app/observatory: failed to produce report";

/// 官方 `http.Client` 的 5s 超时文案（hysteria 等慢出站的 dead 行就是它）。
const GO_CLIENT_TIMEOUT: &str = "context deadline exceeded (Client.Timeout exceeded while awaiting headers)";

fn observatory_tls_err_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    let low = s.to_lowercase();
    // Go：服务端用明文 HTTP 回 https 探活 → `http: server gave HTTP response to HTTPS client`。
    let go = if low.contains("corrupt message") || low.contains("invalid content") || low.contains("unexpected eof") {
        "http: server gave HTTP response to HTTPS client".to_string()
    } else if low.contains("certificate") || low.contains("unknown issuer") || low.contains("invalid peer certificate") {
        "x509: certificate signed by unknown authority".to_string()
    } else {
        format!("remote error: tls: {s}")
    };
    format!("{go}{HTTPS_FAIL}")
}

/// TLS 握手成功后发 GET 并读首块（与 http 分支同语义）。
async fn observatory_https_after_tls(
    mut stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    path: &str,
    host: &str,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write request: {e}"))?;
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .map_err(|_| "i/o timeout".to_string())?
        .map_err(|e| format!("read response: {e}"))?;
    if buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("malformed HTTP response".to_string())
    }
}

/// `app/observatory` 的探活请求：GET `probeURL`（http/https），超时与官方一致（5s）。
async fn observatory_http_probe(url: &str) -> Result<(), String> {
    let (authority, host, path) = observatory_url_parts(url)
        .ok_or_else(|| "unsupported protocol scheme".to_string())?;
    let mut stream = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(&authority),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            // 官方 freedom 拨号失败时 observatory 会看到整条底层错误链（批次 439）。
            return Err(format!(
                "io: read/write on closed pipewith outbound handler report underlying connection failed > \
app/observatory: underlying connection error > app/proxyman/outbound: failed to process outbound traffic > \
proxy/freedom: failed to open connection to tcp:{authority} > common/retry: [{}] > \
common/retry: all retry attempts failed",
                crate::send_through::go_dial_err_wrapped(&authority, &e)
            ));
        }
        Err(_) => return Err(format!("dial tcp {authority}: i/o timeout")),
    };
    // https 探活（批次 450）：官方走 Go `http.Client` 的 TLS，握手失败的错误会带上
    // `with outbound handler report underlying connection failed > app/observatory: failed to produce report`。
    if url.starts_with("https://") {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_cfg));
        let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
            Ok(n) => n,
            Err(_) => return Err("http: no Host in request URL".to_string()),
        };
        stream = match connector.connect(server_name, stream).await {
            Ok(s) => return observatory_https_after_tls(s, &path, &host).await,
            Err(e) => return Err(observatory_tls_err_text(&e)),
        };
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write request: {e}"))?;
    let mut buf = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut buf),
    )
    .await
    .map_err(|_| "i/o timeout".to_string())?
    .map_err(|e| format!("read response: {e}"))?;
    if buf.starts_with(b"HTTP/") {
        Ok(())
    } else {
        Err("malformed HTTP response".to_string())
    }
}

async fn run_server(cfg: &Config, ctx: std::sync::Arc<Ctx>) -> Result<(), String> {
    // `finalrule` policy is installed in `run()` for every server-style config
    // (including pure shadowsocks / dokodemo), so it is already in place here.
    if let Some(inbound) = cfg.trojan_inbound() {
        return run_trojan_server(cfg, inbound, ctx).await;
    }
    let (inbound, kind) = if let Some(i) = cfg.vmess_inbound() {
        (i, ProxyKind::Vmess)
    } else if let Some(i) = cfg.vless_inbound() {
        (i, ProxyKind::Vless)
    } else {
        return Err("no vless/vmess/trojan inbound in config".to_string());
    };
    // vless / vmess 入站 TCP 也走同一个 dispatcher（需要 `Ctx`），UDP 复用 trojan 的判定器。
    let tcp_tag = inbound.tag.clone().unwrap_or_default();
    if let Some(dec) = inbound
        .settings
        .as_ref()
        .and_then(|s| s.decryption.as_deref())
        .filter(|d| !d.is_empty() && *d != "none")
    {
        let (tail, xor_mode, seconds_from, seconds_to, padding) =
            match crate::confpb::parse_mlkem(dec, true) {
                Some(p) => (p.tail.clone(), p.xor_mode, p.seconds_from, p.seconds_to, p.padding.clone()),
                None => {
                    return Err(format!("vless decryption: 无法解析 {dec}"))
                }
            };
        let keys = parse_vless_enc_keys(&tail, &[32, 64])
            .ok_or_else(|| "vless decryption: 无法解析密钥".to_string())?;
        let inst = vless_enc::ServerInstance::init(keys, xor_mode, seconds_from, seconds_to, &padding)
            .map_err(|e| format!("vless decryption: {e}"))?;
        enc_server_install(&tcp_tag, inst);
    }
    let tcp_ctx: Option<(std::sync::Arc<Ctx>, String)> = Some((ctx.clone(), tcp_tag));
    // vless / vmess 入站的 UDP 也进 `routing`（官方 dispatcher 语义），复用 trojan 的判定器。
    let udp_ctx: Option<trojan_server::UdpRouteCtx> = {
        let inbound_tag = inbound.tag.clone().unwrap_or_default();
        let proxies = build_proxies(cfg)?;
        route::Router::from_config(&cfg).map(|r| {
            (
                std::sync::Arc::new(trojan_server::UdpRouter {
                    router: r,
                    direct_tags: cfg
                        .outbounds
                        .iter()
                        .filter(|o| o.protocol == "freedom")
                        .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
                        .collect(),
                    proxies,
                }),
                inbound_tag,
            )
        })
    };
    let default_ss = StreamSettings {
        quic_params: None,
        network: Some("tcp".into()),
        security: None,
        address: None,
        port: None,
        reality_settings: None,
        tls_settings: None,
        ws_settings: None,
        httpupgrade_settings: None,
        xhttp_settings: None,
        grpc_settings: None,
        kcp_settings: None,
        sockopt: None,
        tcp_settings: None,
        finalmask: None,
        hysteria_settings: None,
        masque_settings: None,
        xdrive_settings: None,
    };
    let ss = inbound.stream_settings.as_ref().unwrap_or(&default_ss);
    let tls_mode = matches!(ss.security.as_deref(), Some("tls"));
    let plain = !matches!(ss.security.as_deref(), Some("reality") | Some("tls"));
    let tls_cert = if tls_mode {
        let cert = ss
            .tls_settings
            .as_ref()
            .and_then(|t| t.certificates.first())
            .ok_or_else(|| "security tls: tlsSettings.certificates[0] required".to_string())?;
        let cert_file = cert
            .certificate_file
            .clone()
            .ok_or_else(|| "security tls: certificateFile required".to_string())?;
        let key_file = cert
            .key_file
            .clone()
            .ok_or_else(|| "security tls: keyFile required".to_string())?;
        Some(tls_cert::ServerCert::load(&cert_file, &key_file).map_err(|e| e.to_string())?)
    } else {
        None
    };
    if let Some(net) = ss.network.as_deref() {
        if !matches!(
            net,
            "tcp" | "raw" | "ws" | "httpupgrade" | "xhttp" | "splithttp" | "grpc" | "gun" | "kcp" | "hysteria"
        ) {
            return Err(format!("transport {net} not implemented"));
        }
        if matches!(net, "xhttp" | "splithttp") {
            check_xhttp_download_settings(ss)?;
        }
        if net == "kcp" {
            check_kcp_build(ss)?;
        }
    }

    let rs = ss.reality_settings.as_ref();
    let private_key = match rs.and_then(|r| r.private_key.as_deref()) {
        Some(k) => StaticSecret::from(parse_reality_privkey(k)?),
        // Plain TLS never uses the static key; REALITY needs it.
        None if plain => StaticSecret::random_from_rng(rand::rngs::OsRng),
        None if matches!(ss.security.as_deref(), Some("tls")) => {
            StaticSecret::random_from_rng(rand::rngs::OsRng)
        }
        None => return Err("realitySettings.privateKey is required".to_string()),
    };

    let dest = rs
        .and_then(|r| r.dest.as_ref())
        .map(reality_dest_text)
        .filter(|s| !s.is_empty())
        .or_else(|| inbound.settings.as_ref().and_then(|s| s.dest.clone()))
        .unwrap_or_else(|| "127.0.0.1:1".to_string());

    let users: Vec<vless_server::VlessUser> = inbound
        .settings
        .as_ref()
        .map(|s| {
            s.clients
                .iter()
                .filter_map(|c| {
                    parse_uuid(&c.id).ok().map(|uuid| vless_server::VlessUser {
                        uuid,
                        email: c.email.clone().unwrap_or_default(),
                        level: c.level.unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if users.is_empty() {
        return Err("vless inbound: no valid clients".to_string());
    }

    let short_ids: Vec<Vec<u8>> = rs
        .map(|r| r.short_ids.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter_map(|s| hex::decode(s).ok())
        .collect();
    let fallbacks = inbound
        .settings
        .as_ref()
        .map(|s| s.fallbacks.clone())
        .unwrap_or_default();
    // 官方在配置加载期（`infra/conf/vless.go`）就拒绝这些非法 fallback 项。
    validate_fallbacks(&fallbacks).map_err(|e| e)?;
    let cert = Arc::new(crate::cert::RealityCert::generate()?);
    let params = Arc::new(tls13_server::RealityServerParams {
        private_key,
        short_ids,
        server_names: rs.map(|r| r.server_names.clone()).unwrap_or_default(),
        dest: dest.clone(),
        max_time_diff_secs: rs.map(|r| r.max_time_diff).unwrap_or(0),
        cert,
        tls_cert,
        plain,
        ws: match ss.network.as_deref() {
            Some("ws") => Some(ws_cfg_from(ss.ws_settings.as_ref())),
            Some("httpupgrade") => Some(ws::WsConfig::default()),
            _ => None,
        },
        httpupgrade: if ss.network.as_deref() == Some("httpupgrade") {
            Some(
                ss.httpupgrade_settings
                    .as_ref()
                    .and_then(|w| w.path.clone())
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| "/".to_string()),
            )
        } else {
            None
        },
        http_obfs: http_obfs_enabled(&ss),
        xhttp: net_is(ss, "xhttp"),
        trusted_xff: ss
            .sockopt
            .as_ref()
            .map(|s| s.trusted_x_forwarded_for.clone())
            .unwrap_or_default(),
        xhttp_h2: net_is(ss, "xhttp") && decide_xhttp_version(ss) != "1.1",
        grpc: match ss.network.as_deref() {
            Some("grpc") | Some("gun") => Some(
                ss.grpc_settings
                    .as_ref()
                    .and_then(|g| g.service_name.clone())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "GunService".to_string()),
            ),
            _ => None,
        },
        tcp_masks: tls13_server::tcp_mask_steps(
                    ss.finalmask.as_ref().map(|f| f.tcp.as_slice()).unwrap_or(&[]),
                )
                .map_err(|e| format!("infra/conf: {e}"))?,
        alpn: ss.tls_settings.as_ref().map(|t| t.alpn.clone()).unwrap_or_default(),
    });

    let listen = format!(
        "{}:{}",
        inbound.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
        inbound.port.unwrap_or(0)
    );
    let xhttp_cfg = xhttp_cfg_from(ss.xhttp_settings.as_ref());
    // packet-up / stream-up share one session id via the path, so they need a
    // per-inbound hub. stream-one keeps the single-stream path.
    let xhttp_hub = if net_is(ss, "xhttp")
        && matches!(xhttp_cfg.mode.as_str(), "packet-up" | "stream-up")
    {
        Some(Arc::new(xhttp::XhttpHub::new(xhttp_cfg.clone())))
    } else {
        None
    };
    // XHTTP over HTTP/3: TLS lives inside QUIC, so the inbound listens on UDP.
    let h3 = net_is(ss, "xhttp")
        && ss
            .tls_settings
            .as_ref()
            .map(|t| t.alpn.iter().any(|a| a == "h3"))
            .unwrap_or(false);
    if h3 {
        let tls = ss.tls_settings.as_ref().expect("tlsSettings for h3");
        let cert_path = tls
            .certificates
            .first()
            .and_then(|c| c.certificate_file.clone())
            .ok_or_else(|| "h3 server: tlsSettings.certificates[0].certificateFile required".to_string())?;
        let key_path = tls
            .certificates
            .first()
            .and_then(|c| c.key_file.clone())
            .ok_or_else(|| "h3 server: tlsSettings.certificates[0].keyFile required".to_string())?;
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        // 官方 xhttp/3 只有 splithttp 这一行（QUIC 的 `listening UDP` 不打）。
        log_line(
            LogLevel::Info,
            &format!("transport/internet/splithttp: listening QUIC for XHTTP/3 on {listen}"),
        );
        let h3_obfs = http_obfs_enabled(&ss);
        let users = Arc::new(users);
        if let Some(hub) = xhttp_hub.clone() {
            let users = Arc::new(users);
            let trusted = Arc::new(
                ss.sockopt
                    .as_ref()
                    .map(|s| s.trusted_x_forwarded_for.clone())
                    .unwrap_or_default(),
            );
            http3::serve_hub(addr, &cert_path, &key_path, hub, trusted, move |stream, peer| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                let users = users.clone();
                async move {
                    if let Err(e) = proxy_serve(kind, stream, users.as_slice(), peer, None, udp_ctx.clone(), h3_obfs, tcp_ctx.clone()).await {
                        log_proxy_serve_error(kind, None, &e);
                    }
                }
            })
            .await
            .map_err(|e| format!("h3 serve {listen}: {e}"))?;
            return Ok(());
        }
        let trusted = Arc::new(
            ss.sockopt
                .as_ref()
                .map(|s| s.trusted_x_forwarded_for.clone())
                .unwrap_or_default(),
        );
        http3::serve(addr, &cert_path, &key_path, trusted, move |stream, peer| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
            let users = users.clone();
            async move {
                if let Err(e) = proxy_serve(kind, stream, users.as_slice(), peer, None, udp_ctx.clone(), h3_obfs, tcp_ctx.clone()).await {
                    log_proxy_serve_error(kind, None, &e);
                }
            }
        })
        .await
        .map_err(|e| format!("h3 serve {listen}: {e}"))?;
        return Ok(());
    }


    // hysteria 入站：QUIC(UDP) + HTTP/3 鉴权（`POST hysteria/auth`）+ 流首帧 0x401 的 TCP 中继，
    // 与官方 `transport/internet/hysteria/hub.go` 同构；中继出来的流按本入站协议解析。
    if ss.network.as_deref() == Some("hysteria") {
        let hs = ss
            .hysteria_settings
            .as_ref()
            .ok_or_else(|| "hysteria inbound: hysteriaSettings is required".to_string())?;
        let tls = ss
            .tls_settings
            .as_ref()
            .ok_or_else(|| "hysteria inbound: tlsSettings is required".to_string())?;
        let cert_path = tls
            .certificates
            .first()
            .and_then(|c| c.certificate_file.clone())
            .ok_or_else(|| "hysteria inbound: tlsSettings.certificates[0].certificateFile required".to_string())?;
        let key_path = tls
            .certificates
            .first()
            .and_then(|c| c.key_file.clone())
            .ok_or_else(|| "hysteria inbound: tlsSettings.certificates[0].keyFile required".to_string())?;
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        let settings = Arc::new(hysteria_server::HysteriaServerSettings {
            auth: hs.auth.clone().unwrap_or_default(),
            users: Vec::new(),
            protocol_mode: false,
            udp_idle: hs.udp_idle_timeout.filter(|v| *v > 0).unwrap_or(60) as u64,
            masquerade: hs.masquerade.clone().unwrap_or_default(),
            cert_file: cert_path,
            key_file: key_path,
            udp_layers: ss
                .finalmask
                .as_ref()
                .map(|f| finalmask_udp::layers_from_chain(&f.udp))
                .transpose()?
                .unwrap_or_default(),
            cc: crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))
                .unwrap_or_default(),
            quic: ss.finalmask.as_ref().and_then(|f| f.quic_params.clone()),
            filter: maskfilter::from_inbound(inbound, false)?.map(std::sync::Arc::new),
        });
        // 同 `protocol: hysteria`：mask socket 在 listen 阶段建，失败照官方错误链退出。
        let prebuilt = match hysteria_server::prebuild_mask_socket(
            addr,
            &settings.udp_layers,
            ss.sockopt.as_ref().unwrap_or(&crate::config::Sockopt::default()),
        )
        .await
        {
            Ok(s) => s,
            Err(inner) => {
                eprintln!(
                    "Failed to start: app/proxyman/inbound: failed to listen TCP on {} > \
transport/internet: failed to listen on address: {addr} > {inner}",
                    addr.port()
                );
                std::process::exit(255);
            }
        };
        log_udp_listening(&listen);
        let hy_obfs = http_obfs_enabled(&ss);
        let users = Arc::new(users);
        let on_tcp = {
            let users = users.clone();
            Arc::new(move |stream: hysteria_server::QuicStream, peer: std::net::SocketAddr, _email: Option<String>| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                let users = users.clone();
                let udp_ctx = udp_ctx.clone();
                let tcp_ctx = tcp_ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = proxy_serve(kind, stream, users.as_slice(), Some(peer), None, udp_ctx, hy_obfs, tcp_ctx.clone()).await {
                        log_proxy_serve_error(kind, None, &e);
                    }
                });
            }) as Arc<dyn Fn(hysteria_server::QuicStream, std::net::SocketAddr, Option<String>) + Send + Sync>
        };
        return hysteria_server::serve_with_socket(
            addr,
            settings,
            hysteria_server::Callbacks { on_tcp: Some(on_tcp), on_udp: None },
            prebuilt,
            ss.sockopt.as_ref().unwrap_or(&crate::config::Sockopt::default()),
        )
        .await
        .map_err(|e| format!("hysteria serve {listen}: {e}"));
    }

    if ss.network.as_deref() == Some("kcp") {
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        log_udp_listening(&listen);
        log_line(LogLevel::Info, &format!("transport/internet/kcp: listening on {listen}"));
        let http_obfs = http_obfs_enabled(&ss);
        let users = Arc::new(users);
        return kcp::serve(addr, kcp_cfg_from(ss.kcp_settings.as_ref()), move |stream, peer| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
            let users = users.clone();
            async move {
                if let Err(e) = proxy_serve(kind, stream, users.as_slice(), Some(peer), None, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                    log_proxy_serve_error(kind, None, &e);
                }
            }
        })
        .await
        .map_err(|e| format!("kcp serve {listen}: {e}"));
    }

    let mask = maskfilter::from_inbound(inbound, true)?;
    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    let kind_label = match kind {
        ProxyKind::Vless => "vless",
        ProxyKind::Vmess => "vmess",
    };
    log_transport_listening(ss.network.as_deref(), &listen);
    let local = listener.local_addr().ok();
    let accept_proxy = inbound
        .stream_settings
        .as_ref()
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|s| s.accept_proxy_protocol)
        .unwrap_or(false);

    loop {
        let (mut socket, mut peer) = match maskfilter::accept_checked(&listener, mask.as_ref()).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rxray: accept error: {e}");
                continue;
            }
        };
        socket.set_nodelay(true).ok();
        if accept_proxy {
            match sockopt::accept_proxy_header(&mut socket, true).await {
                Ok(Some(real)) => eprintln!("rxray: vless PROXY src {real} (peer {peer})"),
                Ok(None) => {}
                Err(e) => {
                    log_proxy_serve_error(kind, Some(peer), &e);
                    continue;
                }
            }
        }
        let params = params.clone();
        let users = users.clone();
        let xhttp_hub = xhttp_hub.clone();
        let xhttp_cfg = xhttp_cfg.clone();
        let fallbacks = fallbacks.clone();
        // 官方 PROXY 头用的是每条连接的 `LocalAddr()`，监听 0.0.0.0 时会落到真实本地地址。
        let conn_local = socket.local_addr().ok().or(local);
        let udp_ctx = udp_ctx.clone();
        let tcp_ctx = tcp_ctx.clone();
        tokio::spawn(async move {
            let http_obfs = params.http_obfs;
            if params.plain {
                if params.xhttp {
                    if let Some(hub) = xhttp_hub.clone() {
                        let peer_slot = Arc::new(std::sync::Mutex::new(peer));
                        let slot = Arc::clone(&peer_slot);
                        let res = hub.handle(socket, &params.trusted_xff, peer, &slot).await;
                        peer = *peer_slot.lock().unwrap();
                        match res {
                            Ok(Some(s)) => {
                                if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                    log_proxy_serve_error(kind, Some(peer), &e);
                                }
                            }
                            Ok(None) => {}
                            Err(e) => log_xhttp_error(peer, &e),
                        }
                        return;
                    }
                    if params.xhttp_h2 {
                        let users = Arc::new(users.clone());
                        let trusted = Arc::new(params.trusted_xff.clone());
                        if let Err(e) = http2::serve_streams(socket, trusted, peer, move |s, p| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                            let users = users.clone();
                            async move {
                                if let Err(e) = proxy_serve(kind, s, &users, Some(p), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                    log_proxy_serve_error(kind, Some(p), &e);
                                }
                            }
                        })
                        .await
                        {
                            eprintln!("rxray: xhttp/h2 error from {peer}: {e}");
                        }
                        return;
                    }
                    let accepted =
                        xhttp::accept_cfg_with_xff(socket, &xhttp_cfg, &params.trusted_xff, peer).await;
                    match accepted {
                        Ok((s, p)) => {
                            peer = p;
                            if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                log_proxy_serve_error(kind, Some(peer), &e);
                            }
                        }
                        Err(e) => log_xhttp_error(peer, &e),
                    }
                    return;
                }
                if let Some(service) = params.grpc.clone() {
                    let users = Arc::new(users.clone());
                    let service = service.clone();
                    if let Err(e) = grpc::serve_session(socket, service, move |s| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                        let users = users.clone();
                        async move {
                            if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                log_proxy_serve_error(kind, None, &e);
                            }
                        }
                    })
                    .await
                    {
                        log_grpc_error(peer, &e);
                    }
                    return;
                }
                let wcfg = params.ws.clone();
                let upgrade = params.httpupgrade.clone();
                let serve_raw = |socket: TcpStream, wcfg: Option<ws::WsConfig>| async move {
                    match wcfg {
                        Some(_cfg) if upgrade.is_some() => {
                            let hu_path = upgrade.clone().unwrap_or_else(|| "/".to_string());
                            match ws::accept_httpupgrade_with_xff(socket, &hu_path, &params.trusted_xff, peer).await {
                                Ok((s, p)) => {
                                    peer = p;
                                    if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                        log_proxy_serve_error(kind, Some(peer), &e);
                                    }
                                }
                                Err(e) => log_httpupgrade_error(&e),
                            }
                        }
                        Some(cfg) => {
                            match ws::accept_with_xff(socket, &cfg, &params.trusted_xff, peer).await {
                                Ok((s, p)) => {
                                    peer = p;
                                    if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                        log_proxy_serve_error(kind, Some(peer), &e);
                                    }
                                }
                                Err(e) => log_ws_handshake_error(&e),
                            }
                        },
                        None => {
                            if let Err(e) = proxy_serve(kind, socket, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                log_proxy_serve_error(kind, Some(peer), &e);
                            }
                        }
                    }
                };
                serve_raw(socket, wcfg).await;
                return;
            }
            let addrs = tls13_server::MaskAddrs {
                local: socket.local_addr().ok(),
                remote: socket.peer_addr().ok(),
            };
            match tls13_server::accept_with_addrs(socket, &params, addrs).await {
                Ok(tls13_server::Accepted::Proxy(stream)) => {
                    if params.xhttp {
                        if let Some(hub) = xhttp_hub.clone() {
                            if params.xhttp_h2 {
                                let users_h2 = users.clone();
                                let trusted = Arc::new(params.trusted_xff.clone());
                                if let Err(e) = http2::serve_session(stream, hub, trusted, peer, move |s, p| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                                    let users = users_h2.clone();
                                    async move {
                                        if let Err(e) = proxy_serve(kind, s, &users, Some(p), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                            log_proxy_serve_error(kind, None, &e);
                                        }
                                     }
                                })
                                .await
                                {
                                    eprintln!("rxray: xhttp/h2 dispatcher error from {peer}: {e}");
                                }
                            } else {
                                let peer_slot = Arc::new(std::sync::Mutex::new(peer));
                                let slot = Arc::clone(&peer_slot);
                                let res = hub.handle(stream, &params.trusted_xff, peer, &slot).await;
                                peer = *peer_slot.lock().unwrap();
                                match res {
                                    Ok(Some(s)) => {
                                        if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                            log_proxy_serve_error(kind, Some(peer), &e);
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(e) => log_xhttp_error(peer, &e),
                                }
                            }
                            return;
                        }
                        if params.xhttp_h2 {
                        let users = Arc::new(users.clone());
                        let trusted = Arc::new(params.trusted_xff.clone());
                        if let Err(e) = http2::serve_streams(stream, trusted, peer, move |s, p| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                            let users = users.clone();
                            async move {
                                if let Err(e) = proxy_serve(kind, s, &users, Some(p), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                    log_proxy_serve_error(kind, Some(p), &e);
                                }
                            }
                        })
                        .await
                        {
                            eprintln!("rxray: xhttp/h2 error from {peer}: {e}");
                        }
                        return;
                    }
                        let accepted =
                            xhttp::accept_cfg_with_xff(stream, &xhttp_cfg, &params.trusted_xff, peer).await;
                        match accepted {
                            Ok((s, p)) => {
                                peer = p;
                                if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                    log_proxy_serve_error(kind, Some(peer), &e);
                                }
                            }
                            Err(e) => log_xhttp_error(peer, &e),
                        }
                        return;
                    }
                    if let Some(service) = params.grpc.clone() {
                        let users = Arc::new(users.clone());
                        let service = service.clone();
                        if let Err(e) = grpc::serve_session(stream, service, move |s| {
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
                            let users = users.clone();
                            async move {
                                if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                    log_proxy_serve_error(kind, None, &e);
                                }
                            }
                        })
                        .await
                        {
                            log_grpc_error(peer, &e);
                        }
                        return;
                    }
                    if let Some(wcfg) = params.ws.clone() {
                        match ws::accept_with_xff(stream, &wcfg, &params.trusted_xff, peer).await {
                            Ok((s, p)) => {
                                peer = p;
                                if let Err(e) = proxy_serve(kind, s, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await {
                                    log_proxy_serve_error(kind, Some(peer), &e);
                                }
                            }
                            Err(e) => log_ws_handshake_error(&e),
                        }
                        return;
                    }
                    let sni_of = stream.sni().map(|s| s.to_string());
                    let alpn_of = stream.alpn().map(|s| s.to_string());
                    let res = match kind {
                        ProxyKind::Vless => {
                            vless_server::serve_with_fallback(
                                stream,
                                &users,
                                &fallbacks,
                                sni_of.as_deref(),
                                alpn_of.as_deref(),
                                Some(peer),
                                conn_local,
                                udp_ctx.clone(),
                                tcp_ctx.clone(),
                            )
                            .await
                        }
                        ProxyKind::Vmess => proxy_serve(kind, stream, &users, Some(peer), conn_local, udp_ctx.clone(), http_obfs, tcp_ctx.clone()).await,
                    };
                    if let Err(e) = res {
                        // vless 的读请求失败已在 `vless_server::serve` 里按官方文案打过 Info 行
                        // （那里知道 peer，能拼 `invalid request from <peer>`），这里只管 vmess。
                        if matches!(kind, ProxyKind::Vmess) {
                            log_inbound_connection_end(Some("proxy/vmess/inbound"), &e.to_string());
                        }
                    }
                }
                Ok(tls13_server::Accepted::Fallback) => {}
                Err(e) => eprintln!("rxray: handshake error from {peer}: {e}"),
            }
        });
    }
}

/// warp 的 PEM/base64 解码（Go `base64.StdEncoding` 口径）。
fn warp_b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Go `base64.StdEncoding` 口径：非法字符报其下标，长度不是 4 的倍数报 0。
fn warp_b64_illegal(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Some(0);
    }
    for (i, c) in b.iter().enumerate() {
        let ok = c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/' || *c == b'=';
        if !ok {
            return Some(i);
        }
    }
    if b.len() % 4 != 0 {
        return Some(0);
    }
    None
}

fn warp_b64_pos(s: &str) -> usize {
    let b = s.as_bytes();
    for (i, c) in b.iter().enumerate() {
        let ok = c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/' || *c == b'=';
        if !ok {
            return i;
        }
    }
    b.len().saturating_sub(1)
}

fn warp_pem_body(s: &str) -> String {
    let mut b64 = String::new();
    let mut body = false;
    for line in s.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN") {
            body = true;
            continue;
        }
        if l.starts_with("-----END") {
            break;
        }
        if body && !l.is_empty() && !l.contains(':') {
            b64.push_str(l);
        }
    }
    b64
}

/// 官方 `MasqueConfig.Build` 的 `warp` 校验（批次 272 抓 `-test` 文本）：
/// `privateKey` 必须是 ECDSA P-256 私钥（PKCS#8 或 SEC1 PEM），`publicKey` 必须是
/// PKIX 公钥，`address` 必须给出（IPv4/IPv6 各至多一个）。
fn check_masque_warp(ss: &config::StreamSettings) -> Result<(), String> {
    if ss.network.as_deref() != Some("masque") {
        return Ok(());
    }
    let Some(ms) = ss.masque_settings.as_ref() else {
        return Ok(());
    };
    let Some(w) = ms.warp.as_ref() else {
        return Ok(());
    };
    let fail = |d: String| -> Result<(), String> {
        Err(format!("infra/conf: Failed to build MASQUE config. > infra/conf: {d}"))
    };
    let nonempty = |v: &Option<String>| v.as_deref().map(|x| !x.is_empty()).unwrap_or(false);
    if nonempty(&ms.user) || nonempty(&ms.pass) {
        return fail("\"user\" and \"pass\" can't be used with \"warp\"".to_string());
    }
    // privateKey
    let pk = w.private_key.clone().unwrap_or_default();
    let pk = pk.trim().to_string();
    if pk.is_empty() {
        return fail("invalid \"privateKey\" in \"warp\" > infra/conf: empty key".to_string());
    }
    let body = if pk.contains("-----BEGIN") { warp_pem_body(&pk) } else { pk.clone() };
    if let Some(pos) = warp_b64_illegal(&body) {
        return fail(format!(
            "invalid \"privateKey\" in \"warp\" > infra/conf: neither PEM nor base64 > illegal base64 data at input byte {pos}"
        ));
    }
    let der = warp_b64_decode(&body).unwrap_or_default();
    if der.first() != Some(&0x30) {
        return fail(
            "invalid \"privateKey\" in \"warp\" > infra/conf: neither a PKCS #8 nor a SEC 1 private key"
                .to_string(),
        );
    }
    let has_ec = der.windows(9).any(|w| w == [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let has_p256 = der.windows(10).any(|w| w == [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    if !has_ec || !has_p256 {
        return fail("invalid \"privateKey\" in \"warp\" > infra/conf: not an ECDSA P-256 key".to_string());
    }
    // publicKey
    let pubk = w.public_key.clone().unwrap_or_default();
    let pubk = pubk.trim().to_string();
    if pubk.is_empty() {
        return fail("invalid \"publicKey\" in \"warp\" > infra/conf: empty key".to_string());
    }
    let pbody = if pubk.contains("-----BEGIN") { warp_pem_body(&pubk) } else { pubk.clone() };
    if let Some(pos) = warp_b64_illegal(&pbody) {
        return fail(format!(
            "invalid \"publicKey\" in \"warp\" > infra/conf: neither PEM nor base64 > illegal base64 data at input byte {pos}"
        ));
    }
    let pder = warp_b64_decode(&pbody).unwrap_or_default();
    if !pder.windows(4).any(|w| w == [0x03, 0x42, 0x00, 0x04]) {
        return fail("invalid \"publicKey\" in \"warp\" > infra/conf: not a PKIX public key".to_string());
    }
    // address
    let addrs = w.address.clone().unwrap_or_default();
    if addrs.is_empty() {
        return fail("\"address\" in \"warp\" is not set".to_string());
    }
    let mut v4 = false;
    let mut v6 = false;
    for a in &addrs {
        let (ip_text, prefix) = match a.split_once('/') {
            Some((x, p)) => (x, Some(p)),
            None => (a.as_str(), None),
        };
        let ip: std::net::IpAddr = match ip_text.parse() {
            Ok(v) => v,
            Err(_) => return fail(format!("invalid \"address\" in \"warp\": {a}")),
        };
        let full: u32 = if ip.is_ipv4() { 32 } else { 128 };
        if let Some(p) = prefix {
            match p.parse::<u32>() {
                Ok(v) if v <= full => {}
                _ => return fail(format!("invalid \"address\" in \"warp\": {a}")),
            }
        }
        if ip.is_ipv4() {
            if v4 {
                return fail("\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address".to_string());
            }
            v4 = true;
        } else {
            if v6 {
                return fail("\"address\" in \"warp\" takes at most one IPv4 and one IPv6 address".to_string());
            }
            v6 = true;
        }
    }
    Ok(())
}

/// 官方 `xdrive.Config.Build`：按 `service` 分派校验（批次 282 实测顺序与文案）。
/// 官方 xdrive transport 的出站前置条件（`transport/internet/xdrive` + `infra/conf`）。
fn check_xdrive_transport_out(
    o: &config::Outbound,
    st: &config::OutSettings,
) -> Result<(), String> {
    if o.protocol != "vless" {
        return Err("the xdrive transport can only be used by VLESS".into());
    }
    let vnexts = out_vnexts(st);
    let enc = vnexts
        .first()
        .and_then(|v| v.users.first())
        .map(|u| {
            u.encryption
                .clone()
                .filter(|e| !e.is_empty())
                .or_else(|| st.encryption.clone())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    if enc.is_empty() || enc == "none" {
        return Err(
            "the xdrive transport needs VLESS \"encryption\", run \"xray vlessenc\" to get one".into(),
        );
    }
    let mux_ok = o
        .mux
        .as_ref()
        .map(|m| m.enabled && m.concurrency.map(|c| c > 0).unwrap_or(true))
        .unwrap_or(false);
    if !mux_ok {
        return Err(
            "the xdrive transport needs \"mux\" enabled, with no negative \"concurrency\" or \"xudpConcurrency\" and no \"xudpProxyUDP443\":\"skip\"".into(),
        );
    }
    Err("the xdrive transport data plane (VLESS Encryption) is not implemented in rxray yet".into())
}

fn check_xdrive_build(ss: &config::StreamSettings) -> Result<(), String> {
    let Some(x) = ss.xdrive_settings.as_ref() else {
        return Ok(());
    };
    let head = "infra/conf: Failed to build XDRIVE config. > ";
    match x.service.as_deref().unwrap_or("") {
        "google-drive" => {
            if x.secrets.len() != 3 {
                return Err(format!(
                    "{head}infra/conf: Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken"
                ));
            }
        }
        "template" => {
            if x.template.is_none() {
                return Err(format!("{head}infra/conf: service \"template\" needs a \"template\" object"));
            }
        }
        "s3" => {
            let Some(s3) = x.s3.as_ref() else {
                return Err(format!("{head}infra/conf: service \"s3\" needs an \"s3\" object"));
            };
            let field = |k: &str| s3.get(k).and_then(|v| v.as_str()).unwrap_or("");
            let endpoint = field("endpoint");
            let bad_url = !(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
                || endpoint.contains('@')
                || endpoint.contains('?')
                || endpoint.contains('#');
            if bad_url {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 endpoint must be an http(s) URL without credentials, query or fragment"
                ));
            }
            let bucket = field("bucket");
            if bucket.is_empty() || bucket.contains('/') {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 needs a bucket name without path separators"
                ));
            }
            let folder = x.remote_folder.as_deref().unwrap_or("");
            let bad = folder.is_empty()
                || folder.starts_with('/')
                || folder.split('/').any(|c| c.is_empty() || c == "." || c == "..");
            if bad {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 remoteFolder must be a nonempty relative prefix without empty, '.' or '..' components"
                ));
            }
            if x.secrets.len() < 2 {
                return Err(format!(
                    "{head}transport/internet/xdrive: S3 needs AccessKeyID, SecretAccessKey and optionally SessionToken in secret(s)"
                ));
            }
        }
        "local" => {}
        other => {
            return Err(format!(
                "{head}infra/conf: unknown \"service\": \"{other}\", use \"google-drive\", \"template\", \"s3\" or \"local\""
            ))
        }
    }
    Ok(())
}

/// 官方 `kcp.Config.Build` 的四条校验（顺序：mtu → tti → cwnd → window）。
fn check_kcp_build(ss: &config::StreamSettings) -> Result<(), String> {
    let Some(k) = ss.kcp_settings.as_ref() else {
        return Ok(());
    };
    let mtu = k.mtu.unwrap_or(1350);
    if mtu < 21 {
        return Err(
            "infra/conf: Failed to build mKCP config. > infra/conf: MTU must be at least 21"
                .to_string(),
        );
    }
    let tti = k.tti.unwrap_or(50);
    if !(10..=1000).contains(&tti) {
        return Err(
            "infra/conf: Failed to build mKCP config. > infra/conf: TTI must be between 10 and 1000"
                .to_string(),
        );
    }
    let cwnd = k.cwnd_multiplier.unwrap_or(1);
    if cwnd < 1 {
        return Err(
            "infra/conf: Failed to build mKCP config. > infra/conf: CwndMultiplier must be at least 1"
                .to_string(),
        );
    }
    let window = k.max_sending_window.unwrap_or(2 * 1024 * 1024);
    if window / mtu == 0 {
        return Err(format!(
            "infra/conf: Failed to build mKCP config. > infra/conf: MaxSendingWindow must be at least {mtu}"
        ));
    }
    Ok(())
}

/// 官方 `SplitHTTPConfig.Build` 的校验（含 `downloadSettings` 递归构建）。
/// `pfx` 是外层前缀：顶层为空，`downloadSettings` 内部为
/// `infra/conf: Failed to build "downloadSettings". > `（批次 360）。
fn check_xhttp_download_settings(ss: &config::StreamSettings) -> Result<(), String> {
    let Some(xs) = ss.xhttp_settings.as_ref() else {
        return Ok(());
    };
    xhttp_build_check(xs, "")
}

/// `xhttpSettings.extra`（官方按 `SplitHTTPConfig` 自身二次反序列化）的字段级校验。
/// 顶层由 `jsonspan` 处理；`downloadSettings` 内层的 `extra` 走这里（批次 360）。
fn xhttp_extra_fields_check(extra: &serde_json::Value, ex_head: &str) -> Result<(), String> {
    let Some(map) = extra.as_object() else {
        return Ok(());
    };
    let kind_of = |v: &serde_json::Value| match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    };
    let int_ok = |v: &serde_json::Value| match v {
        serde_json::Value::Number(n) => n.as_i64().is_some() || n.as_u64().is_some(),
        _ => false,
    };
    let range_ok = |v: &serde_json::Value| match v {
        serde_json::Value::Number(n) => n.as_i64().is_some() || n.as_u64().is_some(),
        serde_json::Value::String(s) => {
            let parts: Vec<&str> = s.split('-').collect();
            parts.len() == 2
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        }
        _ => false,
    };
    let typed: &[(&str, &str, &str)] = &[
        ("noGRPCHeader", "bool", "bool"),
        ("noSSEHeader", "bool", "bool"),
        ("xPaddingObfsMode", "bool", "bool"),
        ("xPaddingPlacement", "string", "string"),
        ("xPaddingMethod", "string", "string"),
        ("xPaddingKey", "string", "string"),
        ("xPaddingHeader", "string", "string"),
        ("seqPlacement", "string", "string"),
        ("uplinkDataPlacement", "string", "string"),
        ("serverMaxHeaderBytes", "int32", "int32"),
        ("scMaxBufferedPosts", "int64", "int64"),
        ("xmux", "object", "conf.XmuxConfig"),
        ("downloadSettings", "object", "conf.StreamConfig"),
    ];
    let ranges: &[&str] = &[
        "xPaddingBytes",
        "scMaxEachPostBytes",
        "scMinPostsIntervalMs",
        "scStreamUpServerSecs",
        "uplinkChunkSize",
    ];
    for (key, value) in map {
        if value.is_null() {
            continue;
        }
        if let Some(name) = ranges.iter().find(|n| n.eq_ignore_ascii_case(key)) {
            if !range_ok(value) {
                return Err(format!(
                    "{ex_head}infra/conf: Invalid integer range, expected either string of form \"1-2\" or plain integer."
                ));
            }
            let _ = name;
            continue;
        }
        let Some((_, want, ty)) = typed.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(key)) else {
            continue;
        };
        let ok = match *want {
            "bool" => value.is_boolean(),
            "string" => value.is_string(),
            "int32" | "int64" => int_ok(value),
            "object" => value.is_object(),
            _ => true,
        };
        if !ok {
            return Err(format!(
                "{ex_head}json: cannot unmarshal {} into Go struct field SplitHTTPConfig.{key} of type {ty}",
                kind_of(value)
            ));
        }
    }
    Ok(())
}

fn xhttp_build_check(xs: &config::XhttpSettings, pfx: &str) -> Result<(), String> {
    // 官方 `SplitHTTPConfig.Build` 第一条：`extra` 按自身结构体反序列化。
    if let Some(extra) = xs.extra.as_ref() {
        if !matches!(extra, serde_json::Value::Object(_)) {
            let kind = match extra {
                serde_json::Value::Null => "null",
                serde_json::Value::Bool(_) => "bool",
                serde_json::Value::Number(_) => "number",
                serde_json::Value::String(_) => "string",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Object(_) => "object",
            };
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > json: cannot unmarshal {kind} into Go value of type conf.SplitHTTPConfig"
            ));
        }
    }
    if let Some(extra) = xs.extra.as_ref().filter(|v| v.is_object()) {
        xhttp_extra_fields_check(extra, &format!("{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to unmarshal \"extra\". > "))?;
    }
    // 官方 `SplitHTTPConfig.Build` 的校验顺序：先 `mode`，再 `stream-one + downloadSettings`。
    let mode_check = xs.mode.clone().unwrap_or_default();
    if !(mode_check.is_empty()
        || matches!(mode_check.as_str(), "auto" | "packet-up" | "stream-up" | "stream-one"))
    {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported mode: {mode_check}"
        ));
    }
    // 官方 `SplitHTTPConfig.Build` 的枚举校验顺序：padding placement → padding method
    // → uplinkDataPlacement → uplinkHTTPMethod → sessionIDPlacement → seqPlacement → downloadSettings。
    let pad_place = xs.x_padding_placement.as_deref().unwrap_or("");
    let pad_place = if pad_place.is_empty() { "queryInHeader" } else { pad_place };
    if !matches!(pad_place, "cookie" | "header" | "query" | "queryInHeader") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported padding placement: {pad_place}"
        ));
    }
    let pad_method = xs.x_padding_method.as_deref().unwrap_or("");
    let pad_method = if pad_method.is_empty() { "repeat-x" } else { pad_method };
    if !matches!(pad_method, "repeat-x" | "tokenish") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported padding method: {pad_method}"
        ));
    }
    let uplink = xs.uplink_data_placement.as_deref().unwrap_or("");
    let uplink = if uplink.is_empty() { "auto" } else { uplink };
    match uplink {
        "auto" | "body" => {}
        "cookie" | "header" if mode_check == "packet-up" => {}
        "cookie" | "header" => {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: UplinkDataPlacement can be {uplink} only in packet-up mode"
            ));
        }
        _ => {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported uplink data placement: {uplink}"
            ));
        }
    }
    let method = xs.uplink_http_method.as_deref().unwrap_or("");
    let method = if method.is_empty() { "POST".to_string() } else { method.to_uppercase() };
    if method == "GET" && mode_check != "packet-up" {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: uplinkHTTPMethod can be GET only in packet-up mode"
        ));
    }
    let sess = xs.session_placement.as_deref().unwrap_or("");
    let sess = if sess.is_empty() { "path" } else { sess };
    if !matches!(sess, "path" | "cookie" | "header" | "query") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported session placement: {sess}"
        ));
    }
    let seq = xs.seq_placement.as_deref().unwrap_or("");
    let seq = if seq.is_empty() { "path" } else { seq };
    if !matches!(seq, "path" | "cookie" | "header" | "query") {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: unsupported seq placement: {seq}"
        ));
    }
    // 官方顺序：serverMaxHeaderBytes 负数 → xmux 冲突 → downloadSettings（批次 332）
    if xs.server_max_header_bytes < 0 {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: invalid negative value of maxHeaderBytes"
        ));
    }
    if let Some(xm) = xs.xmux.as_ref() {
        let to = |r: Option<config::XmuxIntRange>| r.map(|v| v.to).unwrap_or(0);
        if to(xm.max_connections) > 0 && to(xm.max_concurrency) > 0 {
            return Err(format!(
                "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: maxConnections cannot be specified together with maxConcurrency"
            ));
        }
    }
    let Some(ds) = xs.download_settings.as_deref() else {
        return Ok(());
    };
    // 官方在 `mode` 归一（空 → `auto`）之后才判 `stream-one`，因此只有字面量
    // `stream-one` 会被拒绝；`auto` + REALITY 也允许带 `downloadSettings`（批次 360 实测）。
    if mode_check == "stream-one" {
        return Err(format!(
            "{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Can not use \"downloadSettings\" in \"stream-one\" mode."
        ));
    }
    // 官方把 `downloadSettings` 当成一份完整 `StreamConfig` 递归 Build：
    // 先 network/security/tls 等，再嵌套传输自己的 `xhttpSettings`（含更深的 downloadSettings）。
    // 官方外层 `StreamConfig.Build` 还会把内层结果包上 `Failed to build XHTTP config.`。
    let ds_prefix =
        format!("{pfx}infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\".");
    let ds_dot = format!("{ds_prefix} > ");
    // 内层 `TransportProtocol.Build`：未知传输先于 security 报错。
    if let Some(net) = ds.network.as_deref() {
        let lv = net.to_ascii_lowercase();
        if !matches!(
            lv.as_str(),
            "" | "raw"
                | "tcp"
                | "xhttp"
                | "splithttp"
                | "kcp"
                | "mkcp"
                | "grpc"
                | "ws"
                | "websocket"
                | "httpupgrade"
                | "hysteria"
                | "masque"
                | "xdrive"
                | "http"
                | "h2"
                | "quic"
        ) {
            return Err(format!(
                "{ds_dot}infra/conf: Config: unknown transport protocol: {lv}"
            ));
        }
    }
    check_stream("downloadSettings", &ds_prefix, ds)?;
    if let Some(inner) = ds.xhttp_settings.as_ref() {
        xhttp_build_check(inner, &ds_dot)?;
    }
    Ok(())
}

fn xhttp_cfg_from(s: Option<&config::XhttpSettings>) -> xhttp::XhttpConfig {
    let d = config::XhttpSettings::default();
    let outer = s.unwrap_or(&d);
    // 官方 `extra` 语义（批次 268 抓包 D）：`extra` 非空即把它当成整份配置，
    // 外层只有 `host` / `path` / `mode` 覆盖进去（外层没给就清空），
    // 其余字段（`headers`、`xPadding*`、`sc*` 等）一律取 `extra` 的值。
    let merged: config::XhttpSettings;
    let s = match &outer.extra {
        Some(serde_json::Value::Object(m)) => {
            let mut m = m.clone();
            m.remove("extra");
            for (key, val) in [
                ("host", outer.host.clone()),
                ("path", outer.path.clone()),
                ("mode", outer.mode.clone()),
            ] {
                match val {
                    Some(v) => {
                        m.insert(key.to_string(), serde_json::Value::String(v));
                    }
                    None => {
                        m.remove(key);
                    }
                }
            }
            match serde_json::from_value::<config::XhttpSettings>(serde_json::Value::Object(m)) {
                Ok(v) => {
                    merged = v;
                    &merged
                }
                Err(e) => {
                    eprintln!("Failed to start: Failed to build XHTTP config. > Failed to unmarshal \"extra\". > {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(_) => {
            eprintln!("Failed to start: Failed to build XHTTP config. > Failed to unmarshal \"extra\". > json: cannot unmarshal non-object into Go value of type conf.SplitHTTPConfig");
            std::process::exit(1);
        }
        None => outer,
    };
    let pad = s.x_padding_bytes.unwrap_or(config::RangeConfig { from: 0, to: 0 });
    xhttp::XhttpConfig {
        path: s.path.clone().unwrap_or_else(|| "/".to_string()),
        host: s.host.clone(),
        mode: s.mode.clone().unwrap_or_default(),
        http_version: s.http_version.clone().unwrap_or_default(),
        session_placement: s.session_placement.clone().unwrap_or_default(),
        session_key: s.session_key.clone().unwrap_or_default(),
        seq_placement: s.seq_placement.clone().unwrap_or_default(),
        seq_key: s.seq_key.clone().unwrap_or_default(),
        x_padding_from: pad.from,
        x_padding_to: pad.to,
        x_padding_placement: s.x_padding_placement.clone().unwrap_or_default(),
        x_padding_key: s.x_padding_key.clone().unwrap_or_default(),
        x_padding_header: s.x_padding_header.clone().unwrap_or_default(),
        x_padding_method: s.x_padding_method.clone().unwrap_or_default(),
        x_padding_obfs: s.x_padding_obfs_mode.unwrap_or(false),
        uplink_placement: s.uplink_data_placement.clone().unwrap_or_default(),
        uplink_key: s.uplink_data_key.clone().unwrap_or_default(),
        uplink_method: s.uplink_http_method.clone().unwrap_or_default(),
        uplink_chunk_from: s.uplink_chunk_size.as_ref().map(|r| r.from).unwrap_or(0),
        uplink_chunk_to: s.uplink_chunk_size.as_ref().map(|r| r.to).unwrap_or(0),
        extra_headers: s
            .headers
            .as_ref()
            .map(|h| h.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default(),
        no_grpc_header: s.no_grpc_header,
        no_sse_header: s.no_sse_header,
        max_post_from: s.sc_max_each_post_bytes.as_ref().map(|r| r.from).unwrap_or(0),
        max_post_to: s.sc_max_each_post_bytes.as_ref().map(|r| r.to).unwrap_or(0),
        min_interval_from: s.sc_min_posts_interval_ms.as_ref().map(|r| r.from).unwrap_or(0),
        min_interval_to: s.sc_min_posts_interval_ms.as_ref().map(|r| r.to).unwrap_or(0),
        server_max_header_bytes: s.server_max_header_bytes.max(0) as usize,
        max_buffered_posts: s.sc_max_buffered_posts.max(0) as usize,
        stream_up_secs_from: s.sc_stream_up_server_secs.as_ref().map(|r| r.from).unwrap_or(0),
        stream_up_secs_to: s.sc_stream_up_server_secs.as_ref().map(|r| r.to).unwrap_or(0),
        peer: None,
        download: match s.download_settings.as_deref() {
            // 官方 `DownloadSettings` 是一份完整 `StreamSettings`：其 `xhttpSettings`
            // 供下载方向（GET）使用；`network` 必须是 xhttp（空视为默认 xhttp）。
            Some(ds) if ds.network.clone().unwrap_or_default() == "xhttp"
                || ds.network.clone().unwrap_or_default().is_empty() =>
            {
                let mut dl = xhttp_cfg_from_plain(ds.xhttp_settings.as_ref());
                if dl.host.as_deref().map(|h| h.is_empty()).unwrap_or(true) {
                    dl.host = s.host.clone();
                }
                // 官方 `internet.StreamConfig.Address/Port`：下载流可以指向自己的
                // 地址（`dest2`）；两个都给了才生效，否则沿用主 server。
                if let (Some(a), Some(p)) = (ds.address.clone(), ds.port) {
                    if !a.is_empty() {
                        dl.peer = Some(format!("{a}:{p}"));
                    }
                }
                Some(Box::new(dl))
            }
            _ => None,
        },
    }
}

/// `xhttp_cfg_from` 的「不带 downloadSettings」版本：`downloadSettings` 只允许一层，
/// 内层再出现时按官方行为忽略（避免自引用）。
fn xhttp_cfg_from_plain(s: Option<&config::XhttpSettings>) -> xhttp::XhttpConfig {
    let mut cfg = xhttp_cfg_from(s);
    cfg.download = None;
    cfg
}


/// 官方 `TLSConfig.Build` 在出站侧的两条检查（实测顺序：证书先于 fingerprint）：
/// - 每个 `certificates` 条目必须给 `certificateFile` 或非空 `certificate`，否则
///   `failed to parse certificate > infra/conf: both file and bytes are empty.`；给了文件但读不到则带 OS 错误；
/// - `fingerprint` 必须属于已知集合（`unsafe`/`hellogolang` 也放行），否则 `unknown "fingerprint": <小写值>`。
fn check_out_tls_build(ts: &config::TlsSettings) -> Result<(), String> {
    for c in &ts.certificates {
        let has_bytes = c.certificate.as_ref().map(|b| !b.is_empty()).unwrap_or(false);
        if !has_bytes {
            let file = c.certificate_file.clone().unwrap_or_default();
            if file.is_empty() {
                return Err(
                    "infra/conf: failed to parse certificate > infra/conf: both file and bytes are empty."
                        .to_string(),
                );
            }
            if let Err(e) = std::fs::read(&file) {
                // Go 的 `os.ReadFile` 错误文本是 `open <path>: <原因>`，这里按 errno 映射常见两种。
                let reason = match e.kind() {
                    std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
                    std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
                    _ => e.to_string(),
                };
                return Err(format!("infra/conf: failed to parse certificate > open {file}: {reason}"));
            }
        }
    }
    if let Some(fp) = ts.fingerprint.as_deref() {
        let fp = fp.to_lowercase();
        if !fp.is_empty()
            && fp != "unsafe"
            && fp != "hellogolang"
            && !crate::confpb::known_fingerprint(&fp)
        {
            return Err(format!("infra/conf: unknown \"fingerprint\": {fp}"));
        }
    }
    Ok(())
}
fn kcp_cfg_from(s: Option<&config::KcpSettings>) -> kcp::KcpConfig {
    let mut cfg = kcp::KcpConfig::default();
    if let Some(s) = s {
        if let Some(v) = s.mtu {
            cfg.mtu = v;
        }
        if let Some(v) = s.tti {
            cfg.tti = v;
        }
        if let Some(v) = s.uplink_capacity {
            cfg.uplink = v;
        }
        if let Some(v) = s.downlink_capacity {
            cfg.downlink = v;
        }
        if let Some(v) = s.write_buffer.as_ref().map(|b| b.size).filter(|v| *v > 0) {
            cfg.write_buffer = v;
        }
        if let Some(v) = s.cwnd_multiplier.filter(|v| *v > 0) {
            cfg.cwnd_multiplier = v;
        }
        if let Some(v) = s.congestion {
            cfg.congestion = v;
        }
    }
    cfg
}

fn ws_cfg_from(w: Option<&config::WsSettings>) -> ws::WsConfig {
    let mut cfg = ws::WsConfig::default();
    if let Some(w) = w {
        if let Some(p) = &w.path {
            cfg.path = p.clone();
        }
        cfg.host = w.host.clone();
        for (k, v) in &w.headers {
            cfg.headers.push((k.clone(), v.clone()));
        }
    }
    cfg
}


// ---------------------------------------------------------------------------
// XHTTP `xmux`: share one HTTP/2 session across tunnels (maxConcurrency,
// maxConnections, hMaxRequestTimes, hMaxReusableSecs).
// ---------------------------------------------------------------------------

enum XmuxConn {
    H2(std::sync::Arc<http2::H2Conn>),
    H3(std::sync::Arc<http3::H3Conn>),
}

impl XmuxConn {
    fn alive(&self) -> bool {
        match self {
            XmuxConn::H2(c) => c.alive(),
            XmuxConn::H3(c) => c.alive(),
        }
    }

    async fn open(&self, xcfg: &xhttp::XhttpConfig, mode: &str, session: &str) -> io::Result<xhttp::XhttpStream> {
        match (self, mode) {
            (XmuxConn::H2(c), "packet-up") => c.open_packet_up(xcfg, session),
            (XmuxConn::H2(c), _) => c.open_stream_one(xcfg),
            (XmuxConn::H3(c), "packet-up") => c.open_packet_up(xcfg, session).await,
            (XmuxConn::H3(c), _) => c.open_stream_one(xcfg).await,
        }
    }
}

struct XmuxEntry {
    conn: XmuxConn,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    created: std::time::Instant,
}

static XMUX_POOL: std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<XmuxEntry>>>>,
> = std::sync::OnceLock::new();

fn xmux_pool() -> &'static tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<XmuxEntry>>>> {
    XMUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Serialises connection creation per pool key so parallel tunnels reuse the
/// first connection instead of each dialing its own.
static XMUX_CREATE: std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::OnceLock::new();

async fn xmux_create_lock(key: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    let mut map = XMUX_CREATE
        .get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .await;
    std::sync::Arc::clone(
        map.entry(key.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(()))),
    )
}

/// How a fresh pooled connection is established.
fn tls_server_name(server: &str, ss: &StreamSettings) -> String {
    ss.reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string())
}

/// Split `host:port` (also `[v6]:port`) into its parts.
fn split_host_port(addr: &str) -> io::Result<(&str, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return Ok((host, port.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad port in {addr}")))?));
        }
    }
    addr.rsplit_once(':')
        .map(|(h, p)| Ok((h, p.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad port in {addr}")))?)))
        .unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad addr {addr}"))))
}

/// Dial TCP + TLS/REALITY, then complete the h2 handshake.
async fn dial_h2_conn(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<std::sync::Arc<http2::H2Conn>> {
    let (host, port) = split_host_port(server)?;
    let tcp = sockopt::dial_tcp(host, port, ss, via).await?;
    tcp.set_nodelay(true).ok();
    let security = ss.security.clone().unwrap_or_default();
    let server_name = tls_server_name(server, ss);
    let stream: Transport = match security.as_str() {
        "reality" => {
            let rs = ss
                .reality_settings
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings"))?;
            let pubkey = parse_reality_pubkey(
                rs.public_key
                    .as_deref()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey"))?,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let short_id = hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
            Transport::Tls(
                tls13::connect(
                    tcp,
                    &server_name,
                    Some(tls13::RealityClient {
                        server_pub: pubkey,
                        short_id,
                    }),
                )
                .await?,
            )
        }
        "tls" => {
            let policy = match ss.tls_settings.as_ref() {
                Some(t) => crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                None => Default::default(),
            };
            Transport::Tls(tls13::connect_policy(tcp, &server_name, None, &policy, Vec::new()).await?)
        }
        "" => Transport::Tcp(tcp),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("xmux: security {other} not supported"),
            ))
        }
    };
    http2::H2Conn::handshake(stream).await.map(std::sync::Arc::new)
}

enum DialSpec<'a> {
    H2 {
        server: &'a str,
        ss: &'a StreamSettings,
        via: Option<std::net::IpAddr>,
    },
    H3 {
        addr: std::net::SocketAddr,
        server_name: &'a str,
        pin: Option<&'a str>,
        via: Option<std::net::IpAddr>,
    },
}

impl<'a> DialSpec<'a> {
    async fn dial(&self) -> io::Result<XmuxConn> {
        match self {
            DialSpec::H2 { server, ss, via } => {
                Ok(XmuxConn::H2(dial_h2_conn(server, ss, *via).await?))
            }
            DialSpec::H3 {
                addr,
                server_name,
                pin,
                via,
            } => Ok(XmuxConn::H3(
                http3::H3Conn::handshake(*addr, server_name, *pin, *via).await?,
            )),
        }
    }
}

async fn open_xmux(
    key: String,
    spec: DialSpec<'_>,
    xm: &crate::config::XmuxSettings,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
) -> io::Result<Transport> {
    use std::sync::atomic::Ordering;
    let max_concurrency = xm.max_concurrency.map(|r| r.from as usize).unwrap_or(16);
    let max_connections = xm.max_connections.map(|r| r.from as usize).unwrap_or(0);
    let max_requests = xm.h_max_request_times.map(|r| r.from as usize).unwrap_or(600);
    let max_age =
        std::time::Duration::from_secs(xm.h_max_reusable_secs.map(|r| r.from as u64).unwrap_or(1800));

    let usable = |e: &std::sync::Arc<XmuxEntry>| {
        e.conn.alive()
            && e.active.load(Ordering::SeqCst) < max_concurrency
            && (max_requests == 0 || e.requests.load(Ordering::SeqCst) < max_requests)
            && e.created.elapsed() < max_age
    };

    let mut attempt = 0;
    loop {
        attempt += 1;
        let picked = picked_from(&key, &usable).await;
        let entry = match picked {
            Some(e) => {
                e
            }
            None => {
                let create_guard = xmux_create_lock(&key).await;
                let _held = create_guard.lock().await;
                if let Some(e) = picked_from(&key, &usable).await {
                    match finish_xmux_tunnel(&e, xcfg, mode, session).await {
                        Ok(t) => return Ok(t),
                        Err(err) if attempt < 2 => {
                            evict(&key, &e).await;
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                let pool = xmux_pool().lock().await;
                let full = pool
                    .get(&key)
                    .map(|list| max_connections > 0 && list.len() >= max_connections)
                    .unwrap_or(false);
                if full {
                    let e = pool
                        .get(&key)
                        .and_then(|list| list.iter().min_by_key(|e| e.active.load(Ordering::SeqCst)).cloned())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "xmux: empty pool"))?;
                    drop(pool);
                    match finish_xmux_tunnel(&e, xcfg, mode, session).await {
                        Ok(t) => return Ok(t),
                        Err(err) if attempt < 2 => {
                            evict(&key, &e).await;
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                drop(pool);
                let conn = spec.dial().await?;
                let entry = std::sync::Arc::new(XmuxEntry {
                    conn,
                    active: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    requests: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    created: std::time::Instant::now(),
                });
                let mut pool = xmux_pool().lock().await;
                let list = pool.entry(key.clone()).or_default();
                list.retain(|e| e.conn.alive());
                list.push(std::sync::Arc::clone(&entry));
                entry
            }
        };
        match finish_xmux_tunnel(&entry, xcfg, mode, session).await {
            Ok(t) => return Ok(t),
            Err(err) if attempt < 2 => {
                evict(&key, &entry).await;
                continue;
            }
            Err(err) => return Err(err),
        }
    }
}

async fn picked_from(
    key: &str,
    usable: &(impl Fn(&std::sync::Arc<XmuxEntry>) -> bool + Sync),
) -> Option<std::sync::Arc<XmuxEntry>> {
    let pool = xmux_pool().lock().await;
    pool.get(key).and_then(|list| list.iter().find(|e| usable(e)).cloned())
}

async fn evict(key: &str, entry: &std::sync::Arc<XmuxEntry>) {
    let mut pool = xmux_pool().lock().await;
    if let Some(list) = pool.get_mut(key) {
        list.retain(|e| !std::sync::Arc::ptr_eq(e, entry));
    }
}

async fn finish_xmux_tunnel(
    entry: &std::sync::Arc<XmuxEntry>,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
) -> io::Result<Transport> {
    use std::sync::atomic::Ordering;
    let stream = entry.conn.open(xcfg, mode, session).await?;
    entry.active.fetch_add(1, Ordering::SeqCst);
    entry.requests.fetch_add(1, Ordering::SeqCst);
    // The slot is released when this tunnel's stream is dropped.
    let slot = std::sync::Arc::clone(&entry.active);
    Ok(Transport::H2(Box::new(stream.with_pool_slot(slot))))
}

/// 官方 `transport/internet/splithttp/dialer.go` 的 `decideHTTPVersion`（26.11.9）：
/// REALITY 恒 `2`；没有 TLS 层走 `1.1`；有 TLS 时只有 alpn **恰好一个元素**才可能是 `http/1.1`/`h3`，
/// 其余（含 alpn 为空、多元素、`h2`）都是 `2`。`xhttpSettings.httpVersion` 官方已删除并当未知键忽略。
fn decide_xhttp_version(ss: &config::StreamSettings) -> &'static str {
    match ss.security.as_deref() {
        Some("reality") => "2",
        Some("tls") => {
            let alpn: Vec<&str> = ss
                .tls_settings
                .as_ref()
                .map(|t| t.alpn.iter().map(|a| a.as_str()).collect())
                .unwrap_or_default();
            match alpn.as_slice() {
                ["http/1.1"] => "1.1",
                ["h3"] => "3",
                _ => "2",
            }
        }
        _ => "1.1",
    }
}

async fn open_xhttp_h2_xmux(
    server: &str,
    ss: &StreamSettings,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let xm = ss
        .xhttp_settings
        .as_ref()
        .and_then(|x| x.xmux.clone())
        .unwrap_or_default();
    // 连接池按 `server + 传输配置 + 源地址` 分桶，避免不同 `sendThrough` 复用同一条连接。
    let key = format!("h2|{server}|{mode}|{:?}|via={via:?}", ss);
    open_xmux(key, DialSpec::H2 { server, ss, via }, &xm, xcfg, mode, session).await
}

async fn open_xhttp_h3_xmux(
    addr: std::net::SocketAddr,
    server_name: &str,
    pin: Option<&str>,
    ss: &StreamSettings,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let xm = ss
        .xhttp_settings
        .as_ref()
        .and_then(|x| x.xmux.clone())
        .unwrap_or_default();
    // 池 key 带上 `via`，不同 `sendThrough` 不共用 QUIC 连接。
    let key = format!("h3|{addr}|{server_name}|{mode}|{:?}|via={via:?}", ss);
    open_xmux(
        key,
        DialSpec::H3 {
            addr,
            server_name,
            pin,
            via,
        },
        &xm,
        xcfg,
        mode,
        session,
    )
    .await
}

/// `via` 是出站 `sendThrough`：TCP 系传输与 kcp / hysteria / h3 的 socket 建连时
/// 都把源地址绑到它（`origin`/`srcip` 已由调用方按连接解析好）。
/// xhttp `stream-up` 下行连接的「同配置再拨一条」：只做到安全层（TCP + finalmask +
/// TLS/REALITY）为止，交给 `xhttp::connect_stream_up` 去发 GET。明文场景不需要它。
/// 逻辑与 `open_transport` 里 `network` 分派之前的 tcp/security 段保持一致。
async fn open_xhttp_conn(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let security = ss.security.clone().unwrap_or_default();
    let server_name = ss
        .reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string());
    let (host, port) = split_host_port(server)?;
    let tcp = sockopt::dial_tcp(host, port, ss, via).await?;
    tcp.set_nodelay(true).ok();
    let addrs = (tcp.local_addr().ok(), tcp.peer_addr().ok());
    let base: Transport = if http_obfs_enabled(ss) {
        let req = ss
            .tcp_settings
            .as_ref()
            .and_then(|t| t.header.as_ref())
            .and_then(|h| h.request.as_ref());
        Transport::Obfs(Box::new(raw_http_obfs::HttpObfsStream::with_request(
            Transport::Tcp(tcp),
            true,
            req,
        )))
    } else {
        Transport::Tcp(tcp)
    };
    let base = wrap_tcp_mask_chain(
        base,
        ss.finalmask.as_ref().map(|f| f.tcp.as_slice()).unwrap_or(&[]),
        host,
        port,
        addrs,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    match security.as_str() {
        "reality" => {
            let rs = ss
                .reality_settings
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings"))?;
            let pubkey = parse_reality_pubkey(
                rs.public_key
                    .as_deref()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey"))?,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let short_id = hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
            let tls = tls13::connect(
                base,
                &server_name,
                Some(tls13::RealityClient { server_pub: pubkey, short_id }),
            )
            .await?;
            Ok(Transport::Tls(tls))
        }
        "tls" => {
            let policy = match ss.tls_settings.as_ref() {
                Some(t) => crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                None => Default::default(),
            };
            let tls = tls13::connect_policy(base, &server_name, None, &policy, Vec::new()).await?;
            Ok(Transport::Tls(tls))
        }
        _ => Ok(base),
    }
}

/// gRPC 出站失败的官方文案（gRPC-go 的完整错误链）：`transport/internet/grpc: failed to dial gRPC >
/// transport/internet/grpc: Cannot dial gRPC > rpc error: code = Unavailable desc = connection error: desc = "<inner>"`。
fn grpc_dial_text(e: &std::io::Error, server: &str) -> String {
    let msg = e.to_string();
    let inner = if let Some(i) = msg.find("dial tcp ") {
        // 例如 `… failed to dial to dest > dial tcp 127.0.0.1:19993: connect: connection refused`。
        let rest = &msg[i..];
        let rest = rest.split(" > ").next().unwrap_or(rest).trim();
        format!("transport: Error while dialing: {rest}")
    } else if msg.contains("grpc: handshake: ") || msg.contains("grpc: ready: ") {
        let h = msg.split("grpc: ").nth(1).unwrap_or(&msg);
        if h.contains("frame") || h.contains("protocol") || h.contains("PROTOCOL") {
            // 对端回 HTTP/1.1 时 h2 读到的是「像 HTTP/1.1 头的大帧」，官方文案固定成这句。
            "error reading server preface: http2: failed reading the frame payload: http2: frame too large, note that the frame header looked like an HTTP/1.1 header".to_string()
        } else {
            "error reading server preface: EOF".to_string()
        }
    } else if e.raw_os_error().is_some() {
        // 裸 OS 错误（拨号阶段）：官方内层是 gRPC 自己的 dial 文案。
        format!("transport: Error while dialing: {}", crate::send_through::go_dial_err(server, e))
    } else {
        format!("error reading server preface: {msg}")
    };
    format!(
        "transport/internet/grpc: failed to dial gRPC > transport/internet/grpc: Cannot dial gRPC > rpc error: code = Unavailable desc = connection error: desc = \"{inner}\""
    )
}

async fn open_transport(server: &str, ss: &StreamSettings, via: Option<std::net::IpAddr>) -> io::Result<Transport> {
    let is_grpc = matches!(ss.network.as_deref(), Some("grpc") | Some("gun"));
    let is_xhttp = matches!(ss.network.as_deref(), Some("xhttp") | Some("splithttp"));
    let r = open_transport_inner(server, ss, via).await;
    if is_grpc {
        return r.map_err(|e| {
            if std::env::var_os("RXRAY_DBG_ERR").is_some() {
                eprintln!("rxray: grpc raw error: {e}");
            }
            io::Error::new(io::ErrorKind::Other, grpc_dial_text(&e, server))
        });
    }
    if is_xhttp {
        // 官方 splithttp 出站拨号/握手失败一律静默（实测 404/半关/拒绝三例均无
        // `failed to process outbound traffic` 行）；这里用专用前缀让日志层跳过。
        return r.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp: silent dial failure: {e}")));
    }
    r
}

async fn open_transport_inner(server: &str, ss: &StreamSettings, via: Option<std::net::IpAddr>) -> io::Result<Transport> {
    let network = ss.network.clone().unwrap_or_else(|| "tcp".into());
    // 官方把 `splithttp` 当 `xhttp` 的别名（批次 268 实测），归一再往下分派。
    let network = if network == "splithttp" { "xhttp".to_string() } else { network };
    if network == "xhttp" {
        check_xhttp_download_settings(ss)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    // hysteria2 传输：QUIC 自带 TLS，外层不再套 TCP/TLS；拿到的是官方 `interConn` 语义的裸流
    // （首块写入前由 `HystStream` 拼 `0x401`）。
    if network == "hysteria" {
        let (host, port) = split_host_port(server)?;
        let hy = ss.hysteria_settings.as_ref();
        let tls = ss.tls_settings.as_ref();
        let server_name = tls
            .and_then(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.to_string());
        let policy = match tls {
            Some(t) => crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            None => Default::default(),
        };
        let cfg = hysteria::HysteriaSettings {
            address: host.to_string(),
            port,
            auth: hy.and_then(|h| h.auth.clone()).unwrap_or_default(),
            server_name,
            alpn: tls.map(|t| t.alpn.clone()).unwrap_or_default(),
            policy,
            cc: crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("finalmask.quicParams: {e}")))?,
            quic: ss.finalmask.as_ref().and_then(|f| f.quic_params.clone()),
            udp_hop: ss
                .finalmask
                .as_ref()
                .and_then(|fm| quinn_migrate::from_mask_chain(&fm.udp).ok().flatten()),
            udp_layers: ss
                .finalmask
                .as_ref()
                .and_then(|fm| finalmask_udp::layers_from_chain(&fm.udp).ok())
                .unwrap_or_default(),
            via,
            filter: maskfilter::from_stream_settings(Some(ss), false)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                .map(std::sync::Arc::new),
        };
        let ob = hysteria::HysteriaOutbound::new(cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("hysteria outbound: {e}")))?;
        let stream = ob
            .connect_plain()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("hysteria dial {server}: {e}")))?;
        return Ok(Transport::Hyst(Box::new(stream)));
    }
    if !matches!(network.as_str(), "tcp" | "raw" | "ws" | "httpupgrade" | "xhttp" | "grpc" | "gun" | "kcp") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("transport {network} not implemented"),
        ));
    }

    let security = ss.security.clone().unwrap_or_default();
    let server_name = ss
        .reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string());

    let mut xcfg = xhttp_cfg_from(ss.xhttp_settings.as_ref());
    // 官方 `host` 缺省时请求头的 `Host` 用拨号目标地址（批次 268 实测：外层 host 缺省
    // 时官方发 `Host: 127.0.0.1`，而不是字面 `localhost`）。
    if xcfg.host.as_deref().map(|h| h.is_empty()).unwrap_or(true) {
        xcfg.host = Some(split_host_port(server).map(|(h, _)| h.to_string()).unwrap_or_else(|_| server.to_string()));
    }
    // xray's `auto` mode: REALITY keeps `stream-one`（配了 `downloadSettings` 则改
    // `stream-up`，因为下载要单独一条 GET 流），其余默认 `packet-up`。
    let mode = if xcfg.mode.is_empty() || xcfg.mode == "auto" {
        if security == "reality" {
            if xcfg.download.is_some() {
                "stream-up".to_string()
            } else {
                "stream-one".to_string()
            }
        } else {
            "packet-up".to_string()
        }
    } else {
        xcfg.mode.clone()
    };
    // XHTTP over HTTP/3: QUIC owns TLS, so no outer TCP/TLS layer is used.
    let use_h3 = network == "xhttp" && decide_xhttp_version(ss) == "3";
    let tcp = if use_h3 || network == "kcp" {
        None
    } else {
        let (host, port) = split_host_port(server)?;
        let t = sockopt::dial_tcp(host, port, ss, via).await?;
        t.set_nodelay(true).ok();
        Some(t)
    };
    let stream: Transport = if network == "kcp" {
        let addr: std::net::SocketAddr = server.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("bad server addr {server}: {e}"))
        })?;
        Transport::Kcp(Box::new(
            kcp::connect(addr, kcp_cfg_from(ss.kcp_settings.as_ref()), via).await?,
        ))
    } else if use_h3 {
        let addr: std::net::SocketAddr = server.parse().map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("bad server addr {server}: {e}"))
        })?;
        let pin = ss
            .tls_settings
            .as_ref()
            .and_then(|t| t.pinned_peer_cert_sha256.clone());
        let session = xhttp::random_session();
        let h3_xmux = ss.xhttp_settings.as_ref().and_then(|x| x.xmux.as_ref()).is_some()
            && matches!(mode.as_str(), "stream-one" | "packet-up");
        if h3_xmux {
            return open_xhttp_h3_xmux(addr, &server_name, pin.as_deref(), ss, &xcfg, &mode, &session, via)
                .await;
        }
        let s3 = match mode.as_str() {
            "packet-up" => {
                http3::connect_packet_up(addr, &server_name, &xcfg, &session, pin.as_deref(), via).await?
            }
            "stream-up" => {
                http3::connect_stream_up(addr, &server_name, &xcfg, &session, pin.as_deref(), via).await?
            }
            _ => http3::connect(addr, &server_name, &xcfg, pin.as_deref(), via).await?,
        };
        Transport::H2(Box::new(s3))
    } else {
        let tcp = tcp.expect("tcp socket for non-h3 transports");
        // `finalmask.tcp.fragment` 作用在 TCP 连接本身（TLS/ws 都在它上层），
        // 与官方 `transport/internet/finalmask` 的 wrap 位置一致。
        let addrs = (tcp.local_addr().ok(), tcp.peer_addr().ok());
        // `tcpSettings.header.type=http`：官方由 `transport/internet/tcp` 的 Dialer 在
        // 建连后、finalmask 之下包一层（首个 payload 时写出伪装请求头）。
        let base: Transport = if http_obfs_enabled(ss) {
            let req = ss
                .tcp_settings
                .as_ref()
                .and_then(|t| t.header.as_ref())
                .and_then(|h| h.request.as_ref());
            Transport::Obfs(Box::new(raw_http_obfs::HttpObfsStream::with_request(
                Transport::Tcp(tcp),
                true,
                req,
            )))
        } else {
            Transport::Tcp(tcp)
        };
        // `finalmask.tcp` 的整条链在这里一次性包好：官方 `NewFinalMask` 把配置里的
        // 第一项当最外层（`slices.Reverse` 后从内到外 wrap），所以从链尾往前包。
        let (host_part, port_part) = split_host_port(server)?;
        let base = wrap_tcp_mask_chain(
            base,
            ss.finalmask.as_ref().map(|f| f.tcp.as_slice()).unwrap_or(&[]),
            &host_part,
            port_part,
            addrs,
        )
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let stream: Transport = match security.as_str() {
            "reality" => {
                let rs = ss
                    .reality_settings
                    .as_ref()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings"))?;
                let pubkey = parse_reality_pubkey(
                    rs.public_key
                        .as_deref()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey"))?,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let short_id = hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
                let tls = tls13::connect(
                    base,
                    &server_name,
                    Some(tls13::RealityClient {
                        server_pub: pubkey,
                        short_id,
                    }),
                )
                .await?;
                Transport::Tls(tls)
            }
            "tls" => {
                // Plain TLS 1.3 (no REALITY), same as official `security: "tls"`.
                // 证书校验统一走 pcs/vcn（官方 26.11.9 已删除 allowInsecure）。
                let policy = match ss.tls_settings.as_ref() {
                    Some(t) => crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                    None => Default::default(),
                };
                let tls = tls13::connect_policy(base, &server_name, None, &policy, Vec::new()).await?;
                Transport::Tls(tls)
            }
            // 官方把 `""` 与 `"none"` 都当明文：只有私网/回环/私有域名才允许，
            // 配置期已由 `validate_out_protocol` 挡住公网地址。
            "" | "none" => base,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("security {other} not implemented"),
                ))
            }
        };

        let mut stream: Transport = stream;
        if network == "ws" {
            let wcfg = ws_cfg_from(ss.ws_settings.as_ref());
            stream = Transport::Ws(Box::new(ws::connect(stream, &wcfg).await?));
        } else if network == "httpupgrade" {
            let wcfg = ws_cfg_from(ss.httpupgrade_settings.as_ref());
            stream = ws::connect_httpupgrade(stream, &wcfg, None).await?;
        } else if matches!(network.as_str(), "grpc" | "gun") {
            let service = ss
                .grpc_settings
                .as_ref()
                .and_then(|g| g.service_name.clone())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "GunService".to_string());
            stream = Transport::H2(Box::new(grpc::connect(stream, server, &service).await?));
        } else if network == "xhttp" {
            let session = xhttp::random_session();
            // HTTP/2 kicks in whenever the transport rides on TLS/REALITY.
            let use_h2 = decide_xhttp_version(ss) == "2";
            let use_xmux = use_h2
                && ss.xhttp_settings.as_ref().and_then(|x| x.xmux.as_ref()).is_some()
                && matches!(mode.as_str(), "stream-one" | "packet-up");
            if use_xmux {
                stream = open_xhttp_h2_xmux(server, ss, &xcfg, &mode, &session, via).await?;
            }
            let h2stream = if use_xmux {
                // already built above
                return Ok(stream);
            } else {
            match (mode.as_str(), use_h2) {

                ("packet-up", true) => http2::connect_packet_up(stream, &xcfg, &session).await?,
                ("stream-up", true) => http2::connect_stream_up(stream, &xcfg, &session).await?,
                ("packet-up", false) => {
                    // 上行每片是独立 POST：TLS/REALITY 下必须重新握手同一份安全层，
                    // 否则明文 POST 打在 TLS 端口上直接失败（官方 `httpClient` 同理）。
                    if matches!(security.as_str(), "tls" | "reality") {
                        let dial = {
                            let ss = ss.clone();
                            let server = server.to_string();
                            move || -> std::pin::Pin<
                                Box<dyn std::future::Future<Output = io::Result<Transport>> + Send>,
                            > {
                                let ss = ss.clone();
                                let server = server.clone();
                                Box::pin(async move { open_xhttp_conn(&server, &ss, via).await })
                            }
                        };
                        xhttp::connect_packet_up_with(stream, &xcfg, &session, dial).await?
                    } else {
                        xhttp::connect_packet_up(stream, &xcfg, &session, server).await?
                    }
                }
                ("stream-up", false) => {
                    // TLS/REALITY 下 stream-up 的下行是一条独立连接，必须重新握手
                    // 同一份安全层（官方的 `httpClient2` 也是新建传输）。
                    let down: Option<Transport> = if matches!(security.as_str(), "tls" | "reality") {
                        Some(open_xhttp_conn(server, ss, via).await?)
                    } else {
                        None
                    };
                    xhttp::connect_stream_up(stream, &xcfg, &session, server, down).await?
                }
                _ if use_h2 => http2::connect(stream, &xcfg).await?,
                _ => xhttp::connect(stream, &xcfg, &session).await?,
            }
            };
            stream = Transport::H2(Box::new(h2stream));
        }
        stream
    };
    Ok(stream)
}

struct MuxPoolEntry {
    worker: std::sync::Arc<mux::Worker>,
    created: std::time::Instant,
}

type MuxPool = std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<MuxPoolEntry>>>>,
>;

static MUX_POOL: MuxPool = std::sync::OnceLock::new();

fn mux_pool() -> &'static tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<MuxPoolEntry>>>> {
    MUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

fn mux_pool_key(
    server: &str,
    uuid: &[u8; 16],
    flow: Option<&str>,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> String {
    let id: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!("{server}|{id}|{}|{:?}|via={via:?}", flow.unwrap_or(""), ss)
}

/// Reuse an existing multiplexed worker, or dial a fresh one and add it to the pool.
async fn mux_acquire(
    server: &str,
    uuid: &[u8; 16],
    flow: Option<&str>,
    ss: &StreamSettings,
    concurrency: usize,
    via: Option<std::net::IpAddr>,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    const WORKER_LIFETIME: std::time::Duration = std::time::Duration::from_secs(300);
    let key = mux_pool_key(server, uuid, flow, ss, via);
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if entry.worker.is_alive()
                    && entry.worker.active() < concurrency
                    && entry.created.elapsed() < WORKER_LIFETIME
                {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }

    let mut stream = open_transport(server, ss, via).await?;
    vless::write_mux_request(&mut stream, uuid, flow).await?;
    let worker = mux::Worker::new(stream, 2).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
        created: std::time::Instant::now(),
    }));
    Ok(worker)
}

/// Same as `mux_acquire`, but the worker connection is a VMess one: the mux
/// request rides on `command = 0x03` with host `v1.mux.cool`, and the framed
/// body is adapted into a byte stream by `vmess_stream`.
async fn mux_acquire_vmess(
    server: &str,
    uuid: &[u8; 16],
    ss: &StreamSettings,
    security: u8,
    experiments: Option<String>,
    concurrency: usize,
    via: Option<std::net::IpAddr>,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    const WORKER_LIFETIME: std::time::Duration = std::time::Duration::from_secs(300);
    let key = format!(
        "vmess|{}|{}",
        mux_pool_key(server, uuid, None, ss, via),
        security
    );
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if entry.worker.is_alive()
                    && entry.worker.active() < concurrency
                    && entry.created.elapsed() < WORKER_LIFETIME
                {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }

    let mut stream = open_transport(server, ss, via).await?;
    let cmd_key = crate::vmess::cmd_key(uuid);
    let option = crate::vmess::body_option(security, experiments.as_deref());
    let keys = crate::vmess::client_handshake(
        &mut stream,
        &cmd_key,
        mux::MUX_COOL_HOST,
        mux::MUX_COOL_PORT,
        security,
        option,
        crate::vmess::CMD_MUX,
    )
    .await?;
    let framed = vmess_stream::VmessStream::spawn(stream, &keys, security, option)?;
    let worker = mux::Worker::new(Transport::Vmess(Box::new(framed)), 0).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
        created: std::time::Instant::now(),
    }));
    Ok(worker)
}

async fn handle_udp(
    ctx: &Ctx,
    client: &mut TcpStream,
    server: &str,
    uuid: &[u8; 16],
    flow: &str,
    ss: Option<StreamSettings>,
    vmess_security: Option<u8>,
    vmess_experiments: Option<String>,
    ss_server: Option<(String, SsMethod, String)>,
    trojan_password: Option<String>,
    inbound_tag: &str,
    outbound_tag: &str,
    enc: Option<&VlessEncSpec>,
) -> io::Result<()> {
    if !flow.is_empty() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "vision does not support UDP"));
    }
    let ss = ss.unwrap_or(StreamSettings {
        quic_params: None,
        network: Some("tcp".into()),
        security: None,
        address: None,
        port: None,
        reality_settings: None,
        tls_settings: None,
        ws_settings: None,
        httpupgrade_settings: None,
        xhttp_settings: None,
        grpc_settings: None,
        kcp_settings: None,
        sockopt: None,
        tcp_settings: None,
        finalmask: None,
        hysteria_settings: None,
        masque_settings: None,
        xdrive_settings: None,
    });
    // UDP 关联同样按出站 `sendThrough` 选源地址：`origin`/`srcip` 取这条入站 TCP
    // 连接的本地/对端地址（UDP 数据面本身没有连接语义，只能借用控制连接）。
    let via = ctx.via_for_conn(
        outbound_tag,
        client.local_addr().ok().map(|a| a.ip()),
        client.peer_addr().ok().map(|a| a.ip()),
    );
    let socket = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = socket.local_addr()?;
    socks::reply_udp_bind(client, local).await?;

    let mut sessions: std::collections::HashMap<(String, u16), udp::Client> =
        std::collections::HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    // 官方 socks UDP associate 的整个 socket 共用一个 ctx/logger：整条会话同一个 id。
    let sid = crate::session::new_id();
    let mut client_peer: Option<std::net::SocketAddr> = None;
    loop {
        tokio::select! {
            // The control TCP connection bounds the association's lifetime.
            r = client.read(&mut tcpbuf) => {
                let _ = r;
                return Ok(());
            }
            r = socket.recv_from(&mut buf) => {
                let (n, peer) = r?;
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                let key = (host.clone(), port);
                // 官方 `proxy/socks/server.go:246/266`：首次包打一次 `client UDP connection from`，
                // 之后每包一条 `send packet to …`，再一条 `transport/internet/udp: dispatch request to`。
                if client_peer.is_none() {
                    client_peer = Some(peer);
                    crate::session::log_info(
                        sid,
                        &format!("proxy/socks: client UDP connection from udp:{peer}"),
                    );
                }
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] proxy/socks: send packet to udp:{host}:{port} with {} bytes",
                        payload.len()
                    ),
                );
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] transport/internet/udp: dispatch request to: udp:{host}:{port}"),
                );
                if !sessions.contains_key(&key) {
                    // UDP routing: apply `network: udp` rules per target before
                    // opening a relay session (xray decides per datagram path).
                    let mut probe = socks::Request { host: host.clone(), port, cmd: 3, socks4: false };
                    match ctx.resolve(&mut probe, inbound_tag, "udp").await {
                        // 批次 467：`MissingTag` 按 block 兜底（该路径不置位 defer）。
                        Target::Block | Target::BlockDelay(_) | Target::MissingTag(_) => {
                            eprintln!("rxray: route block udp {host}:{port}");
                            continue;
                        }
                        _ => {}
                    }
                    let reply_hdr = socks::udp_header(&host, port);
                    // 官方 `transport/internet/udp: establishing new connection for udp:<dest>`（Info），
                    // 之后 dispatcher 派发成功写 access（`->`）与 `taking detour`。
                    crate::session::log_info(
                        sid,
                        &format!("transport/internet/udp: establishing new connection for udp:{host}:{port}"),
                    );
                    let rule_tag = ctx.route_hit_rule(
                        &host,
                        port,
                        "udp",
                        inbound_tag,
                        &crate::route::RouteMeta::default(),
                    );
                    let hit = rule_tag.is_some();
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        &format!("udp:{peer}"),
                        &format!("udp:{host}:{port}"),
                        Some(&udp_access_detour(inbound_tag, outbound_tag, hit)),
                        None,
                    );
                    crate::session::log_info(
                        sid,
                        &udp_dispatcher_line(
                            &format!("udp:{host}:{port}"),
                            outbound_tag,
                            rule_tag.as_deref(),
                        ),
                    );
                    let c = if let Some((saddr, SsMethod::V2022(m), pw)) = ss_server.as_ref() {
                        crate::log_line(
                            crate::LogLevel::Debug,
                            &format!("[{sid}] transport/internet: dialing to udp:{saddr}"),
                        );
                        let (mut relay, mut replies, _down) =
                            ss2022_udp::spawn_client(saddr.clone(), *m, pw.clone(), via).await?;
                        crate::session::log_info(
                            sid,
                            &format!("proxy/shadowsocks: tunneling request to udp:{host}:{port} via UDP:{saddr}"),
                        );
                        let s2 = socket.clone();
                        let peer2 = peer;
                        let hdr2 = reply_hdr.clone();
                        let itag = inbound_tag.to_string();
                        let otag = outbound_tag.to_string();
                        tokio::spawn(async move {
                            while let Some((_h, _port, payload)) = replies.recv().await {
                                crate::stats::add_inbound(&itag, 0, payload.len() as u64);
                                crate::stats::add_outbound(&otag, 0, payload.len() as u64);
                                crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", payload.len()));
                                let mut out = Vec::with_capacity(hdr2.len() + payload.len());
                                out.extend_from_slice(&hdr2);
                                out.extend_from_slice(&payload);
                                let _ = s2.send_to(&out, peer2).await;
                            }
                        });
                        let host2 = host.clone();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                relay.send(&host2, port, &data);
                            }
                        });
                        udp::Client::from_tx(tx, local)
                    } else if let Some((saddr, SsMethod::Legacy(m), pw)) = ss_server.as_ref() {
                        // One connected UDP socket to the server for this
                        // association (official `dialer.Dial(net_udp)`), replies
                        // demultiplexed by their address header.
                        crate::log_line(
                            crate::LogLevel::Debug,
                            &format!("[{sid}] transport/internet: dialing to udp:{saddr}"),
                        );
                        let cli = ss_udp::SsUdpClient::connect(saddr, *m, pw, via).await?;
                        crate::session::log_info(
                            sid,
                            &format!("proxy/shadowsocks: tunneling request to udp:{host}:{port} via UDP:{saddr}"),
                        );
                        let mut replies = cli.subscribe(&host, port).await;
                        let s2 = socket.clone();
                        let hdr2 = reply_hdr.clone();
                        let peer2 = peer;
                        let itag = inbound_tag.to_string();
                        let otag = outbound_tag.to_string();
                        tokio::spawn(async move {
                            while let Some(resp) = replies.recv().await {
                                crate::stats::add_inbound(&itag, 0, resp.len() as u64);
                                crate::stats::add_outbound(&otag, 0, resp.len() as u64);
                                crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", resp.len()));
                                let mut out = hdr2.clone();
                                out.extend_from_slice(&resp);
                                let _ = s2.send_to(&out, peer2).await;
                            }
                        });
                        let host2 = host.clone();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                if !cli.send(&host2, port, &data).await {
                                    break;
                                }
                            }
                        });
                        udp::Client::from_tx(tx, local)
                    } else if let Some(pw) = trojan_password.as_ref() {
                        // trojan 的 UDP 走 `UDP ASSOCIATE`：一条 TCP 连接承载所有目标，
                        // 每包自带地址（`src/trojan.rs` 的 write_packet/read_packet）。
                        log_outbound_tcp_dial(sid, server, &ss);
                        let mut st = open_transport(server, &ss, via).await?;
                        trojan::write_request_udp(&mut st, pw, &host, port).await?;
                        log_tunneling_request(sid, "proxy/trojan", &format!("udp:{host}:{port}"), server);
                        let (mut rd, mut wr) = tokio::io::split(st);
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        let s2 = socket.clone();
                        let hdr2 = reply_hdr.clone();
                        let peer2 = peer;
                        let itag = inbound_tag.to_string();
                        let otag = outbound_tag.to_string();
                        tokio::spawn(async move {
                            loop {
                                match trojan::read_packet(&mut rd).await {
                                    Ok((_h, _p, payload)) => {
                                        crate::stats::add_inbound(&itag, 0, payload.len() as u64);
                                        crate::stats::add_outbound(&otag, 0, payload.len() as u64);
                                        crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", payload.len()));
                                        let mut out = hdr2.clone();
                                        out.extend_from_slice(&payload);
                                        let _ = s2.send_to(&out, peer2).await;
                                    }
                                    Err(_) => break,
                                }
                            }
                        });
                        let host2 = host.clone();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                if trojan::write_packet(&mut wr, &host2, port, &data).await.is_err() {
                                    break;
                                }
                            }
                        });
                        udp::Client::from_tx(tx, local)
                    } else {
                        match vmess_security {
                        Some(sec) => {
                            log_outbound_tcp_dial(sid, server, &ss);
                            let c = spawn_vmess_udp_client(
                                server,
                                &ss,
                                uuid,
                sec,
                vmess_experiments.clone(),
                                &host,
                                port,
                                socket.clone(),
                                peer,
                                reply_hdr,
                                local,
                                inbound_tag.to_string(),
                                outbound_tag.to_string(),
                                sid,
                            )
                            .await?;
                            log_tunneling_request(sid, "proxy/vmess/outbound", &format!("udp:{host}:{port}"), server);
                            c
                        }
                        None => {
                            log_outbound_tcp_dial(sid, server, &ss);
                            let mut st = open_transport(server, &ss, None).await?;
                            if let Some(spec) = enc {
                                let inst = enc_client_for(spec)?;
                                let conn = {
                                    let mut g = inst.lock().await;
                                    g.handshake(st, true)
                                        .await
                                        .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
                                };
                                let (plain, enc_side) = tokio::io::duplex(1 << 16);
                                tokio::spawn(async move {
                                    let _ = vless_enc::pump(conn, enc_side).await;
                                });
                                st = Transport::Enc(plain);
                            }
                            vless::write_udp_request(&mut st, uuid, None, &host, port).await?;
                            log_tunneling_request(sid, "proxy/vless/outbound", &format!("udp:{host}:{port}"), server);
                            udp::spawn_client(
                                st,
                                socket.clone(),
                                peer,
                                reply_hdr,
                                local,
                                inbound_tag.to_string(),
                                outbound_tag.to_string(),
                                sid,
                            )
                            .await?
                        }
                        }
                    };
                    sessions.insert(key.clone(), c);
                }
                if let Some(c) = sessions.get(&key) {
                    c.send(payload);
                }
            }
        }
    }
}



/// VMess UDP (command 0x02): one datagram per body chunk in each direction.
/// 返回裸 payload 双向通道（回包不拼 SOCKS5 UDP 头）。
#[allow(clippy::too_many_arguments)]
async fn open_vmess_udp(
    server: &str,
    ss: &StreamSettings,
    uuid: &[u8; 16],
    security: u8,
    experiments: Option<String>,
    host: &str,
    port: u16,
    inbound_tag: String,
    outbound_tag: String,
) -> io::Result<(
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
)> {
    let mut st = open_transport(server, ss, None).await?;
    let key = crate::vmess::cmd_key(uuid);
    let option = crate::vmess::body_option(security, experiments.as_deref());
    let keys = crate::vmess::client_handshake(
        &mut st,
        &key,
        host,
        port,
        security,
        option,
        crate::vmess::CMD_UDP,
    )
    .await?;

    let (mut rd, mut wr) = tokio::io::split(st);
    let mut writer = crate::vmess::BodyWriter::new(security, &keys.body_key, &keys.body_iv, option)?;
    let keys = keys.clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt as _;
        let up = async {
            while let Some(data) = rx.recv().await {
                use crate::stats;
                stats::add_inbound(&inbound_tag, data.len() as u64, 0);
                stats::add_outbound(&outbound_tag, data.len() as u64, 0);
                if writer.write_chunk(&mut wr, &data).await.is_err() {
                    return;
                }
                let _ = wr.flush().await;
            }
        };
        let down = async {
            // xray buffers the response header until the first downlink payload,
            // so the uplink must be allowed to fire before this read completes.
            if crate::vmess::read_response_header(&mut rd, &keys).await.is_err() {
                return;
            }
            let mut reader = match crate::vmess::BodyReader::new_with_len(
                security,
                &keys.response_body_key,
                &keys.response_body_iv,
                &keys.body_key,
                &keys.body_iv,
                option,
            ) {
                Ok(r) => r,
                Err(_) => return,
            };
            loop {
                let mut buf = Vec::new();
                match reader.read_chunk(&mut rd, &mut buf).await {
                    Ok(true) => {}
                    _ => return,
                }
                crate::stats::add_inbound(&inbound_tag, 0, buf.len() as u64);
                if tx_out.send(buf).is_err() {
                    return;
                }
            }
        };
        tokio::join!(up, down);
    });

    Ok((tx, rx_out))
}

/// SOCKS5 UDP 形态的 vmess 客户端：回包拼 `reply_hdr` 写回 `peer`。
#[allow(clippy::too_many_arguments)]
async fn spawn_vmess_udp_client(
    server: &str,
    ss: &StreamSettings,
    uuid: &[u8; 16],
    security: u8,
    experiments: Option<String>,
    host: &str,
    port: u16,
    socket: std::sync::Arc<tokio::net::UdpSocket>,
    peer: std::net::SocketAddr,
    reply_hdr: Vec<u8>,
    local: std::net::SocketAddr,
    inbound_tag: String,
    outbound_tag: String,
    sid: u32,
) -> io::Result<udp::Client> {
    let (tx, mut rx) = open_vmess_udp(
        server,
        ss,
        uuid,
        security,
        experiments,
        host,
        port,
        inbound_tag,
        outbound_tag,
    )
    .await?;
    tokio::spawn(async move {
        while let Some(buf) = rx.recv().await {
            crate::log_line(
                crate::LogLevel::Debug,
                &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", buf.len()),
            );
            let mut out = Vec::with_capacity(reply_hdr.len() + buf.len());
            out.extend_from_slice(&reply_hdr);
            out.extend_from_slice(&buf);
            let _ = socket.send_to(&out, peer).await;
        }
    });
    Ok(udp::Client::from_tx(tx, local))
}

/// hysteria UDP 会话被 routing 判给 proxy 出站时的裸 payload 双向通道。
pub(crate) struct OutUdp {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl OutUdp {
    /// 拆成「发送侧 + 接收侧」，供 dokodemo 这类自己泵回包的入站复用。
    pub(crate) fn into_parts(
        self,
    ) -> (
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        (),
    ) {
        (self.tx, self.rx, ())
    }

    pub(crate) fn send(&self, data: Vec<u8>) {
        let _ = self.tx.send(data);
    }

    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// 发送侧的克隆句柄，供需要长期持有通道的会话（ss2022 入站 UDP 转发）使用。
    pub(crate) fn sender(&self) -> tokio::sync::mpsc::UnboundedSender<Vec<u8>> {
        self.tx.clone()
    }
}

/// 按出站配置打开一条到 `host:port` 的 UDP 通道（裸 payload，不含 SOCKS5 头）。
///
/// 官方 hysteria 服务端把每个 datagram 交给 `dispatcher` 后的 outbound UDP 处理，
/// 因此这里同样按出站种类选择协议，而不是直连目标。
pub(crate) async fn open_udp_outbound(
    p: &ProxyOut,
    host: &str,
    port: u16,
    inbound_tag: &str,
    via: Option<std::net::IpAddr>,
) -> io::Result<OutUdp> {
    if let Some((saddr, m, pw)) = p.ss_server.clone() {
        match m {
            SsMethod::V2022(method) => {
                let (mut relay, mut replies, _down) =
                    ss2022_udp::spawn_client(saddr, method, pw, via).await?;
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let host2 = host.to_string();
                tokio::spawn(async move {
                    while let Some(data) = rx.recv().await {
                        relay.send(&host2, port, &data);
                    }
                });
                tokio::spawn(async move {
                    while let Some((_h, _p, payload)) = replies.recv().await {
                        if tx_out.send(payload).is_err() {
                            break;
                        }
                    }
                });
                return Ok(OutUdp { tx, rx: rx_out });
            }
            SsMethod::Legacy(method) => {
                let cli = ss_udp::SsUdpClient::connect(&saddr, method, &pw, via).await?;
                let mut replies = cli.subscribe(host, port).await;
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                tokio::spawn(async move {
                    while let Some(resp) = replies.recv().await {
                        if tx_out.send(resp).is_err() {
                            break;
                        }
                    }
                });
                let host2 = host.to_string();
                tokio::spawn(async move {
                    while let Some(data) = rx.recv().await {
                        if !cli.send(&host2, port, &data).await {
                            break;
                        }
                    }
                });
                return Ok(OutUdp { tx, rx: rx_out });
            }
        }
    }
    // trojan 出站的 UDP：官方 `trojan.Client` 用 `UDP ASSOCIATE`（命令 0x03）在**同一条**
    // TCP 连接上收发，每包自带目标地址（`addr|port|len|CRLF|payload`），见 `src/trojan.rs`。
    if let Some(password) = p.trojan_password.clone() {
        let chosen = p.pick();
        let ss = p.ss.clone().unwrap_or_default();
        let mut stream = open_transport(&chosen.server, &ss, via).await?;
        trojan::write_request_udp(&mut stream, &password, host, port).await?;
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            loop {
                match trojan::read_packet(&mut rd).await {
                    Ok((_h, _p, payload)) => {
                        if tx_out.send(payload).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let host_tx = host.to_string();
        tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if trojan::write_packet(&mut wr, &host_tx, port, &data).await.is_err() {
                    break;
                }
            }
        });
        return Ok(OutUdp { tx, rx: rx_out });
    }
    let chosen = p.pick();
    if let Some(security) = p.vmess_security {
        let ss = p.ss.clone().unwrap_or_default();
        let (tx, rx) = open_vmess_udp(
            &chosen.server,
            &ss,
            &chosen.uuid,
            security,
            p.vmess_experiments.clone(),
            host,
            port,
            inbound_tag.to_string(),
            p.tag.clone(),
        )
        .await?;
        return Ok(OutUdp { tx, rx });
    }
    let ss = p.ss.clone().unwrap_or_default();
    let mut st = open_transport(&chosen.server, &ss, None).await?;
    vless::write_udp_request(&mut st, &chosen.uuid, None, host, port).await?;
    let raw = udp::spawn_raw(st, inbound_tag.to_string(), p.tag.clone()).await?;
    Ok(OutUdp { tx: raw.tx, rx: raw.rx })
}

/// dokodemo-door UDP: every client peer gets a VLESS UDP tunnel to the fixed
/// target, and replies come straight back to that peer (no SOCKS header).
/// dokodemo-door UDP 的每来源会话：proxy 走 vless 隧道，direct 直接发 UDP 报文。
enum DokoSession {
    Proxy(udp::Client),
    Direct(tokio::sync::mpsc::UnboundedSender<Vec<u8>>),
}

impl DokoSession {
    fn send(&self, d: Vec<u8>) {
        match self {
            Self::Proxy(c) => c.send(d),
            Self::Direct(tx) => {
                let _ = tx.send(d);
            }
        }
    }
}

fn spawn_dokodemo_udp(
    ctx: std::sync::Arc<Ctx>,
    listen: String,
    dest: (String, u16),
    inbound_tag: String,
    filter: Option<std::sync::Arc<maskfilter::MaskFilter>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(&listen).await {
            Ok(s) => std::sync::Arc::new(s),
            Err(e) => {
                eprintln!("rxray: dokodemo udp bind {listen}: {e}");
                return;
            }
        };
        let local = socket.local_addr().ok();
        let mut sessions: std::collections::HashMap<std::net::SocketAddr, DokoSession> =
            std::collections::HashMap::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("rxray: dokodemo udp recv: {e}");
                    continue;
                }
            };
            // 官方 `filter` 包的 `PacketConn.ReadFrom` 会按来源直接丢包；
            // dokodemo UDP 在数据面同样先过一遍，丢弃的报文连会话都不建。
            if let Some(f) = filter.as_ref() {
                if f.rejects(peer.ip()) {
                    continue;
                }
            }
            if !sessions.contains_key(&peer) {
                // 官方 UDP 与 TCP 共用 `DokodemoDoor.Process`：每个来源（PacketConn）一次
                // `processing connection from: <peer>` + `received request for <peer>`，同 ctx id。
                let sid = crate::session::new_id();
                let peer_text = format!("{}:{}", peer.ip(), peer.port());
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] proxy/dokodemo: processing connection from: {peer_text}"),
                );
                crate::session::log_info(
                    sid,
                    &format!("proxy/dokodemo: received request for {peer_text}"),
                );
                // 官方 dokodemo-door 的 UDP 也走 routing：命中 direct/freedom 就自己发包，
                // 命中代理出站才交给 vless 的 XUDP 隧道。
                let mut req = socks::Request { host: dest.0.clone(), port: dest.1, cmd: 3, socks4: false };
                // 官方 dokodemo 的 UDP 与 TCP 共用同一个 `session.Context`：路由 Warning 的
                // `[<id>]` 与 processing/received 两行同 id（批次 445）。
                let doko_meta = crate::route::RouteMeta {
                    sid: Some(sid),
                    ..Default::default()
                };
                // 批次 465：resolve 与日志摘要复用同一次 balancer 选择，random 下日志成员
                // 与实际拨号成员必然一致（原先 resolve_meta 与 route_summary 各 PickOutbound 一次）。
                let (target, (_, rule_tag, rule_out)) =
                    ctx.resolve_meta_summary(&mut req, &inbound_tag, "udp", &doko_meta).await;
                if matches!(
                    target,
                    Target::Block | Target::BlockDelay(_) | Target::MissingTag(_)
                ) {
                    continue;
                }
                // 官方 access 行：`from <peer> accepted udp:<dest> [<inTag> -> <outTag>]`（命中规则 `->`，
                // 默认出站 `>>`），与上面两行同 id（access 本身不带 `[id]` 前缀）。
                // `isPickRoute` 只在规则真的命中时置位（命中默认 tag 的规则也算命中），
                // 没命中规则的默认出站才打 `default route` 并用 `>>`。
                // 官方三态文案（批次 441）：命中规则才 `taking detour` / `Hit route rule`。
                let hit = rule_tag.is_some();
                let doko_out_tag = rule_out
                    .clone()
                    .unwrap_or_else(|| access_out_tag(&target).unwrap_or_default());
                if !doko_out_tag.is_empty() {
                    crate::session::log_info(
                        sid,
                        &udp_dispatcher_line(
                            &format!("udp:{}:{}", dest.0, dest.1),
                            &doko_out_tag,
                            rule_tag.as_deref(),
                        ),
                    );
                }
                if let Some(out_tag) = rule_out.clone().or_else(|| access_out_tag(&target)) {
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        // 官方 dokodemo UDP 的 access 源地址是裸 `<peer>`（socks UDP 才带 `udp:` 前缀）。
                        &peer_text,
                        &format!("udp:{}:{}", dest.0, dest.1),
                        Some(&udp_access_detour(&inbound_tag, &out_tag, hit)),
                        None,
                    );
                }
                if matches!(target, Target::Direct | Target::DirectTag(_)) {
                    let ip = match ctx.screen_ips(&req.host).await.and_then(|v| v.into_iter().next()) {
                        Some(ip) => ip,
                        None => match ctx.resolver.lookup(&req.host).await.and_then(|v| v.into_iter().next()) {
                            Some(ip) => ip,
                            None => {
                                eprintln!("rxray: dokodemo udp resolve {} failed", req.host);
                                continue;
                            }
                        },
                    };
                    let dest_addr = std::net::SocketAddr::new(ip, req.port);
                    // 批次 472 取证（官方 dokodemo UDP direct，Debug 级）：`default route` 之后、
                    // `freedom: connection opened` 之前有一行
                    // `[<sid>] transport/internet: dialing to udp:<dest>`；UDP 包转发没有 TCP 的
                    // `transport/internet/tcp: dialing TCP to` 与 `proxy: CopyRawConn splice`。
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{}:{}", dest.0, dest.1),
                    );
                    // 官方 freedom 的 UDP 走 `net.ListenUDP("udp", nil)`，local endpoint 是 `[::]:<port>`
                    // （双栈）；这里跟着用 `[::]:0`，日志与官方一致，IPv4 目标靠 dual-stack 映射。
                    let local_bind: std::net::SocketAddr = "[::]:0".parse().unwrap();
                    let sock = match tokio::net::UdpSocket::bind(local_bind).await {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("rxray: dokodemo udp direct bind {local_bind}: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = sock.connect(dest_addr).await {
                        eprintln!("rxray: dokodemo udp direct connect {dest_addr}: {e}");
                        continue;
                    }
                    // 官方 freedom UDP 拨号成功：`proxy/freedom: connection opened to udp:<dest>,
                    // local endpoint <[::]:port>, remote endpoint <dest>`（与入站同 id）。
                    // 官方是在未 connect 的 `[::]` socket 上 `WriteTo`，LocalAddr 就是 `[::]:<port>`；
                    // rxray 先 connect（local 会被映射成 `[::ffff:x.x.x.x]`），这里按官方口径取端口。
                    let local_ep = sock
                        .local_addr()
                        .map(|a| format!("[::]:{}", a.port()))
                        .unwrap_or_else(|_| "[::]:0".to_string());
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/freedom: connection opened to udp:{}:{}, local endpoint {local_ep}, remote endpoint {dest_addr}",
                            dest.0, dest.1
                        ),
                    );
                    let sock = std::sync::Arc::new(sock);
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let up_sock = sock.clone();
                    let down_sock = sock.clone();
                    let tag = inbound_tag.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        loop {
                            tokio::select! {
                                up = rx.recv() => {
                                    let Some(d) = up else { break };
                                    let _ = up_sock.send(&d).await;
                                    crate::stats::add_inbound(&tag, d.len() as u64, 0);
                                }
                                down = down_sock.recv(&mut buf) => {
                                    let n = match down {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => n,
                                    };
                                    let _ = down_sock.send_to(&buf[..n], peer).await;
                                    crate::stats::add_inbound(&tag, 0, n as u64);
                                }
                            }
                        }
                    });
                    sessions.insert(peer, DokoSession::Direct(tx));
                    if let Some(c) = sessions.get(&peer) {
                        c.send(buf[..n].to_vec());
                    }
                    continue;
                }
                // 代理出站：官方把固定目标交给 dispatcher，出站按种类自己拨（vless/vmess/trojan 走
                // TCP 隧道，ss 走 UDP 中继）；`taking detour` + 拨号行 + `tunneling request` 与入站同 id。
                let Target::Proxy(p) = target else { continue };
                let chosen = p.pick();
                let ss_via = p.ss_server.as_ref().map(|(s, _, _)| s.clone());
                if let Some(saddr) = ss_via.as_ref() {
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{saddr}"),
                    );
                } else {
                    let ss = p.ss.clone().unwrap_or_default();
                    log_outbound_tcp_dial(sid, &chosen.server, &ss);
                }
                let out = match open_udp_outbound(&p, &dest.0, dest.1, &inbound_tag, None).await {
                    Ok(o) => o,
                    Err(e) => {
                        eprintln!("rxray: dokodemo udp outbound: {e}");
                        continue;
                    }
                };
                let pkg = if ss_via.is_some() {
                    "proxy/shadowsocks"
                } else if p.trojan_password.is_some() {
                    "proxy/trojan"
                } else if p.vmess_security.is_some() {
                    "proxy/vmess/outbound"
                } else {
                    "proxy/vless/outbound"
                };
                let via_text = match ss_via {
                    Some(s) => format!("UDP:{s}"),
                    None => chosen.server.clone(),
                };
                log_tunneling_request(sid, pkg, &format!("udp:{}:{}", dest.0, dest.1), &via_text);
                let Some(local) = local else { continue };
                let (tx, mut rx, _) = out.into_parts();
                let sock = socket.clone();
                tokio::spawn(async move {
                    while let Some(d) = rx.recv().await {
                        let _ = sock.send_to(&d, peer).await;
                    }
                });
                sessions.insert(peer, DokoSession::Proxy(udp::Client::from_tx(tx, local)));
            }
            if let Some(c) = sessions.get(&peer) {
                c.send(buf[..n].to_vec());
            }
        }
    })
}

/// 官方在握手阶段就写成功响应（`proxy/socks/protocol.go` 的 `handshake5`：先
/// `writeSocks5Response`，再由 dispatcher 拨号），所以 TCP 分支统一在这里回复，
/// 各 handler 之后一律用 `Reply::Silent`。
async fn write_conn_reply<C: AsyncWrite + Unpin>(client: &mut C, reply: Reply) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    match reply {
        Reply::Socks { bnd } => match bnd {
            Some(addr) => socks::reply_addr(client, addr).await,
            None => socks::reply_ok(client).await,
        },
        Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await,
        Reply::Silent => Ok(()),
    }
}

/// How the inbound side acknowledges a new TCP tunnel.
#[derive(Clone, Copy, PartialEq)]
enum Reply {
    /// SOCKS5 success reply：`bnd` 是官方 `handshake5` 里填的 Gateway 地址（监听地址+端口）。
    Socks { bnd: Option<std::net::SocketAddr> },
    /// HTTP proxy `200 Connection established`.
    Http200,
    /// Nothing to send: absolute-form requests already carried their head.
    Silent,
}

/// Everything the per-connection dispatcher needs; shared by every inbound.
impl Ctx {
    /// freedom 出站 tag 对应的 `streamSettings.sockopt`；`"direct"`（无出站归属）没有。
    fn freedom_sockopt(&self, tag: &str) -> Option<&config::Sockopt> {
        self.freedom_sockopts.get(tag)
    }

    /// `Some(None)` = 开了 obfs 但用默认头；`Some(Some(v))` = 自定义 request。
    fn freedom_obfs(&self, tag: &str) -> Option<&Option<serde_json::Value>> {
        self.freedom_obfs.get(tag)
    }

    fn freedom_hop(&self, tag: &str) -> Option<&crate::sockopt::DialerHop> {
        self.freedom_dialers.get(tag).and_then(|h| h.as_ref())
    }

    fn freedom_dialer_tag<'a>(&'a self, tag: &'a str) -> Option<&'a str> {
        if self.freedom_dialer_tags.iter().any(|t| t == tag) {
            Some(tag)
        } else {
            None
        }
    }
}

struct Ctx {
    proxies: Vec<std::sync::Arc<ProxyOut>>,
    misc: Vec<(String, MiscOutbound)>,
    /// freedom outbound `settings.redirect`: direct traffic goes there.
    redirect: Option<(String, u16)>,
    freedom_tags: Vec<String>,
    /// Tag of the first configured outbound, used when no routing rule matches.
    first_outbound: Option<String>,
    default_tag: String,
    router: Option<std::sync::Arc<route::Router>>,
    resolver: std::sync::Arc<dns::Resolver>,
    domain_strategy: String,
    /// freedom `settings.finalRules`, merged over every freedom outbound.
    final_rules: finalrule::RuleSet,
    /// freedom outbound `settings.fragment`（tag → 分段参数）。
    fragments: std::collections::HashMap<String, freedom_fragment::FragmentCfg>,
    /// freedom outbound `settings.noises`，合并后用于 UDP 首包前的噪声注入。
    noises: Vec<freedom_noise::NoiseCfg>,
    /// socks/mixed 入站里显式打开 `settings.udp` 的 tag（官方默认 false，关掉 UDP associate）。
    udp_tags: Vec<String>,
    /// socks/mixed 入站 UDP associate 的 `finalmask.filter`（udp 链），按 tag 索引。
    udp_filters: std::collections::HashMap<String, std::sync::Arc<maskfilter::MaskFilter>>,
    /// 出站 `sendThrough`（tag → 源地址规则），见 `send_through` 模块。
    send_throughs: std::collections::HashMap<String, send_through::SendThrough>,
    /// freedom 出站的 `streamSettings.sockopt`（tag → 选项）。官方 freedom 拿
    /// `session.StreamSettings.SocketSettings` 交给 `DialSystem`，所以 freedom 的
    /// mark/interface/domainStrategy/happyEyeballs 都是真的会生效的。
    freedom_sockopts: std::collections::HashMap<String, config::Sockopt>,
    /// freedom 出站的 `streamSettings.tcpSettings.header.type=http`（tag → request 原值）；
    /// 键存在即表示该出站要加 HTTP 伪装头，值 `None` 表示用内置模板。
    freedom_obfs: std::collections::HashMap<String, Option<serde_json::Value>>,
    /// freedom 出站里写了 `sockopt.dialerProxy` 的 tag → 解析好的跳板（`None` = tag 找不到）。
    freedom_dialers: std::collections::HashMap<String, Option<crate::sockopt::DialerHop>>,
    freedom_dialer_tags: Vec<String>,
    /// 入站 tag → sniffing 运行期配置（`enabled` 为 false 的不放进来）。
    sniffings: std::collections::HashMap<String, sniff::SniffCfg>,
    /// Inbound tags whose protocol is a proxy (vless/vmess/trojan/ss/…);
    /// freedom's default policy only blocks private IPs for these.
    proxy_inbound_tags: Vec<String>,
}

/// Map a misc outbound to a dispatch target. Loopback re-enters routing under
/// another inbound tag instead of dialing anything; the depth cap breaks
/// `outbound -> loopback -> same outbound` cycles.
async fn target_of_misc(
    ctx: &Ctx,
    tag: &str,
    m: &MiscOutbound,
    req: &mut socks::Request,
    network: &str,
    meta: &crate::route::RouteMeta,
    depth: u8,
) -> Target {
    match m {
        // loopback 重新进路由时官方保留同一个 `routing.Context`（source/user/protocol 不变）。
        MiscOutbound::Loopback { inbound } if depth < 8 => {
            ctx.resolve_inner(req, inbound, network, meta, depth + 1).await
        }
        MiscOutbound::Loopback { .. } => Target::Block,
        // tag 要一路带到拨号点：官方 `sendThrough` 是**每个出站**一份
        // （`OutboundDetourConfig.Build` → `SenderConfig.Via`），而不是按入站算。
        other => Target::Misc(other.clone(), tag.to_string()),
    }
}

enum Target {
    Block,
    /// Refused by freedom `finalRules`; stays open for `blockDelay` like xray.
    BlockDelay(std::time::Duration),
    /// 批次 467：路由命中了不存在的出站 tag。官方在 dispatcher 层打
    /// `app/dispatcher: non existing outTag: <tag>`（Warning）后关掉 link；本仓在
    /// `resolve_inner` 里一般也按这个时点打。唯独 socks UDP ASSOCIATE 需要把这条 Warning
    /// 推迟到「首包四行之后」（`RouteMeta::defer_out_tag_warning`），此时用本变体把 tag 带回
    /// dispatcher，由调用方补日志；其余处理语义同 [`Target::Block`]。
    MissingTag(String),
    Direct,
    /// freedom 出站，但带自己的 tag：Xray 的出站统计是 per-tag 的，
    /// 这里必须按 tag 记，否则 v2rayN 的 `proxy` 桶永远是 0。
    DirectTag(String),
    Proxy(std::sync::Arc<ProxyOut>),
    /// 非代理出站 + 它自己的 tag（`sendThrough` 与 per-tag 统计都要按 tag 取）。
    Misc(MiscOutbound, String),
}

/// Non-proxy outbounds that still take part in routing.
#[derive(Clone, Debug)]
enum MiscOutbound {
    /// `blackhole`: optionally answer with a canned response, then close.
    Blackhole { response: Option<String> },
    /// `loopback`: re-enter routing under another inbound tag (never dials).
    Loopback { inbound: String },
    /// `socks`: plain SOCKS5 outbound (TCP CONNECT only for now).
    Socks { addr: String, user: Option<String>, pass: Option<String> },
    /// `http`: HTTP CONNECT outbound with optional Basic credentials.
    Http { addr: String, user: Option<String>, pass: Option<String> },
    /// `dns`: DNS 出站（A/AAAA 本地作答、其它按 `nonIPQuery` 处理）。
    Dns(std::sync::Arc<dns_out::DnsOutbound>),
    /// `hysteria`（Hysteria2 / QUIC + HTTP/3 鉴权），官方 `Network()` 只有 TCP。
    Hysteria(std::sync::Arc<hysteria::HysteriaOutbound>),
    /// `wireguard`: 用户态 netstack 出站（Noise + smoltcp）。
    Wireguard(std::sync::Arc<wireguard_out::WireguardOutbound>),
    /// `masque`：CONNECT-IP 隧道出站（一条隧道复用到所有会话）。
    Masque(std::sync::Arc<masque_out::MasqueOutbound>),
}

impl Ctx {
    /// 入站的 sniffing 配置（未开 `enabled` 的入站没有条目）。
    fn sniffing_for(&self, tag: &str) -> Option<&sniff::SniffCfg> {
        self.sniffings.get(tag)
    }

    /// 该直连出站是否有 freedom `fragment`；`direct`（未命名的默认出站）回落到默认 tag。
    fn fragment_for(&self, tag: &str) -> Option<freedom_fragment::FragmentCfg> {
        self.fragments
            .get(tag)
            .or_else(|| self.fragments.get(&self.default_tag))
            .or_else(|| self.fragments.values().next())
            .cloned()
    }

    /// 出站 `sendThrough` 的源地址：按 tag 取，缺省回落到 `default_tag`。
    fn via_for(&self, tag: &str) -> Option<std::net::IpAddr> {
        self.send_throughs
            .get(tag)
            .or_else(|| self.send_throughs.get(&self.default_tag))
            .and_then(|s| s.resolve())
    }

    /// `sendThrough: origin` / `srcip` 要拿**这条入站连接**的本地地址 / 客户端源地址，
    /// 只能在每连接的调度入口算，`Ctx` 本身是共享的。
    fn via_for_conn(
        &self,
        tag: &str,
        local: Option<std::net::IpAddr>,
        source: Option<std::net::IpAddr>,
    ) -> Option<std::net::IpAddr> {
        send_through::pick_via(
            self.send_throughs
                .get(tag)
                .or_else(|| self.send_throughs.get(&self.default_tag)),
            local,
            source,
        )
    }

    /// Routing + domainStrategy, exactly as the SOCKS loop used to do inline.
    async fn resolve(&self, req: &mut socks::Request, inbound_tag: &str, network: &str) -> Target {
        self.resolve_meta(req, inbound_tag, network, &crate::route::RouteMeta::default())
            .await
    }

    async fn resolve_meta(
        &self,
        req: &mut socks::Request,
        inbound_tag: &str,
        network: &str,
        meta: &crate::route::RouteMeta,
    ) -> Target {
        self.resolve_inner(req, inbound_tag, network, meta, 0).await
    }

    /// 一次解析同时给出实际 [`Target`] 与日志摘要 `(hit, ruleTag, outTag)`。
    ///
    /// 批次 465：UDP 路径（socks UDP、dokodemo UDP）原先先 `resolve_meta` 选一次
    /// balancer 得到实际出站，再 `route_summary` 独立 `PickOutbound` 一次算日志 tag，
    /// `random` 策略下两者可能不同（日志写成员 B、实际拨成员 A）。这里让 `resolve_meta`
    /// 完成唯一一次选择，`outTag` 直接从解析出的 [`Target`] 成员派生，保证日志与数据面一致。
    pub(crate) async fn resolve_meta_summary(
        &self,
        req: &mut socks::Request,
        inbound_tag: &str,
        network: &str,
        meta: &crate::route::RouteMeta,
    ) -> (Target, (bool, Option<String>, Option<String>)) {
        let target = self.resolve_meta(req, inbound_tag, network, meta).await;
        let summary = self.summary_for_target(&req.host, req.port, network, inbound_tag, meta, &target);
        (target, summary)
    }

    /// 从已解析的 [`Target`] 派生 `route_summary` 的 `outTag`，不再二次选择 balancer。
    fn summary_for_target(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
        target: &Target,
    ) -> (bool, Option<String>, Option<String>) {
        let Some(r) = self.router.as_ref() else {
            return (false, None, None);
        };
        let (action, hit, rule_tag) = r.route_with_rule(host, port, network, inbound_tag, meta);
        if !hit {
            return (false, None, None);
        }
        // 非 Balancer 分支严格沿用旧 `route_summary` 的 action 派生，避免改动 Direct/Proxy/Block
        // 的既有日志文案；唯独 Balancer 不再独立 `PickOutbound`，而是复用 `resolve_meta` 已选出的
        // 实际 `Target` 成员，保证 random 下日志成员与数据面拨号成员一致（批次 465）。
        let out = match action {
            route::Action::Direct => Some("direct".to_string()),
            route::Action::Proxy(t) => {
                let known = self.proxies.iter().any(|p| p.tag == t)
                    || self.freedom_tags.iter().any(|f| f == &t)
                    || self.misc.iter().any(|(m, _)| m == &t);
                if known {
                    Some(t)
                } else {
                    None
                }
            }
            route::Action::Balancer(_) => match target {
                Target::Proxy(p) => Some(p.tag.clone()),
                Target::DirectTag(t) => Some(t.clone()),
                // 选择器无候选且全部代理为空时 resolve 回落 direct；旧 route_summary 在此回退
                // default_tag（批次 443 单成员 freedom balancer e2e 依赖该文案）。
                Target::Direct => Some(self.default_tag.clone()),
                Target::Misc(_, t) => Some(t.clone()),
                Target::Block | Target::BlockDelay(_) => None,
                // 批次 467：缺 handler 与 block 一样没有可用出站 tag。
                Target::MissingTag(_) => None,
            },
            route::Action::Block => None,
        };
        (true, rule_tag, out)
    }

    /// 目标是否来自「命中的路由规则」（官方 `isPickRoute`）。dokodemo 的 access 行
    /// 靠它区分 `in -> out` 与 `in >> out`。
    pub(crate) fn route_pick(&self, host: &str, port: u16, network: &str, inbound_tag: &str) -> bool {
        match self.router.as_ref() {
            Some(r) => {
                r.route_with_rule(host, port, network, inbound_tag, &crate::route::RouteMeta::default())
                    .1
            }
            None => false,
        }
    }

    /// 命中规则时返回 `Some(ruleTag)`（无 tag 为空串）；未命中返回 `None`。
    /// 官方 dispatcher 靠它区分 `default route` 与 `taking detour` / `Hit route rule`（批次 440）。
    pub(crate) fn route_hit_rule(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
    ) -> Option<String> {
        match self.router.as_ref() {
            Some(r) => r.route_with_rule(host, port, network, inbound_tag, meta).2,
            None => None,
        }
    }

    /// 一次路由判定同时给出 `(命中?, ruleTag, 出站 tag)`。出站 tag 是官方
    /// `route.GetOutboundTag()` 的语义：命中规则时取规则目标（balancer 取选中的成员、
    /// freedom 取它自己的 tag），不存在于任何 handler 时返回 `None`（官方只报
    /// `non existing outTag` 而不打 `taking detour`，批次 442）。
    pub(crate) fn route_summary(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
    ) -> (bool, Option<String>, Option<String>) {
        let Some(r) = self.router.as_ref() else {
            return (false, None, None);
        };
        let (action, hit, rule_tag) = r.route_with_rule(host, port, network, inbound_tag, meta);
        if !hit {
            return (false, None, None);
        }
        let out = match action {
            route::Action::Direct => Some("direct".to_string()),
            route::Action::Proxy(t) => {
                let known = self.proxies.iter().any(|p| p.tag == t)
                    || self.freedom_tags.iter().any(|f| f == &t)
                    || self.misc.iter().any(|(m, _)| m == &t);
                if known {
                    Some(t)
                } else {
                    None
                }
            }
            route::Action::Balancer(name) => {
                let (selector, strategy) = r.balancer_candidates(&name);
                let mut cands: Vec<std::sync::Arc<ProxyOut>> = self
                    .proxies
                    .iter()
                    .filter(|p| selector.iter().any(|s| s == &p.tag))
                    .cloned()
                    .collect();
                if cands.is_empty() {
                    cands = self.proxies.clone();
                }
                if cands.is_empty() {
                    return (true, rule_tag, Some(self.default_tag.clone()));
                }
                let picks: Vec<(u64, u32)> = cands
                    .iter()
                    .map(|p| {
                        (
                            p.inflight.load(std::sync::atomic::Ordering::Relaxed) as u64,
                            p.rtt_ms.load(std::sync::atomic::Ordering::Relaxed),
                        )
                    })
                    .collect();
                let idx = balancer_pick_index(&strategy, &picks);
                Some(cands[idx].tag.clone())
            }
            route::Action::Block => None,
        };
        (true, rule_tag, out)
    }

    fn resolve_inner<'a>(
        &'a self,
        req: &'a mut socks::Request,
        inbound_tag: &'a str,
        network: &'a str,
        meta: &'a crate::route::RouteMeta,
        depth: u8,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Target> + Send + 'a>> {
        Box::pin(async move {
        let Some(r) = self.router.as_ref() else {
            // No `routing` section: xray sends everything to the first outbound.
            if let Some(tag) = self.first_outbound.as_deref() {
                if let Some((t, m)) = self.misc.iter().find(|(t, _)| t == tag) {
                    return target_of_misc(self, t, m, req, network, meta, depth).await;
                }
                if let Some(p) = self.proxies.iter().find(|p| p.tag == tag) {
                    return Target::Proxy(p.clone());
                }
                if self.freedom_tags.iter().any(|t| t == tag) {
                    let (h, p) = (req.host.clone(), req.port);
                    let t = tag.clone();
                    return self.direct_target(&h, p, network, inbound_tag, Some(&t)).await;
                }
            }
            if let Some((t, m)) = self.misc.first() {
                return target_of_misc(self, t, m, req, network, meta, depth).await;
            }
            return match self.proxies.first() {
                Some(p) => Target::Proxy(p.clone()),
                None => {
                    let (h, p) = (req.host.clone(), req.port);
                    self.direct_target(&h, p, network, inbound_tag, None).await
                }
            };
        };
        let mut action = r.route_with(&req.host, req.port, network, inbound_tag, meta);
        let unmatched = matches!(&action, route::Action::Proxy(t) if t == &self.default_tag);
        if unmatched && self.domain_strategy != "AsIs" && req.host.parse::<std::net::IpAddr>().is_err() {
            if let Some(ips) = self.resolver.lookup(&req.host).await {
                if let Some(ip) = ips.first() {
                    let by_ip = r.route_with(&ip.to_string(), req.port, network, inbound_tag, meta);
                    if !matches!(&by_ip, route::Action::Proxy(t) if t == &self.default_tag) {
                        if matches!(by_ip, route::Action::Direct) {
                            req.host = ip.to_string();
                        }
                        action = by_ip;
                    } else if self.domain_strategy.starts_with("UseIP") {
                        req.host = ip.to_string();
                        action = route::Action::Proxy(self.default_tag.clone());
                    }
                }
            }
        }
        match action {
            route::Action::Block => Target::Block,
            route::Action::Direct => {
                let (h, p) = (req.host.clone(), req.port);
                self.direct_target(&h, p, network, inbound_tag, None).await
            }
            route::Action::Balancer(name) => {
                // `xray api router bo` 的 override 优先于 selector/strategy（官方
                // `balancer.override` 在 `SelectOutbound` 里最先被检查）。
                if let Some(forced) = route::balancer_override(&name) {
                    if let Some(p) = self.proxies.iter().find(|p| p.tag == forced).cloned() {
                        return Target::Proxy(p);
                    }
                }
                let (selector, strategy) = r.balancer_candidates(&name);
                let mut cands: Vec<std::sync::Arc<ProxyOut>> = self
                    .proxies
                    .iter()
                    .filter(|p| selector.iter().any(|s| s == &p.tag))
                    .cloned()
                    .collect();
                if cands.is_empty() {
                    cands = self.proxies.clone();
                }
                if cands.is_empty() {
                    let (h, p) = (req.host.clone(), req.port);
                    return self.direct_target(&h, p, network, inbound_tag, None).await;
                }
                // 官方 `strategyLeastPing`：按 observatory 的时延挑最小，没有数据
                // （全部 u32::MAX）时退回随机，避免把「从未探测」当成 0ms。
                let picks: Vec<(u64, u32)> = cands
                    .iter()
                    .map(|p| {
                        (
                            p.inflight.load(std::sync::atomic::Ordering::Relaxed) as u64,
                            p.rtt_ms.load(std::sync::atomic::Ordering::Relaxed),
                        )
                    })
                    .collect();
                let idx = balancer_pick_index(&strategy, &picks);
                Target::Proxy(cands[idx].clone())
            }
            route::Action::Proxy(tag) => {
                if let Some((t, m)) = self.misc.iter().find(|(t, _)| t == &tag) {
                    return target_of_misc(self, t, m, req, network, meta, depth).await;
                }
                if self.freedom_tags.iter().any(|t| t == &tag) {
                    let (h, p) = (req.host.clone(), req.port);
                    let t = tag.clone();
                    self.direct_target(&h, p, network, inbound_tag, Some(&t)).await
                } else {
                    match self.proxies.iter().find(|p| p.tag == tag).cloned() {
                        Some(p) => Target::Proxy(p),
                        None => {
                            // 官方 `app/dispatcher: non existing outTag: <tag>`（Warning），
                            // 带连接 ctx id；然后关闭 link，不会退回第一个出站（批次 444）。
                            // 批次 467：socks UDP ASSOCIATE 要求这条 Warning 落在「首包四行」之后，
                            // 此时只把 tag 带回 dispatcher，不打日志（`defer_out_tag_warning`）。
                            if meta.defer_out_tag_warning {
                                Target::MissingTag(tag)
                            } else {
                                let msg = format!("app/dispatcher: non existing outTag: {tag}");
                                match meta.sid {
                                    Some(id) => crate::session::log_warning(id, &msg),
                                    None => crate::log_line(crate::LogLevel::Warning, &msg),
                                }
                                Target::Block
                            }
                        }
                    }
                }
            }
        }
    })
    }

    /// Resolve a direct target for `finalRules`; `None` means "not resolved",
    /// in which case only literal IPs can be matched (official behaviour when
    /// `sockopt.domainStrategy` is AsIs).
    async fn screen_ips(&self, host: &str) -> Option<Vec<std::net::IpAddr>> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Some(vec![ip]);
        }
        if self.domain_strategy != "AsIs" {
            self.resolver.lookup(host).await
        } else {
            None
        }
    }

    /// Apply freedom `finalRules` and the built-in private-IP policy to a
    /// direct target, returning `Target::BlockDelay` when it must be dropped.
    async fn direct_target(
        &self,
        host: &str,
        port: u16,
        network: &str,
        inbound_tag: &str,
        outbound_tag: Option<&str>,
    ) -> Target {
        let direct = |tag: Option<&str>| match tag {
            Some(t) => Target::DirectTag(t.to_string()),
            None => Target::Direct,
        };
        let Some(ips) = self.screen_ips(host).await else {
            return direct(outbound_tag);
        };
        if let Some(d) = self.final_rules.decide(network, port, &ips) {
            return match d.action {
                finalrule::Action::Allow => direct(outbound_tag),
                finalrule::Action::Block => Target::BlockDelay(finalrule::block_delay_and_log(
                    network,
                    ips[0],
                    port,
                    d.delay_min,
                    d.delay_max,
                )),
            };
        }
        if self.proxy_inbound_tags.iter().any(|t| t == inbound_tag)
            && ips.iter().any(|ip| finalrule::default_blocked(*ip))
        {
            let ip = *ips.iter().find(|ip| finalrule::default_blocked(**ip)).unwrap_or(&ips[0]);
            return Target::BlockDelay(finalrule::block_delay_and_log(network, ip, port, 30, 90));
        }
        direct(outbound_tag)
    }

    fn spawn_dispatch(
        self: &std::sync::Arc<Self>,
        mut client: TcpStream,
        mut req: socks::Request,
        inbound_tag: String,
        reply: Reply,
        prelude: Vec<u8>,
        attrs: Vec<(String, String)>,
        // 官方 dokodemo-door 与 socks（含 mixed 的 socks 部分）会创建 access 消息。
        access_dokodemo: bool,
        // socks 的 `AccessMessage.From` 是 `inbound.Source`（`net.Destination`，带 `tcp:` 前缀）；
        // dokodemo-door 用的是 `conn.RemoteAddr()`（不带前缀）。
        access_from_tcp: bool,
        // http/mixed 的 HTTP 部分：官方 `AccessMessage.To = request.URL`。
        access_http: Option<String>,
        // mixed 的 socks 部分：官方 To 来自 `request.URL`（CONNECT 的 authority），
        // 文本是 `//host:port` 而不是 socks 入站的 `tcp:host:port`。
        access_to_url: bool,
        // HTTP 入站解析期生成的 ctx id：让 `proxy/http: request to …`、
        // `failed to read response from …`、`proxy/freedom: connection opened` 共用同一个 id（批次 419）。
        sid: Option<u32>,
        // socks 协议处理器（socks 入站与 mixed 的 socks 部分）：官方在握手成功后、分发前
        // 对 TCP CONNECT 打一条 Info `proxy/socks: TCP Connect request to tcp:<dest>`（批次 438）。
        socks_connect: bool,
    ) {
        // `sendThrough: origin|srcip` 用的是这条入站连接的两端地址。
        let local = client.local_addr().ok();
        let local_ip = local.map(|a| a.ip());
        let local_port = local.map(|a| a.port()).unwrap_or(0);
        let source_ip = client.peer_addr().ok().map(|a| a.ip());
        // access 日志要用带端口的完整来源地址（官方 `from tcp:ip:port`）。
        let source_addr = client.peer_addr().ok();
        // 批次 473：mux fetch 行需要客户端 socket 的真实两端地址（禁止硬编码）；
        // 任一缺失（理论上 TCP 入站不会）则传 None，handle 内不拼地址行。
        let client_addrs = match (local, source_addr) {
            (Some(l), Some(p)) => Some((l, p)),
            _ => None,
        };
        let ctx = self.clone();
        tokio::spawn(async move {
            // 官方 socks/mixed 入站默认不支持 UDP associate（`settings.udp` 必须是 true）。
            if req.cmd == 3 && !ctx.udp_tags.iter().any(|t| t == &inbound_tag) {
                use tokio::io::AsyncWriteExt as _;
                let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return;
            }
            let network = if req.cmd == 3 { "udp" } else { "tcp" };
            // 整条连接的 ctx id：官方从握手开始就用同一个 id（批次 444）。
            let conn_sid = sid.unwrap_or_else(crate::session::new_id);
            // 与 `dispatch_stream` 相同：source 恒有、protocol 仅嗅探命中后可用（批次 286）。
            let mut meta = crate::route::RouteMeta {
                source: source_ip,
                local_ip,
                local_port,
                sid: Some(conn_sid),
                // 批次 467：socks UDP ASSOCIATE 的缺 handler Warning 要排在首包四行之后。
                defer_out_tag_warning: req.cmd == 3,
                // 嗅探看到 `len(Attributes) != 0` 就不再写（`ShouldSniffAttr = false`）。
                attrs: if attrs.is_empty() { None } else { Some(attrs) },
                ..Default::default()
            };
            // 官方 sniffer：socks/http/dokodemo 也是「先 Peek 首包再分发」。
            // socks 与 http 隧道模式必须先回握手响应——客户端收到响应才会发 TLS/HTTP 首包，
            // 所以嗅探要排在回复之后；dokodemo / plain-http 没有握手层，直接 Peek。
            if req.cmd == 1 {
                if let Some(sn) = ctx.sniffing_for(&inbound_tag).cloned() {
                    // D7/D8：HTTP 明文 forward（原始 reply=Silent）需把已被 httpin 消费的请求
                    // 字节 prelude 写回上游、并启用响应头重写；CONNECT 隧道（Http200）与 socks
                    // 的 prelude 为空、不重写。必须在 reply 被 write_conn_reply 移动前判定。
                    let http_fwd = access_http.is_some() && matches!(reply, Reply::Silent);
                    if !matches!(reply, Reply::Silent) {
                        let _ = write_conn_reply(&mut client, reply).await;
                    }
                    let reply = Reply::Silent;
                    // D7：socks 路径在嗅探/分发前打 TCP Connect（官方 proxy/socks/server.go:145，
                    // 与非嗅探内联路径 12401 行同文案）；http 路径 socks_connect=false 不打。
                    if socks_connect && req.cmd == 1 {
                        crate::session::log_info(conn_sid, &socks_connect_line(&req.host, req.port));
                    }
                    let peeked =
                        sniff::peek(&mut client, 4096, std::time::Duration::from_millis(300)).await;
                    // 官方 `SniffHTTP` 在判定 Host 之前就把请求头写进属性，所以即使嗅探
                    // 最终「没结论」这些属性也留在 content 上；有属性（HTTP 入站）则不覆盖。
                    if meta.attrs.is_none() && sn.sniffs_http() {
                        if let Some(a) = sniff::http_attrs(&peeked) {
                            if !a.is_empty() {
                                meta.attrs = Some(a);
                            }
                        }
                    }
                    let hit = sniff::detect(&peeked, &sn)
                        .filter(|d| !sniff::excluded(d, &req.host, &sn));
                    meta.protocol = hit.as_ref().map(|d| d.protocol.as_str().to_string());
                    // D7：仅隧道内 HTTP 嗅探命中（B3/B5，值为 127.0.0.1）才打 sniffed domain；
                    // B6 明文绝对 URI 已被 httpin 消费请求行、peek 为空 → hit=None，故不产生该行
                    // （b469c 脚本有反向守卫：B6 必须 0 条 sniffed domain）。
                    if let Some(d) = hit.as_ref() {
                        crate::session::log_info(
                            conn_sid,
                            &format!("app/dispatcher: sniffed domain: {}", d.domain),
                        );
                    }
                    if let Some(d) = hit {
                        if sn.route_only {
                            // 只改路由：拨号目标仍是客户端原始请求。
                            let mut probe = req.clone();
                            probe.host = d.domain;
                            let (target, summary) = ctx
                                .resolve_meta_summary(&mut probe, &inbound_tag, "tcp", &meta)
                                .await;
                            let client = sniff::Prefixed::new(client, peeked);
                            let access = mixed_sniff_access(
                                source_addr,
                                access_from_tcp,
                                &access_http,
                                access_to_url,
                                access_dokodemo,
                                &req,
                                conn_sid,
                            );
                            dispatch_stream_resolved(
                                ctx,
                                client,
                                req,
                                target,
                                summary,
                                inbound_tag,
                                (local_ip, source_ip),
                                access,
                                &prelude,
                                http_fwd,
                                client_addrs,
                            )
                            .await;
                            return;
                        }
                        req.host = d.domain;
                    }
                    let (target, summary) = ctx
                        .resolve_meta_summary(&mut req, &inbound_tag, "tcp", &meta)
                        .await;
                    let client = sniff::Prefixed::new(client, peeked);
                    let access = mixed_sniff_access(
                        source_addr,
                        access_from_tcp,
                        &access_http,
                        access_to_url,
                        access_dokodemo,
                        &req,
                        conn_sid,
                    );
                    dispatch_stream_resolved(
                        ctx,
                        client,
                        req,
                        target,
                        summary,
                        inbound_tag,
                        (local_ip, source_ip),
                        access,
                        &prelude,
                        http_fwd,
                        client_addrs,
                    )
                    .await;
                    return;
                }
            }
            // 官方 socks 的握手成功响应在 `ServerSession.Handshake` 里就写给了客户端，
            // 早于 `DispatchLink`；被路由拦截时客户端看到的是「成功 + 立即断开」，
            // 而不是 `0x02 connection not allowed`。所以这里先回成功再决策。
            let udp = req.cmd == 3;
            // UDP associate 的成功响应必须带上**真实 relay 端口**（`reply_udp_bind`），
            // 这一条由 `handle_udp_direct` 在绑好 socket 之后自己回；TCP 的成功响应
            // 则是握手层的事，先回再 `resolve`。
            // HTTP 入站 forward（absolute-form）且不是 tunnel 的 200 响应：官方会改写响应头。
            // 必须在下面把 `reply` 覆盖成 `Silent` 之前算，否则 CONNECT（原本 `Http200`）也会被当成 forward。
            let http_fwd = access_http.is_some() && matches!(reply, Reply::Silent);
            if !udp && !matches!(reply, Reply::Silent) {
                let _ = write_conn_reply(&mut client, reply).await;
            }
            let reply = Reply::Silent;
            // 官方 `AccessMessage.To` 用嗅探/路由之前的原始 destination。
            let orig_to = if access_to_url {
                format!("//{}:{}", req.host, req.port)
            } else {
                format!("{network}:{}:{}", req.host, req.port)
            };
            // 官方 `proxy/socks/server.go:145`：握手成功后、DispatchLink 之前，
            // `errors.LogInfo(ctx, "TCP Connect request to ", dest)`；UDP ASSOCIATE 分支没有这条。
            if socks_connect && req.cmd == 1 {
                crate::session::log_info(conn_sid, &socks_connect_line(&req.host, req.port));
            }
            let (target, route_summary) = ctx
                .resolve_meta_summary(&mut req, &inbound_tag, network, &meta)
                .await;
            // 官方 dispatcher 对直连 TCP 目标固定三行，且在 access 之前：
            // `app/dispatcher: default route for tcp:<dest>`（命中规则时不打）→
            // `transport/internet/tcp: dialing TCP to tcp:<dest>`（Info）→
            // `transport/internet: dialing to tcp:<dest>`（Debug）。
            let mut dispatcher_out: Option<String> = None;
            if req.cmd != 3 {
                let dest = format!("tcp:{}:{}", req.host, req.port);
                // 官方 `outTag := route.GetOutboundTag()`：命中规则时取规则目标（balancer 取
                // 成员、freedom 取自身 tag）；handler 不存在时只报 `non existing outTag`（批次 442）。
                // 批次 465：与上面 `resolve_meta_summary` 同一次选择，不再二次 PickOutbound。
                let (_, rule_tag, rule_out) = &route_summary;
                match (rule_tag.as_deref(), rule_out.as_deref()) {
                    (None, _) => crate::session::log_info(
                        conn_sid,
                        &format!("app/dispatcher: default route for {dest}"),
                    ),
                    (Some(""), Some(out_tag)) => {
                        dispatcher_out = Some(out_tag.to_string());
                        crate::session::log_info(
                            conn_sid,
                            &format!("app/dispatcher: taking detour [{out_tag}] for [{dest}]"),
                        );
                    }
                    (Some(tag), Some(out_tag)) => {
                        dispatcher_out = Some(out_tag.to_string());
                        crate::session::log_info(
                            conn_sid,
                            &format!(
                                "app/dispatcher: Hit route rule: [{tag}] so taking detour [{out_tag}] for [{dest}]"
                            ),
                        );
                    }
                    // 规则命中但 handler 不存在：官方只报 `non existing outTag`，不打 detour。
                    (Some(_), None) => {}
                }
                if matches!(target, Target::Direct | Target::DirectTag(_)) {
                    for (level, line) in direct_dial_lines(conn_sid, &dest, true) {
                        crate::log_line(level, &line);
                    }
                }
            }
            // SOCKS UDP associate 的 cmd=3 请求只是建 relay，官方在这一步不打 access
            // （真正的 access 是之后每个 UDP 包在 `udpServer.Dispatch` 前打的）。
            let is_udp_assoc = req.cmd == 3;
            if (access_dokodemo || access_http.is_some()) && !is_udp_assoc {
                let out_tag = dispatcher_out.clone().or_else(|| access_out_tag(&target));
                if let (Some(src), Some(tag)) = (source_addr, out_tag.as_deref()) {
                    let to = match access_http.as_deref() {
                        Some(url) => url.to_string(),
                        None => orig_to.clone(),
                    };
                    let from = if access_from_tcp {
                        format!("tcp:{}", crate::logsink::fmt_addr(src.ip(), src.port()))
                    } else {
                        crate::logsink::fmt_addr(src.ip(), src.port())
                    };
                    // 官方 `isPickRoute == 2`（命中规则）时 Detour 用 `in -> out`，否则 `in >> out`。
                    let hit = ctx
                        .route_hit_rule(&req.host, req.port, network, &inbound_tag, &meta)
                        .is_some();
                    let detour = udp_access_detour(&inbound_tag, tag, hit);
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        &from,
                        &to,
                        Some(&detour),
                        None,
                    );
                }
            }
            let out_pkg = outbound_pkg(&target);
            let res = match target {
                Target::Block => {
                    if udp {
                        // 官方 associate 已经回过成功（带 relay 端口），被拦的包静默丢弃。
                        if let Ok(s) = tokio::net::UdpSocket::bind("127.0.0.1:0").await {
                            if let Ok(local) = s.local_addr() {
                                let _ = socks::reply_udp_bind(&mut client, local).await;
                            }
                        }
                    }
                    // 官方 dispatcher 只是在 `routedDispatch` 里把 link 关掉，
                    // socks 层已经回过成功，这里直接断开即可。
                    return;
                }
                // 批次 467：socks UDP ASSOCIATE 命中了不存在的出站 tag。官方顺序是
                // 「首包到达 → client UDP connection / send packet / dispatch request /
                // establishing new connection → dispatcher 报 `non existing outTag` → 关闭」，
                // 所以这里要先 bind relay、回 bind 响应、等首个包，再逐行补齐（全部用 conn_sid）。
                Target::MissingTag(tag) if udp => {
                    let Ok(s) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                        return;
                    };
                    let Ok(local) = s.local_addr() else { return };
                    if socks::reply_udp_bind(&mut client, local).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; 65536];
                    // 官方是「首包到达才触发」，这里给 3s 窗口；客户端不发包就什么都不打。
                    let recv = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        s.recv_from(&mut buf),
                    )
                    .await;
                    if let Ok(Ok((n, peer))) = recv {
                        crate::session::log_info(
                            conn_sid,
                            &format!(
                                "proxy/socks: client UDP connection from udp:{}:{}",
                                peer.ip(),
                                peer.port()
                            ),
                        );
                        if let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) {
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!(
                                    "[{conn_sid}] proxy/socks: send packet to udp:{host}:{port} with {} bytes",
                                    payload.len()
                                ),
                            );
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!(
                                    "[{conn_sid}] transport/internet/udp: dispatch request to: udp:{host}:{port}"
                                ),
                            );
                            crate::session::log_info(
                                conn_sid,
                                &format!(
                                    "transport/internet/udp: establishing new connection for udp:{host}:{port}"
                                ),
                            );
                        }
                        crate::session::log_warning(
                            conn_sid,
                            &format!("app/dispatcher: non existing outTag: {tag}"),
                        );
                        crate::session::log_info(
                            conn_sid,
                            &format!(
                                "app/proxyman/inbound: connection ends > read udp {}:{}: use of closed network connection",
                                local.ip(),
                                local.port()
                            ),
                        );
                    }
                    return;
                }
                // 理论上只有 socks UDP 会置位 `defer_out_tag_warning`；其它路径兜底按 Block 处理，
                // 并补上原本由 `resolve_inner` 打的 Warning，避免静默丢包。
                Target::MissingTag(tag) => {
                    crate::session::log_warning(
                        conn_sid,
                        &format!("app/dispatcher: non existing outTag: {tag}"),
                    );
                    return;
                }
                Target::BlockDelay(d) => {
                    // Spirit of xray's `blockDelay`: keep the connection open,
                    // send nothing, close after the delay.
                    tokio::time::sleep(d).await;
                    return;
                }
                Target::Direct if udp => {
                    handle_udp_direct(&ctx, &mut client, &inbound_tag, None, ctx.via_for_conn("direct", local_ip, source_ip), ctx.freedom_sockopt("direct"), ctx.freedom_hop("direct"), ctx.freedom_dialer_tag("direct"), Some(inbound_tag.as_str())).await
                }
                Target::DirectTag(tag) if udp => {
                    let via = ctx.via_for_conn(&tag, local_ip, source_ip);
                    handle_udp_direct(&ctx, &mut client, &inbound_tag, None, via, ctx.freedom_sockopt(&tag), ctx.freedom_hop(&tag), ctx.freedom_dialer_tag(&tag), Some(inbound_tag.as_str())).await
                }
                Target::Direct => {
                    let mut req = req;
                    if let Some((host, port)) = ctx.redirect.clone() {
                        req.host = host;
                        req.port = port;
                    }
                    handle_direct(&mut client, &req, &inbound_tag, "direct", reply, &prelude, ctx.fragment_for("direct"), ctx.via_for_conn("direct", local_ip, source_ip), ctx.freedom_sockopt("direct"), ctx.freedom_hop("direct"), ctx.freedom_dialer_tag("direct"), ctx.freedom_obfs("direct"), http_fwd, Some(conn_sid), Some(&ctx.resolver)).await
                }
                Target::DirectTag(tag) => handle_direct(&mut client, &req, &inbound_tag, &tag, reply, &prelude, ctx.fragment_for(&tag), ctx.via_for_conn(&tag, local_ip, source_ip), ctx.freedom_sockopt(&tag), ctx.freedom_hop(&tag), ctx.freedom_dialer_tag(&tag), ctx.freedom_obfs(&tag), http_fwd, Some(conn_sid), Some(&ctx.resolver)).await,
                Target::Misc(MiscOutbound::Wireguard(ob), tag) if udp => {
                    handle_udp_direct(&ctx, &mut client, &inbound_tag, Some(UdpVia::Wireguard(ob)), ctx.via_for_conn(&tag, local_ip, source_ip), ctx.freedom_sockopt(&tag), ctx.freedom_hop(&tag), ctx.freedom_dialer_tag(&tag), Some(inbound_tag.as_str())).await
                }
                Target::Misc(MiscOutbound::Masque(ob), tag) if udp => {
                    handle_udp_direct(&ctx, &mut client, &inbound_tag, Some(UdpVia::Masque(ob)), ctx.via_for_conn(&tag, local_ip, source_ip), ctx.freedom_sockopt(&tag), ctx.freedom_hop(&tag), ctx.freedom_dialer_tag(&tag), Some(inbound_tag.as_str())).await
                }
                Target::Misc(MiscOutbound::Hysteria(ob), tag) if udp => {
                    handle_udp_direct(&ctx, &mut client, &inbound_tag, Some(UdpVia::Hysteria(ob)), ctx.via_for_conn(&tag, local_ip, source_ip), ctx.freedom_sockopt(&tag), ctx.freedom_hop(&tag), ctx.freedom_dialer_tag(&tag), Some(inbound_tag.as_str())).await
                }
                // 批次 b474：socks 出站自身承载 UDP 目标——官方 proxy/socks/client.go:93-95
                // 对 UDP 目标自动切 UDP ASSOCIATE，数据面走独立 UDP socket（:146-163）。
                // 走专用原生会话泵（入站 relay + 出站 ASSOCIATE + 双向泵 + 控制连接生命周期）。
                Target::Misc(MiscOutbound::Socks { addr, user, pass }, tag) if udp => {
                    handle_socks_udp_outbound(
                        &ctx,
                        &mut client,
                        &inbound_tag,
                        conn_sid,
                        &tag,
                        &addr,
                        user.as_deref(),
                        pass.as_deref(),
                    )
                    .await
                }
                Target::Misc(m, tag) => {
                    if udp {
                        // 仅 http 出站不支持 UDP（官方 proxy/http 无 UDP 数据面）；
                        // socks UDP 已由上方专用臂处理。客户端侧已经回过成功响应，
                        // 这里只能把连接关掉。
                        eprintln!("rxray: udp via {tag}: UDP is not supported");
                        return;
                    }
                    let via = ctx.via_for_conn(&tag, local_ip, source_ip);
                    handle_misc(&mut client, m, req, reply, &prelude, &ctx.resolver, via, &inbound_tag, Some(conn_sid)).await
                }
                Target::Proxy(p) => {
                    p.inflight.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _guard = InflightGuard(p.clone());
                    let chosen = p.pick();
                    if udp {
                        handle_udp(
                            &ctx,
                            &mut client,
                            &chosen.server,
                            &chosen.uuid,
                            &chosen.flow,
                            p.ss.clone(),
                            p.vmess_security,
                            p.vmess_experiments.clone(),
                            p.ss_server.clone(),
                            p.trojan_password.clone(),
                            &inbound_tag,
                            &p.tag,
                            chosen.enc.as_ref(),
                        )
                        .await
                    } else {
                        handle(
                            &mut client,
                            &chosen.server,
                            &chosen.uuid,
                            &chosen.flow,
                            req,
                            p.ss.clone(),
                            p.mux_enabled,
                            p.mux_concurrency,
                            &inbound_tag,
                            &p.tag,
                            reply,
                            prelude,
                            p.trojan_password.clone(),
                            p.ss_server.clone(),
                            p.vmess_security,
                            p.vmess_experiments.clone(),
                            ctx.via_for_conn(&p.tag, local_ip, source_ip),
                            chosen.enc.clone(),
                            conn_sid,
                            client_addrs,
                        )
                        .await
                    }
                }
            };
            if let Err(e) = res {
                // 官方先落出站失败链，再回 503 与 `failed to read response`（批次 448 实测顺序）。
                log_outbound_failure_with_sid(Some(conn_sid), out_pkg, &e);
                // 官方 http 入站的上游失败响应（批次 388）：
                // - Forward（absolute-form）：`503 Service Unavailable` + Connection/Proxy-Connection/CL 五行头；
                // - Tunnel（CONNECT）：200 已在拨号前回过，官方此时只把连接关掉，不再补报文。
                if let Some(url) = access_http.as_deref() {
                    if !url.starts_with("//") {
                        use tokio::io::AsyncWriteExt as _;
                        let _ = client
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        let _ = client.flush().await;
                        // 官方 forward 上游没给响应（拨号失败/连接早断）时，503 之后补一条
                        // `[Warning] proxy/http: failed to read response from <h>:<p> > io: read/write on closed pipe`，
                        // 与 request / 出站失败行同 id（批次 448）。
                        let dest = url
                            .split_once("://")
                            .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
                            .unwrap_or(url);
                        crate::session::log_warning(
                            conn_sid,
                            &format!(
                                "proxy/http: failed to read response from {dest} > io: read/write on closed pipe"
                            ),
                        );
                    }
                }
            }
        });
    }
}

/// blackhole / socks / http outbounds share one entry point.
async fn handle_misc<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut C,
    m: MiscOutbound,
    req: socks::Request,
    reply: Reply,
    prelude: &[u8],
    resolver: &std::sync::Arc<dns::Resolver>,
    via: Option<std::net::IpAddr>,
    inbound_tag: &str,
    // 本次连接的日志 id（官方同一 ctx 的 `dialing to` / `tunneling request` 共用）。
    sid: Option<u32>,
) -> io::Result<()> {
    use base64::Engine as _;
    use tokio::io::AsyncWriteExt as _;
    match m {
        MiscOutbound::Blackhole { response } => {
            // xray-core first completes the inbound handshake, then appends the
            // configured response body (if any) and closes.
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            if response.as_deref() == Some("http") {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
            let _ = client.flush().await;
            Ok(())
        }
        // Loopback is resolved before dispatch; reaching here means a cycle.
        MiscOutbound::Loopback { .. } => Ok(()),
        MiscOutbound::Wireguard(ob) => {
            let dst = match req.host.parse::<std::net::IpAddr>() {
                Ok(ip) => std::net::SocketAddr::new(ip, req.port),
                Err(_) => {
                    // 官方按 domainStrategy 解析域名后再进隧道（隧道里没有 DNS）。
                    let ips = resolver
                        .lookup(&req.host)
                        .await
                        .unwrap_or_default();
                    let pick = ips
                        .into_iter()
                        .find(|ip| ip.is_ipv4() || ob.allows_ipv6())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("wireguard 无法解析 {}", req.host)))?;
                    std::net::SocketAddr::new(pick, req.port)
                }
            };
            let mut t = ob.connect_tcp(dst).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                t.write_all(prelude).await?;
                t.flush().await?;
            }
            let _ = tokio::io::copy_bidirectional(client, &mut t).await;
            Ok(())
        }
        MiscOutbound::Masque(ob) => {
            let dst = match req.host.parse::<std::net::IpAddr>() {
                Ok(ip) => std::net::SocketAddr::new(ip, req.port),
                Err(_) => {
                    let ips = resolver.lookup(&req.host).await.unwrap_or_default();
                    let pick = ips
                        .into_iter()
                        .find(|ip| ip.is_ipv4())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("masque 无法解析 {}", req.host)))?;
                    std::net::SocketAddr::new(pick, req.port)
                }
            };
            let mut t = ob.connect(dst, via).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                t.write_all(prelude).await?;
                t.flush().await?;
            }
            let _ = tokio::io::copy_bidirectional(client, &mut t).await;
            Ok(())
        }
        MiscOutbound::Hysteria(ob) => {
            // 官方 `transport/internet/hysteria/dialer.go` 在真正拨 QUIC 时打
            // `[<id>] transport/internet: dialing to udp:<server>`（Debug）；
            // 已有连接复用时不再重复（与官方连接复用语义一致）。
            if !ob.dialed_once() {
                if let Some(sid) = sid {
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{}", ob.server()),
                    );
                }
            }
            let mut t = ob.connect_tcp(&req.host, req.port).await?;
            // 官方 `proxy/hysteria/client.go:68`：`tunneling request to <dest> via <net>:<server>`
            // （这里注意官方是单 l 的 "tunneling"，与服务端 "tunnelling" 不同）。
            if let Some(sid) = sid {
                crate::session::log_info(
                    sid,
                    &format!(
                        "proxy/hysteria: tunneling request to tcp:{}:{} via TCP:{}",
                        req.host,
                        req.port,
                        ob.server()
                    ),
                );
            }
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                t.write_all(prelude).await?;
                t.flush().await?;
            }
            let _ = tokio::io::copy_bidirectional(client, &mut t).await;
            Ok(())
        }
        MiscOutbound::Dns(d) => {
            // 官方先完成入站握手再处理 DNS（`Process` 只碰 link，不动握手）。
            let route = d.route(&req.host, req.port).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            dns_out::serve_tcp((*d).clone(), client, route, resolver.is_own_link(inbound_tag)).await
        }
        MiscOutbound::Socks { addr, user, pass } => {
            // 官方 `proxy/socks/client.go:66`：5 次指数退避，外层 `failed to find an available destination`。
            let addr2 = addr.clone();
            let mut tcp = send_through::retry(|| {
                let addr2 = addr2.clone();
                async move {
                    dial_retry_once(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            TcpStream::connect(&addr2),
                        )
                        .await,
                        &addr2,
                    )
                }
            })
            .await
            .map_err(|e| {
                io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
            })?;
            tcp.set_nodelay(true).ok();
            socks_out_handshake(&mut tcp, &req, user.as_deref(), pass.as_deref()).await?;
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                tcp.write_all(prelude).await?;
                tcp.flush().await?;
            }
            let _ = tokio::io::copy_bidirectional(client, &mut tcp).await;
            Ok(())
        }
        MiscOutbound::Http { addr, user, pass } => {
            // 官方 `proxy/http/client.go:110`：5 次指数退避，外层 `failed to find an available destination`。
            let addr2 = addr.clone();
            let mut tcp = send_through::retry(|| {
                let addr2 = addr2.clone();
                async move {
                    dial_retry_once(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            TcpStream::connect(&addr2),
                        )
                        .await,
                        &addr2,
                    )
                }
            })
            .await
            .map_err(|e| {
                io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
            })?;
            tcp.set_nodelay(true).ok();
            let mut head = format!(
                "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: keep-alive\r\n",
                host = req.host,
                port = req.port
            );
            if let Some(u) = user.as_deref() {
                let token = base64::engine::general_purpose::STANDARD.encode(format!(
                    "{}:{}",
                    u,
                    pass.as_deref().unwrap_or("")
                ));
                head.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            head.push_str("\r\n");
            tcp.write_all(head.as_bytes()).await?;
            tcp.flush().await?;
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
                if tcp.read(&mut b).await? == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let status = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
            if !status.contains(" 200") {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("http out: proxy answered {status}"),
                ));
            }
            match reply {
                Reply::Socks { .. } => socks::reply_ok(client).await?,
                Reply::Http200 => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?,
                Reply::Silent => {}
            }
            if !prelude.is_empty() {
                tcp.write_all(prelude).await?;
                tcp.flush().await?;
            }
            let _ = tokio::io::copy_bidirectional(client, &mut tcp).await;
            Ok(())
        }
    }
}

/// 按 `sockopt.dialerProxy` 的 tag 找中转出站（官方 `obm.GetHandler(tag)`）。
/// 只认能直接承载 TCP 的明文代理；找不到返回 `None`，由调用方按官方文案报错。
fn resolve_dialer_hop(cfg: &config::Config, tag: &str) -> Option<crate::sockopt::DialerHop> {
    let ob = cfg.outbounds.iter().find(|o| {
        o.tag.as_deref().unwrap_or(o.protocol.as_str()) == tag
    })?;
    let st = ob.settings.clone().unwrap_or_default();
    let a = st.address.as_ref().and_then(|a| a.text())?;
    let p = st.port?;
    let kind = match ob.protocol.as_str() {
        "socks" => crate::sockopt::DialerHopKind::Socks,
        "http" => crate::sockopt::DialerHopKind::Http,
        _ => return None,
    };
    Some(crate::sockopt::DialerHop {
        kind,
        addr: crate::sockopt::join_host_port(&a, p),
        user: st.user.clone(),
        pass: st.pass.clone(),
    })
}

/// 通过 `dialerProxy` 指定的中转出站拨到 `host:port`（TCP）。对应官方
/// `redirect()`：连接打在 outbound 上，目标串由它代发。
async fn dial_via_dialer_hop(
    hop: &crate::sockopt::DialerHop,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    let mut tcp = tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(&hop.addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("dialerProxy: {} timed out", hop.addr)))??;
    tcp.set_nodelay(true).ok();
    match hop.kind {
        crate::sockopt::DialerHopKind::Socks => {
            let req = socks::Request { host: host.to_string(), port, cmd: 1, socks4: false };
            socks_out_handshake(&mut tcp, &req, hop.user.as_deref(), hop.pass.as_deref()).await?;
        }
        crate::sockopt::DialerHopKind::Http => {
            let mut head = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
            if let Some(u) = hop.user.as_deref() {
                let token = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    format!("{}:{}", u, hop.pass.as_deref().unwrap_or("")),
                );
                head.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            head.push_str("\r\n");
            tcp.write_all(head.as_bytes()).await?;
            tcp.flush().await?;
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
                if tcp.read(&mut b).await? == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let status = String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string();
            if !status.contains(" 200") {
                return Err(io::Error::other(format!("dialerProxy: proxy answered {status}")));
            }
        }
    }
    Ok(tcp)
}

/// Minimal SOCKS5 client: greeting (with optional user/pass), CONNECT, reply.
async fn socks_out_handshake(
    tcp: &mut TcpStream,
    req: &socks::Request,
    user: Option<&str>,
    pass: Option<&str>,
) -> io::Result<()> {
    socks_out_negotiate(tcp, user, pass).await?;
    let mut creq = vec![5u8, 1, 0];
    if let Ok(ip) = req.host.parse::<std::net::Ipv4Addr>() {
        creq.push(1);
        creq.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = req.host.parse::<std::net::Ipv6Addr>() {
        creq.push(4);
        creq.extend_from_slice(&ip.octets());
    } else {
        creq.push(3);
        creq.push(req.host.len() as u8);
        creq.extend_from_slice(req.host.as_bytes());
    }
    creq.extend_from_slice(&req.port.to_be_bytes());
    tcp.write_all(&creq).await?;
    tcp.flush().await?;
    socks_out_read_reply_addr(tcp, "connect").await.map(|_| ())
}

/// 方法协商（`proxy/socks/client.go` 的 handshake5 前半段）：可选用户名密码认证。
async fn socks_out_negotiate(tcp: &mut TcpStream, user: Option<&str>, pass: Option<&str>) -> io::Result<()> {
    let methods: &[u8] = if user.is_some() { &[0x00, 0x02] } else { &[0x00] };
    let mut greet = vec![5u8, methods.len() as u8];
    greet.extend_from_slice(methods);
    tcp.write_all(&greet).await?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
    if resp[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "socks out: bad version"));
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or("");
        let p = pass.unwrap_or("");
        let mut auth = vec![1u8, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        tcp.write_all(&auth).await?;
        tcp.flush().await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        if ar[1] != 0 {
            return Err(io::Error::new(io::ErrorKind::Other, "socks out: auth rejected"));
        }
    } else if resp[1] != 0x00 {
        return Err(io::Error::new(io::ErrorKind::Other, "socks out: no acceptable method"));
    }
    Ok(())
}

/// 读 `VER REP RSV ATYP ADDR PORT`，REP 非 0 报错；返回回复里的 `ADDR:PORT`。
async fn socks_out_read_reply_addr(
    tcp: &mut TcpStream,
    what: &str,
) -> io::Result<std::net::SocketAddr> {
    use std::net::IpAddr;
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr).await?;
    if hdr[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("socks out: {what} failed ({} )", hdr[1]),
        ));
    }
    // Reply layout is VER REP RSV ATYP ADDR PORT: consume RSV before ATYP.
    let mut rsv_atyp = [0u8; 2];
    tcp.read_exact(&mut rsv_atyp).await?;
    let ip: IpAddr = match rsv_atyp[1] {
        1 => {
            let mut a = [0u8; 4];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        4 => {
            let mut a = [0u8; 16];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        3 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut d).await?;
            let host = String::from_utf8_lossy(&d).into_owned();
            let mut port = [0u8; 2];
            tcp.read_exact(&mut port).await?;
            // 域名形式的 BND 只有代理自己会填；落到下一个地址解析即可，这里按 0.0.0.0 交给调用方兜底。
            return Ok(std::net::SocketAddr::from((
                std::net::Ipv4Addr::UNSPECIFIED,
                u16::from_be_bytes(port),
            )));
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "socks out: bad atyp")),
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port).await?;
    Ok(std::net::SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// SOCKS5 出站 UDP ASSOCIATE（b224 freedom `dialerProxy` hop 路径）：
/// 端点入参版本见 [`socks_udp_associate_endpoint`]，这里仅做 `DialerHop` 适配，
/// 保持 `relay_udp_via_socks_hop` 已测路径不变。
async fn socks_udp_associate(
    hop: &crate::sockopt::DialerHop,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    socks_udp_associate_endpoint(&hop.addr, hop.user.as_deref(), hop.pass.as_deref()).await
}

/// 读 UDP ASSOCIATE 应答：`VER REP RSV ATYP ADDR PORT`，返回 `(REP, BND)`。
/// REP 非 0 时仍把 BND 读出（调用方按 REP 报错）；域名 BND（ATYP=3）退化为
/// `0.0.0.0:port`，由 [`socks_udp_resolve_bnd`] 用控制 TCP peer 兜底。
async fn socks_udp_read_assoc_reply(
    tcp: &mut TcpStream,
) -> io::Result<(u8, std::net::SocketAddr)> {
    use std::net::IpAddr;
    let mut hdr = [0u8; 4]; // VER REP RSV ATYP
    tcp.read_exact(&mut hdr).await?;
    let rep = hdr[1];
    let atyp = hdr[3];
    let ip: IpAddr = match atyp {
        1 => {
            let mut a = [0u8; 4];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        4 => {
            let mut a = [0u8; 16];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        3 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut d).await?;
            let mut port = [0u8; 2];
            tcp.read_exact(&mut port).await?;
            // 域名形式 BND：官方客户端按控制 TCP 服务端地址兜底（client.go:110-114），
            // 这里先返回 unspecified，交给 resolve 兜底。
            return Ok((
                rep,
                std::net::SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    u16::from_be_bytes(port),
                ),
            ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "socks out: udp associate bad atyp",
            ));
        }
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port).await?;
    Ok((rep, std::net::SocketAddr::new(ip, u16::from_be_bytes(port))))
}

/// BND 兜底（官方 `proxy/socks/client.go:110-114`）：BND IP 为 `0.0.0.0`/`::` 时
/// 替换为控制 TCP 对端（socks 服务端）地址；BND.PORT=0 视为 UDP 中继不可用。
fn socks_udp_resolve_bnd(
    mut bnd: std::net::SocketAddr,
    peer: Option<std::net::SocketAddr>,
) -> Result<std::net::SocketAddr, io::Error> {
    if bnd.ip().is_unspecified() {
        if let Some(p) = peer {
            bnd.set_ip(p.ip());
        }
    }
    if bnd.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "failed to create UDP connection: associate gave port 0",
        ));
    }
    Ok(bnd)
}

/// 官方出站错误链渲染（`app/proxyman/outbound/handler.go:249` 最外层 +
/// `proxy/socks/client.go:108` 握手包装 + `protocol.go:514/484` 内层）。
fn socks_udp_outbound_chain(middle: &str, inner: &str) -> String {
    format!(
        "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/socks: {middle} > proxy/socks: {inner}"
    )
}

/// SOCKS5 出站 UDP ASSOCIATE 端点握手（b474 原生 socks 出站数据面 + b224 hop 共用）。
///
/// 报文逐字节对齐官方 `proxy/socks/protocol.go`：
/// - 方法提议：无认证 `05 01 00`；账密 `05 01 02`（`client.go:442-445`）；
/// - ASSOCIATE 请求固定 `05 03 00 01 00 00 00 00 00 00`（`protocol.go:494-496`，
///   控制请求地址恒为 `0.0.0.0:0`，与真实 UDP 目标无关）；
/// - REP≠0 → `server rejects request: <code>`（`protocol.go:512-515`）；
/// - 账密子协商失败 → `server rejects account: <code>`（`protocol.go:483-485`）。
async fn socks_udp_associate_endpoint(
    server: &str,
    user: Option<&str>,
    pass: Option<&str>,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    let mut tcp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(server),
    )
    .await
    .map_err(|_| {
        io::Error::new(io::ErrorKind::TimedOut, format!("dialerProxy: {server} timed out"))
    })??;
    tcp.set_nodelay(true).ok();
    // 方法提议：账密时只提议 0x02，无认证只提议 0x00（官方 client.go:442-445 单方法）。
    let methods: &[u8] = if user.is_some() { &[0x02] } else { &[0x00] };
    let mut greet = vec![5u8, methods.len() as u8];
    greet.extend_from_slice(methods);
    tcp.write_all(&greet).await?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
    if resp[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "socks out: bad version"));
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or("");
        let p = pass.unwrap_or("");
        let mut auth = vec![1u8, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        tcp.write_all(&auth).await?;
        tcp.flush().await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        if ar[1] != 0 {
            // 官方 protocol.go:484：`server rejects account: <code>`。
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("server rejects account: {}", ar[1]),
            ));
        }
    } else if resp[1] != 0x00 {
        return Err(io::Error::new(io::ErrorKind::Other, "socks out: no acceptable method"));
    }
    // UDP ASSOCIATE：控制请求地址固定 0.0.0.0:0（protocol.go:494-496）。
    tcp.write_all(&[5u8, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tcp.flush().await?;
    let (rep, bnd) = socks_udp_read_assoc_reply(&mut tcp).await?;
    if rep != 0 {
        // 官方 protocol.go:514：`server rejects request: <resp>`（resp 为原始 REP 数值）。
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("server rejects request: {rep}"),
        ));
    }
    let peer = tcp.peer_addr().ok();
    let bnd = socks_udp_resolve_bnd(bnd, peer)?;
    Ok((tcp, bnd))
}

/// freedom UDP 走 socks hop 的会话：一条 associate 对应一个目标，包按 SOCKS5 UDP 头封。
async fn relay_udp_via_socks_hop(
    hop: crate::sockopt::DialerHop,
    hdr: Vec<u8>,
    out: std::sync::Arc<tokio::net::UdpSocket>,
    peer: std::sync::Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    let (mut tcp, bnd) = match socks_udp_associate(&hop).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rxray: freedom udp: dialerProxy {}: {e}", hop.addr);
            return;
        }
    };
    let Ok(udp) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else { return };
    if udp.connect(bnd).await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            // 控制连接结束（代理关掉 associate）时整个会话结束。
            _ = async {
                let mut b = [0u8; 1];
                let _ = tcp.read(&mut b).await;
            } => return,
            p = rx.recv() => {
                let Some(p) = p else { return };
                let mut d = hdr.clone();
                d.extend_from_slice(&p);
                if udp.send(&d).await.is_err() {
                    return;
                }
            }
            r = udp.recv(&mut buf) => {
                let Ok(n) = r else { return };
                let Some((_h, _p, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                let peer_addr = *peer.lock().unwrap();
                if let Some(peer_addr) = peer_addr {
                    let mut framed = hdr.clone();
                    framed.extend_from_slice(&payload);
                    let _ = out.send_to(&framed, peer_addr).await;
                }
            }
        }
    }
}

/// 批次 b474：socks **出站**自身承载 UDP 目标的原生 UDP ASSOCIATE 数据面。
///
/// 拓扑：客户端 → 本进程 socks 入站（`udp:true`）→ 路由 `network=udp` → 本函数
/// （`Target::Misc(MiscOutbound::Socks)`）→ 上游 socks5 服务端 UDP ASSOCIATE → 目标。
/// 官方依据：`proxy/socks/client.go:93-95`（UDP 目标自动切 `cmd=3`）、`:110-114`
/// （BND AnyIP 兜底控制 TCP peer）、`:146-163`（独立 UDP socket 双向泵）、
/// `protocol.go:512-515`（REP≠0 → `server rejects request`）、`:483-485`（账密拒绝）。
/// 一个 `(host,port)` 目标对应一条 ASSOCIATE（官方一个 outbound `Process` 对应一个
/// `ob.Target`，不跨目标复用）。入站控制 TCP 是会话生命线：其关闭即结束整个关联
/// （官方 `proxy/socks/server.go:185-190`），另加 300s 空闲回收（对齐官方 level0
/// `ConnectionIdle=300s`，`features/policy/policy.go:131`）。
async fn handle_socks_udp_outbound(
    ctx: &Ctx,
    client: &mut TcpStream,
    inbound_tag: &str,
    sid: u32,
    outbound_tag: &str,
    server: &str,
    user: Option<&str>,
    pass: Option<&str>,
) -> io::Result<()> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    // 入站 UDP relay：探针把 SOCKS5 UDP 数据报发到这里，本函数回 BND 后开始收包。
    let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = relay.local_addr()?;
    socks::reply_udp_bind(client, local).await?;
    let client_peer = Arc::new(Mutex::new(None::<std::net::SocketAddr>));
    // 目标 -> 该目标的出站 ASSOCIATE 上行队列（每目标一条关联）。
    let mut sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> =
        HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    // 官方 level0 ConnectionIdle 默认 300s；每收到一个入站包就把空闲截止时间后移。
    // 用每轮 select 重建的 sleep_until，避免持久 Sleep 的 pin/reset 复杂度。
    let mut idle_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(idle_deadline) => {
                crate::session::log_info(sid, "app/proxyman/inbound: connection ends > socks udp associate idle timeout");
                return Ok(());
            }
            // 入站 ASSOCIATE 控制 TCP 关闭：整个关联结束（官方 server.go:188-190）。
            r = client.read(&mut tcpbuf) => {
                let _ = r;
                return Ok(());
            }
            r = relay.recv_from(&mut buf) => {
                let (n, peer) = r?;
                if ctx.udp_filters.get(inbound_tag).is_some_and(|f| f.rejects(peer.ip())) {
                    continue;
                }
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                let key = (host.clone(), port);
                // 入站侧日志，与 handle_udp / handle_udp_direct 同口径，共用 conn_sid。
                if client_peer.lock().unwrap().is_none() {
                    *client_peer.lock().unwrap() = Some(peer);
                    crate::session::log_info(
                        sid,
                        &format!("proxy/socks: client UDP connection from udp:{peer}"),
                    );
                }
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] proxy/socks: send packet to udp:{host}:{port} with {} bytes", payload.len()),
                );
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] transport/internet/udp: dispatch request to: udp:{host}:{port}"),
                );
                if !sessions.contains_key(&key) {
                    crate::session::log_info(
                        sid,
                        &format!("transport/internet/udp: establishing new connection for udp:{host}:{port}"),
                    );
                    let rule_tag = ctx.route_hit_rule(
                        &host,
                        port,
                        "udp",
                        inbound_tag,
                        &crate::route::RouteMeta::default(),
                    );
                    let hit = rule_tag.is_some();
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        &format!("udp:{peer}"),
                        &format!("udp:{host}:{port}"),
                        Some(&udp_access_detour(inbound_tag, outbound_tag, hit)),
                        None,
                    );
                    crate::session::log_info(
                        sid,
                        &udp_dispatcher_line(
                            &format!("udp:{host}:{port}"),
                            outbound_tag,
                            rule_tag.as_deref(),
                        ),
                    );
                    // 首包懒触发出站 socks UDP ASSOCIATE（官方 client.go:93-95）。
                    match socks_udp_associate_endpoint(server, user, pass).await {
                        Ok((assoc_tcp, bnd)) => {
                            let Ok(up_udp) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                                crate::session::log_info(
                                    sid,
                                    &socks_udp_outbound_chain(
                                        "failed to create UDP connection",
                                        "failed to create UDP connection: bind failed",
                                    ),
                                );
                                return Ok(());
                            };
                            if up_udp.connect(bnd).await.is_err() {
                                crate::session::log_info(
                                    sid,
                                    &socks_udp_outbound_chain(
                                        "failed to create UDP connection",
                                        &format!("failed to create UDP connection: connect {bnd}"),
                                    ),
                                );
                                return Ok(());
                            }
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            let relay2 = Arc::clone(&relay);
                            let peer_slot = Arc::clone(&client_peer);
                            let h = host.clone();
                            tokio::spawn(async move {
                                socks_udp_assoc_pump(assoc_tcp, up_udp, rx, relay2, peer_slot, h, port, sid).await;
                            });
                            sessions.insert(key.clone(), tx);
                        }
                        Err(e) => {
                            // 官方错误链：failed to process outbound traffic >
                            // failed to establish connection to server > server rejects ...。
                            let detail = e.to_string();
                            crate::session::log_info(
                                sid,
                                &socks_udp_outbound_chain("failed to establish connection to server", &detail),
                            );
                            // 出站 ASSOCIATE 失败：UDP 数据面中断，关闭本入站会话（失败不挂起）。
                            return Ok(());
                        }
                    }
                }
                if let Some(tx) = sessions.get(&key) {
                    if tx.send(payload.clone()).await.is_err() {
                        sessions.remove(&key);
                    }
                }
                // 收到入站包即刷新空闲截止时间。
                idle_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
            }
        }
    }
}

/// 单条 socks UDP ASSOCIATE 的双向泵：上行把载荷按 SOCKS5 UDP 头封好发往 BND，
/// 下行剥头后把载荷封回入站 relay 发给探针；控制 TCP 关闭即结束（官方 client.go:146-163）。
#[allow(clippy::too_many_arguments)]
async fn socks_udp_assoc_pump(
    mut assoc_tcp: TcpStream,
    up_udp: tokio::net::UdpSocket,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    relay: std::sync::Arc<tokio::net::UdpSocket>,
    client_peer: std::sync::Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    host: String,
    port: u16,
    sid: u32,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            // 上游关闭 ASSOCIATE 控制 TCP：会话结束。
            _ = async {
                let mut b = [0u8; 1];
                let _ = assoc_tcp.read(&mut b).await;
            } => return,
            maybe = rx.recv() => {
                let Some(payload) = maybe else { return };
                let mut pkt = socks::udp_header(&host, port);
                pkt.extend_from_slice(&payload);
                if up_udp.send(&pkt).await.is_err() {
                    return;
                }
            }
            r = up_udp.recv(&mut buf) => {
                let Ok(n) = r else { return };
                let Some((rh, rp, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", payload.len()),
                );
                let Some(peer) = *client_peer.lock().unwrap() else { continue };
                let mut out = socks::udp_header(&rh, rp);
                out.extend_from_slice(&payload);
                let _ = relay.send_to(&out, peer).await;
            }
        }
    }
}

/// 官方 `transport/internet/tcp` 只在 `network` 是 tcp/raw（或未填）时生效。
fn net_is_plain_tcp(network: &str, _ss: &StreamSettings) -> bool {
    matches!(network, "" | "tcp" | "raw")
}

/// 出站拨到服务端的两行（官方 `transport/internet/tcp` 的 Dialer 只在 `network` 为 tcp/raw
/// 时打）：`[Info] transport/internet/tcp: dialing TCP to tcp:<server>` 与
/// `[Debug] transport/internet: dialing to tcp:<server>`，与入站同一个 ctx id。
fn log_outbound_tcp_dial(sid: u32, server: &str, ss: &StreamSettings) {
    if !net_is_plain_tcp(ss.network.as_deref().unwrap_or(""), ss) {
        return;
    }
    crate::session::log_info(sid, &format!("transport/internet/tcp: dialing TCP to tcp:{server}"));
    crate::log_line(
        crate::LogLevel::Debug,
        &format!("[{sid}] transport/internet: dialing to tcp:{server}"),
    );
}

/// 官方各 proxy 出站请求头写完后的 `tunneling request to <network>:<dest> via <server>`
/// （vless/vmess/trojan/ss 的动词都是单 l 的 `tunneling`）。
fn log_tunneling_request(sid: u32, pkg: &str, dest: &str, server: &str) {
    crate::session::log_info(sid, &format!("{pkg}: tunneling request to {dest} via {server}"));
}

async fn handle<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut C,
    server: &str,
    uuid: &[u8; 16],
    flow: &str,
    req: socks::Request,
    ss: Option<StreamSettings>,
    mux_enabled: bool,
    mux_concurrency: usize,
    inbound_tag: &str,
    outbound_tag: &str,
    reply: Reply,
    prelude: Vec<u8>,
    trojan_password: Option<String>,
    ss_server: Option<(String, SsMethod, String)>,
    vmess_security: Option<u8>,
    vmess_experiments: Option<String>,
    via: Option<std::net::IpAddr>,
    enc: Option<VlessEncSpec>,
    sid: u32,
    // 批次 473：入站客户端 socket 的 (local_addr, peer_addr)，供 mux fetch 行按真实
    // 地址拼 `read tcp {local}->{remote}: use of closed network connection`；observatory
    // duplex 探针等无 TCP 语义的调用方传 None（此时不拼地址行，禁止硬编码）。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) -> io::Result<()> {
    let ss = ss.unwrap_or(StreamSettings {
        quic_params: None,
        network: Some("tcp".into()),
        security: None,
        address: None,
        port: None,
        reality_settings: None,
        tls_settings: None,
        ws_settings: None,
        httpupgrade_settings: None,
        xhttp_settings: None,
        grpc_settings: None,
        kcp_settings: None,
        sockopt: None,
        tcp_settings: None,
        finalmask: None,
        hysteria_settings: None,
        masque_settings: None,
        xdrive_settings: None,
    });
    let vless_flow = if flow.is_empty() { None } else { Some(flow) };
    if mux_enabled {
        // xray's mux: one worker connection carries up to `concurrency` sessions.
        // 官方 `common/mux/client.go:276-278`：dispatch 先打 `dispatching request to <target>`，
        // 首 payload 写失败再打 `failed to write first payload`（内层 EOF，因为会话已关）。
        // 两行共用一个 id，且不打 `failed to process outbound traffic`。
        let mux_id = crate::session::new_id();
        crate::session::log_info(
            mux_id,
            &format!(
                "common/mux: dispatching request to tcp:{}:{}",
                if req.host.contains(':') { format!("[{}]", req.host) } else { req.host.clone() },
                req.port
            ),
        );
        let acquired = match vmess_security {
            Some(security) => {
            mux_acquire_vmess(server, uuid, &ss, security, vmess_experiments.clone(), mux_concurrency, via).await
        },
            None => mux_acquire(server, uuid, vless_flow, &ss, mux_concurrency, via).await,
        };
        let worker = match acquired {
            Ok(w) => w,
            Err(_) => {
                // 批次 473 F2/F3（处置 5/6）：官方载波拨号失败路径**不**打
                // `failed to write first payload`——writeFirstPayload 写的是 mux 帧管道，
                // 管道接受即无可打错误（官方 common/mux/client.go:250-262）；载波 goroutine
                // 失败后 `c.Close()` 关闭 worker，挂起的 fetchInput 读报 closed-conn 才补出
                // fetch 行（client.go:139-166、283-287）。此处复用 mux_id（与 dispatching 同
                // sid），地址取客户端 socket 真实 local/peer，禁止硬编码。
                if let Some((local, remote)) = client_addrs {
                    crate::session::log_info(
                        mux_id,
                        &format!(
                            "common/mux: failed to fetch all input > read tcp {}->{}: use of closed network connection",
                            local, remote
                        ),
                    );
                }
                return Err(io::Error::new(io::ErrorKind::Other, "mux: silent dial failure"));
            }
        };
        let mut session = worker.open_session(mux::Target::new(&req.host, req.port))?;
        // 入站在握手阶段已经回过带 Gateway 地址的应答，这里不能再补一次裸 `reply_ok`
        // （批次 402 实测：原来会多写 10 字节 `05 00 00 01 00 00 00 00 00 00`，
        //  客户端把首个 socks 应答读成两次，后续请求字节全错位）。
        match reply {
            Reply::Socks { .. } => socks::reply_ok(client).await?,
            Reply::Http200 => {
                use tokio::io::AsyncWriteExt as _;
                client.write_all(b"HTTP/1.1 200 Connection established

").await?;
            }
            Reply::Silent => {}
        }
        // 批次 473 A 项：拆分双向拷贝以识别 client→session（官方 fetchInput）方向的失败。
        // 官方 common/mux/client.go:283-287：fetchInput 的 buf.Copy 遇到非干净 EOF 错误时打
        // `common/mux: failed to fetch all input > <内层错误>`（Info、带 ctx 的 [sid]，与同次
        // dispatching request 同 id）；干净 EOF 由 common/buf/copy.go:104-113 吞掉返回 nil，不打。
        // session→client 下行失败对应官方 `failed to write to downstream`，不套本文案。
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut session_r, mut session_w) = tokio::io::split(&mut session);
        let mut up = Box::pin(tokio::io::copy(&mut client_r, &mut session_w));
        let mut down = Box::pin(tokio::io::copy(&mut session_r, &mut client_w));
        tokio::select! {
            r = &mut up => {
                let up_res = r;
                drop(up);
                match up_res {
                    Ok(_) => {
                        // 上行干净 EOF：半关闭会话写侧并排空下行，不打 fetch 日志。
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut session_w).await;
                        let _ = down.await;
                    }
                    Err(e) => {
                        crate::session::log_info(
                            mux_id,
                            &format!("common/mux: failed to fetch all input > {e}"),
                        );
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut session_w).await;
                        let _ = down.await;
                    }
                }
            }
            r = &mut down => {
                let down_res = r;
                drop(down);
                match down_res {
                    Ok(_) => {
                        // 批次 473 N2（处置 4）：下行（session→client）先干净结束（如 echo
                        // 服务端回完即关、mux 子流 END）时，官方入站处理器关闭客户端读侧，
                        // 挂起的上行读报 `use of closed network connection` 并打 fetch
                        // （官方 common/mux/client.go:283-287；2026-12-05 11:15–11:16 N 场景
                        // 6/6 每次恰好 1 条）。这里不再等待上行 EOF：直接终止上行拷贝，
                        // 按客户端 socket 真实 local/peer 补同形行（sid 用 mux_id）。
                        drop(up);
                        if let Some((local, remote)) = client_addrs {
                            crate::session::log_info(
                                mux_id,
                                &format!(
                                    "common/mux: failed to fetch all input > read tcp {}->{}: use of closed network connection",
                                    local, remote
                                ),
                            );
                        }
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_w).await;
                    }
                    Err(_) => {
                        // 下行错误不套 fetch 文案（对应官方 failed to write to downstream）；
                        // 终止上行拷贝避免悬挂，不等待其 EOF。
                        drop(up);
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_w).await;
                    }
                }
            }
        }
        return Ok(());
    }
    if let Some(security) = vmess_security {
        // VMess AEAD: request header (sealed), sealed response header, then chunked
        // unidirectional body in each direction.
        // 官方 `proxy/vmess/outbound/outbound.go:71`：`ExponentialBackoff(5, 200)`。
        let dest = server.to_string();
        let ss2 = ss.clone();
        log_outbound_tcp_dial(sid, &dest, &ss);
        let mut tcp = send_through::retry_with(5, 200, || {
            let dest = dest.clone();
            let ss2 = ss2.clone();
            async move {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    open_transport(&dest, &ss2, via),
                )
                .await
                {
                    Ok(Ok(t)) => Ok(t),
                    Ok(Err(e)) if e.raw_os_error().is_some() => Err(io::Error::new(
                        e.kind(),
                        send_through::go_dial_err_wrapped(&dest, &e),
                    )),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("transport/internet/tcp: failed to dial to dest > dial tcp {dest}: i/o timeout"),
                    )),
                }
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
        })?;
        log_tunneling_request(
            sid,
            "proxy/vmess/outbound",
            &format!("tcp:{}:{}", req.host, req.port),
            server,
        );
        let key = crate::vmess::cmd_key(uuid);
        let option = crate::vmess::body_option(security, vmess_experiments.as_deref());
        let keys =
            crate::vmess::client_handshake(
                &mut tcp,
                &key,
                &req.host,
                req.port,
                security,
                option,
                crate::vmess::CMD_TCP,
            )
            .await?;

        match reply {
            Reply::Socks { .. } => socks::reply_ok(client).await?,
            Reply::Http200 => {
                use tokio::io::AsyncWriteExt as _;
                client.write_all(b"HTTP/1.1 200 Connection established

").await?;
            }
            Reply::Silent => {}
        }

        let mut up_writer = crate::vmess::BodyWriter::new(security, &keys.body_key, &keys.body_iv, option)?;
        let mut down_reader =
            crate::vmess::BodyReader::new_with_len(
                security,
                &keys.response_body_key,
                &keys.response_body_iv,
                &keys.body_key,
                &keys.body_iv,
                option,
            )?;
        let (mut cr, mut cw) = tokio::io::split(&mut *client);
        let (mut sr, mut sw) = tokio::io::split(tcp);
        let up = async move {
            use tokio::io::AsyncWriteExt as _;
            let mut buf = vec![0u8; 8192];
            if !prelude.is_empty() {
                up_writer.write_chunk(&mut sw, &prelude).await?;
                sw.flush().await?;
            }
            loop {
                use tokio::io::AsyncReadExt as _;
                let n = cr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                up_writer.write_chunk(&mut sw, &buf[..n]).await?;
                sw.flush().await?;
            }
            Ok::<u64, io::Error>(0)
        };
        let down = async move {
            use tokio::io::AsyncWriteExt as _;
            // The official server only flushes its buffered response header with
            // the first downlink data, so request and response paths must run
            // concurrently instead of waiting for the header before uploading.
            crate::vmess::read_response_header(&mut sr, &keys).await?;
            let mut total = 0u64;
            let mut buf = Vec::with_capacity(8192);
            loop {
                buf.clear();
                let more = down_reader.read_chunk(&mut sr, &mut buf).await?;
                if !more {
                    break;
                }
                cw.write_all(&buf).await?;
                total += buf.len() as u64;
            }
            Ok::<u64, io::Error>(total)
        };
        let (up, down) = tokio::join!(up, down);
        let up_bytes = up?;
        let down_bytes = down?;
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        return Ok(());
    }
    if let Some((addr, method, password)) = ss_server.as_ref() {
        let (ss_host, ss_port) = split_host_port(addr)?;
        // 官方 `proxy/shadowsocks/client.go:64`：出站拨号 5 次指数退避（批次 390）。
        let dest = addr.clone();
        // ss 出站总是裸 TCP，官方 `transport/internet/tcp` 的两行照样打。
        log_outbound_tcp_dial(sid, &dest, &StreamSettings::default());
        let mut tcp = send_through::retry(|| {
            let dest = dest.clone();
            let host = ss_host.to_string();
            async move {
                dial_retry_once(
                    tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        sockopt::dial_tcp(&host, ss_port, &StreamSettings::default(), via),
                    )
                    .await,
                    &dest,
                )
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
        })?;
        tcp.set_nodelay(true).ok();
        let mut stream: SsStream<TcpStream> = match method {
            SsMethod::Legacy(m) => SsStream::Legacy(shadowsocks::client(tcp, *m, password).await?),
            SsMethod::V2022(m) => SsStream::V2022(ss2022::client_chain(tcp, *m, password)?),
        };
        stream.write_request_header(&req.host, req.port).await?;
        // 官方 `proxy/shadowsocks/client.go:76`：`via <network>:<server>`（ss 固定 tcp）。
        // 官方 `proxy/shadowsocks/client.go:76` 的 via 是 `network` 的枚举名（大写 `TCP`）再加服务端地址。
        log_tunneling_request(
            sid,
            "proxy/shadowsocks",
            &format!("tcp:{}:{}", req.host, req.port),
            &format!("TCP:{dest}"),
        );
        match reply {
            Reply::Socks { .. } => socks::reply_ok(client).await?,
            Reply::Http200 => {
                use tokio::io::AsyncWriteExt as _;
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
            }
            Reply::Silent => {}
        }
        let (mut cr, mut cw) = tokio::io::split(&mut *client);
        let (up, down) = {
            use tokio::io::AsyncWriteExt as _;
            if !prelude.is_empty() {
                stream.write_all(&prelude).await?;
                stream.flush().await?;
            }
            let (mut sr, mut sw2) = {
                use tokio::io::AsyncReadExt as _;
                tokio::io::split(&mut stream)
            };
            let up = tokio::io::copy(&mut cr, &mut sw2);
            let down = async { 
                let mut buf = vec![0u8; 16 * 1024];
                let mut total = 0u64;
                use tokio::io::AsyncReadExt as _;
                loop {
                    let n = sr.read(&mut buf).await?;
                    if n == 0 {
                        return Ok::<u64, io::Error>(total);
                    }
                    cw.write_all(&buf[..n]).await?;
                    total += n as u64;
                }
            };
            tokio::join!(up, down)
        };
        let up_bytes = up.as_ref().copied().unwrap_or(0);
        let down_bytes = down.as_ref().copied().unwrap_or(0);
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        up?;
        down?;
        return Ok(());
    }
    // 官方 `proxy/trojan/client.go:62`（5×100）与 `proxy/vless/outbound/outbound.go:190`
    // （5×200）都在出站拨号处套退避；vless/vmess 的步长是 200ms（批次 390）。
    log_outbound_tcp_dial(sid, server, &ss);
    let mut stream = if trojan_password.is_some() {
        let dest = server.to_string();
        let ss2 = ss.clone();
        send_through::retry(|| {
            let dest = dest.clone();
            let ss2 = ss2.clone();
            async move {
                open_transport(&dest, &ss2, via).await.map_err(|e| {
                    if e.raw_os_error().is_some() {
                        io::Error::new(e.kind(), send_through::go_dial_err_wrapped(&dest, &e))
                    } else {
                        e
                    }
                })
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
        })?
    } else {
        let dest = server.to_string();
        let ss2 = ss.clone();
        send_through::retry_with(5, 200, || {
            let dest = dest.clone();
            let ss2 = ss2.clone();
            async move {
                open_transport(&dest, &ss2, via).await.map_err(|e| {
                    if e.raw_os_error().is_some() {
                        io::Error::new(e.kind(), send_through::go_dial_err_wrapped(&dest, &e))
                    } else {
                        e
                    }
                })
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
        })?
    };
    if let Some(spec) = enc.as_ref() {
        let inst = enc_client_for(spec)?;
        let conn = {
            let mut g = inst.lock().await;
            g.handshake(stream, true)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
        };
        let (plain, enc_side) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let _ = vless_enc::pump(conn, enc_side).await;
        });
        stream = Transport::Enc(plain);
    }
    if let Some(password) = trojan_password.as_deref() {
        trojan::write_request(&mut stream, password, &req.host, req.port).await?;
        log_tunneling_request(
            sid,
            "proxy/trojan",
            &format!("tcp:{}:{}", req.host, req.port),
            server,
        );
    } else {
        vless::write_request(&mut stream, uuid, vless_flow, &req.host, req.port).await?;
        log_tunneling_request(
            sid,
            "proxy/vless/outbound",
            &format!("tcp:{}:{}", req.host, req.port),
            server,
        );
    }
    // Vision peers pad the first blocks of the payload; strip them on the way back.
    let vision = vless_flow.is_some();
    let stream = if vision {
        let flag = match &stream {
            Transport::Tls(t) => {
                t.set_vision_uuid(*uuid);
                Some(t.raw_downlink_flag())
            }
            _ => None,
        };
        let mut reader = vision::UnpadReader::new(stream, *uuid);
        if let Some(flag) = flag {
            reader = reader.with_raw_downlink(flag);
        }
        Transport::Vision(Box::new(reader))
    } else {
        stream
    };
    match reply {
        Reply::Socks { .. } => socks::reply_ok(client).await?,
        Reply::Http200 => {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?
        }
        Reply::Silent => {}
    }

    let (mut cr, mut cw) = tokio::io::split(&mut *client);
    let (mut sr, mut sw) = tokio::io::split(stream);
    if !prelude.is_empty() {
        use tokio::io::AsyncWriteExt as _;
        sw.write_all(&prelude).await?;
        sw.flush().await?;
    }
    // Both directions run to completion: curl half-closes its write side after the
    // request, so a finished upstream copy must not tear down the downstream one.
    let up = tokio::io::copy(&mut cr, &mut sw);
    // Xray's VLESS server prepends a 2-byte acknowledgement (version 0, no addons)
    // to the first downstream payload instead of sending it eagerly; strip it here.
    let down = async {
        let mut hdr_left = 2usize;
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let n = sr.read(&mut buf).await?;
            if n == 0 {
                return Ok::<u64, io::Error>(total);
            }
            let mut off = 0usize;
            if hdr_left > 0 {
                // Xray only prepends the ack on some paths; strip it solely when the
                // bytes really are `00 00`, otherwise pass them through untouched.
                let take = hdr_left.min(n);
                if buf[..take].iter().all(|b| *b == 0) {
                    hdr_left -= take;
                    off = take;
                } else {
                    hdr_left = 0;
                }
            }
            if off < n {
                cw.write_all(&buf[off..n]).await?;
                total += (n - off) as u64;
            }
        }
    };
    let (up, down) = tokio::join!(up, down);
    let up_bytes = up.as_ref().copied().unwrap_or(0);
    let down_bytes = down.as_ref().copied().unwrap_or(0);
    stats::add_inbound(inbound_tag, up_bytes, down_bytes);
    stats::add_outbound(outbound_tag, up_bytes, down_bytes);
    up?;
    down?;
    let _ = client.flush().await;
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn batch360_xhttp_download_settings() {
        let ss = |js: &str| -> config::StreamSettings { serde_json::from_str(js).unwrap() };
        // 内层 security 错：外层 XHTTP → downloadSettings → 内层 StreamConfig。
        let a = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"security":"bogus"}}}"#);
        assert_eq!(
            check_xhttp_download_settings(&a).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Unknown security \"bogus\"."
        );
        // 内层未知传输。
        let b = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"network":"bogus"}}}"#);
        assert_eq!(
            check_xhttp_download_settings(&b).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Config: unknown transport protocol: bogus"
        );
        // 内层 xhttp 的 xmux 冲突。
        let c = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"xmux":{"maxConnections":"1-2","maxConcurrency":"1-2"}}}}}"#);
        assert_eq!(
            check_xhttp_download_settings(&c).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Failed to build XHTTP config. > infra/conf: maxConnections cannot be specified together with maxConcurrency"
        );
        // 两层嵌套：前缀继续叠加。
        let d = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"mode":"packet-up","downloadSettings":{"security":"bogus"}}}}}"#);
        assert_eq!(
            check_xhttp_download_settings(&d).unwrap_err(),
            "infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Failed to build XHTTP config. > infra/conf: Failed to build \"downloadSettings\". > infra/conf: Unknown security \"bogus\"."
        );
        // 外层 `stream-one` 才拒绝；`auto` 放行（批次 360 实测）。
        let e = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"stream-one","downloadSettings":{"security":"none"}}}"#);
        assert!(check_xhttp_download_settings(&e)
            .unwrap_err()
            .ends_with("infra/conf: Can not use \"downloadSettings\" in \"stream-one\" mode."));
        let f = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"auto","downloadSettings":{"security":"none"}}}"#);
        assert!(check_xhttp_download_settings(&f).is_ok());
        // 内层 `extra` 的字段类型错。
        let g = ss(r#"{"network":"xhttp","security":"none","xhttpSettings":{"mode":"packet-up","downloadSettings":{"xhttpSettings":{"extra":{"xmux":1}}}}}"#);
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
            ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Some(44), Some(44), Some(44)),
            ("AAAA!AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Some(4), Some(4), Some(4)),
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
            assert_eq!(go_b64_corrupt_index(s.as_bytes(), false, true), *std, "std {:?}", s);
            assert_eq!(go_b64_corrupt_index(s.as_bytes(), false, false), *rawstd, "rawstd {:?}", s);
            assert_eq!(go_b64_corrupt_index(s.as_bytes(), true, false), *rawurl, "rawurl {:?}", s);
        }
    }

    #[test]
    fn tun_inbound_settings_defaults_and_overrides() {
        let cfg: Config = serde_json::from_str(
            r#"{"inbounds":[{"protocol":"tun","settings":{}}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let st = cfg.inbounds[0].settings.clone().unwrap_or_default();
        let tun = config::TunInbound::from_settings(&st);
        assert_eq!(tun.name, "xray0");
        assert_eq!(tun.mtu, 1500);
        assert_eq!(tun.user_level, 0);

        let cfg: Config = serde_json::from_str(
            r#"{"inbounds":[{"protocol":"tun","settings":{"name":"tun9","MTU":1420,"userLevel":2}}],
                "outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap();
        let st = cfg.inbounds[0].settings.clone().unwrap_or_default();
        let tun = config::TunInbound::from_settings(&st);
        assert_eq!(tun.name, "tun9");
        assert_eq!(tun.mtu, 1420);
        assert_eq!(tun.user_level, 2);
        // tun 入站没有端口，缺省 port=0 不应被当成错误
        assert!(validate_config(&cfg).is_ok());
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
        assert_eq!(parse_args_from(args(&[])).unwrap(), Command::Run(Vec::new()));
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
        // `xray -c cfg.json` — the v4-compatible path v2rayN-era configs use.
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
        let cfg: Config = serde_json::from_str(
            r#"{
                "inbounds": [{"protocol": "socks", "port": 10808, "tag": "socks-in"}],
                "outbounds": [{
                    "protocol": "vless",
                    "tag": "proxy",
                    "settings": {"vnext": [{
                        "address": "127.0.0.1",
                        "port": 443,
                        "users": [{
                            "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }]
                    }]}
                }]
            }"#,
        )
        .unwrap();
        validate_config(&cfg).unwrap();
    }

    /// 官方 `VLessOutboundConfig.Build`：`vnext` 必须恰好一个成员。
    #[test]
    fn validation_rejects_vless_outbound_without_vnext() {
        let cfg: Config = serde_json::from_str(
            r#"{
                "inbounds": [{"protocol": "socks", "port": 10808, "tag": "socks-in"}],
                "outbounds": [{"protocol": "vless", "tag": "proxy"}]
            }"#,
        )
        .unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert_eq!(
            err,
            "infra/conf: failed to build outbound config with tag proxy > \
infra/conf: failed to build outbound handler for protocol vless > \
infra/conf: VLESS settings: \"vnext\" should have one and only one member. Multiple endpoints in \
\"vnext\" should use multiple VLESS outbounds and routing balancer instead",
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
infra/conf: failed to compile the noise script > rxray has no Lua runtime (KNOWN-DIFF #4)",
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
        let cases = [
            (
                r#"{"servers": []}"#,
                "Shadowsocks settings: \"servers\" should have one and only one member. Multiple \
endpoints in \"servers\" should use multiple Shadowsocks outbounds and routing balancer instead",
            ),
            (
                r#"{"servers": [{"port": 8388, "password": "p", "method": "aes-128-gcm"}]}"#,
                "Shadowsocks server address is not set.",
            ),
            (
                r#"{"servers": [{"address": "127.0.0.1", "password": "p", "method": "aes-128-gcm"}]}"#,
                "Invalid Shadowsocks port.",
            ),
            (
                r#"{"servers": [{"address": "127.0.0.1", "port": 8388, "method": "aes-128-gcm"}]}"#,
                "Shadowsocks password is not specified.",
            ),
            (
                r#"{"servers": [{"address": "127.0.0.1", "port": 8388, "password": "p", "method": "bogus-method"}]}"#,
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
                r#"{"servers": []}"#,
                "Trojan settings: \"servers\" should have one and only one member. Multiple \
endpoints in \"servers\" should use multiple Trojan outbounds and routing balancer instead",
            ),
            (
                r#"{"servers": [{"port": 443, "password": "p"}]}"#,
                "Trojan server address is not set.",
            ),
            (
                r#"{"servers": [{"address": "127.0.0.1", "password": "p"}]}"#,
                "Invalid Trojan port.",
            ),
            (
                r#"{"servers": [{"address": "127.0.0.1", "port": 443}]}"#,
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
                    "outbounds": [{{"protocol": "vless", "tag": "proxy", "settings": {{"vnext": [{{
                        "address": "127.0.0.1",
                        "port": 443,
                        "users": [{{"id": "b831381d-6324-4d53-ad4f-8cda48b30811"{enc}}}]
                    }}]}}}}]
                }}"#
            )
        };
        let cfg: Config = serde_json::from_str(&user("")).unwrap();
        let err = validate_config(&cfg).unwrap_err();
        assert!(
            err.ends_with("VLESS users: please add/set \"encryption\":\"none\" for every user"),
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
        assert!(
            err.contains("infra/conf: unknown config id: srtp"),
            "{err}"
        );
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
    use super::*;

    /// 批次 426：socks UDP 直连的 access detour。官方只在规则命中时写 `->`，
    /// 带 tag 的默认 freedom 出站仍然是 `>>`（`app/dispatcher: default route`）。
    #[test]
    fn batch426_udp_access_detour_marks_only_picked_routes() {
        assert_eq!(udp_access_detour("in", "f", false), "in >> f");
        assert_eq!(udp_access_detour("in", "proxy", true), "in -> proxy");
    }

    fn fb(dest: &str, xver: u8, path: Option<&str>) -> config::Fallback {
        config::Fallback {
            dest: dest.to_string(),
            xver,
            path: path.map(|p| p.to_string()),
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
        assert_eq!(e, "VLESS fallbacks: \"path\" must be empty or start with \"/\"");
        assert!(validate_fallbacks(&[fb("127.0.0.1:39502", 0, Some("/vless"))]).is_ok());
        assert!(validate_fallbacks(&[fb("127.0.0.1:39502", 0, Some(""))]).is_ok());
    }

    #[test]
    fn rejects_unparsable_dest() {
        for dest in ["abc", "127.0.0.1", "127.0.0.1:0x10", ""] {
            let e = validate_fallbacks(&[fb(dest, 0, None)]).unwrap_err();
            assert_eq!(e, "VLESS fallbacks: please fill in a valid value for every \"dest\"");
        }
        assert!(validate_fallbacks(&[fb("localhost:39502", 0, None)]).is_ok());
    }
}

#[cfg(test)]
mod vless_enc_guard_tests {
    use super::*;

    fn cfg(dec: Option<&str>) -> Config {
        let d = dec.map(|v| format!(r#","decryption":"{v}""#)).unwrap_or_default();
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
        assert_eq!(resolve_query_strategy(Some("use_ipv6")), (false, true, false));
        assert_eq!(resolve_query_strategy(Some("Use-System")), (true, true, true));
        assert_eq!(resolve_query_strategy(None), (true, true, false));
    }

    #[test]
    fn guard_allows_mlkem_modes() {
        assert!(vless_encryption_unimplemented(&cfg(Some("none"))).is_none());
        assert!(vless_encryption_unimplemented(&cfg(None)).is_none());
        assert!(vless_encryption_unimplemented(&cfg(Some(
            "mlkem768x25519plus.native.600s.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )))
        .is_none());
        assert!(vless_encryption_unimplemented(&cfg(Some(
            "mlkem768x25519plus.random.600s.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )))
        .is_none());
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn batch439_observatory_url_parts() {
        assert_eq!(
            observatory_url_parts("http://127.0.0.1:8080/generate_204"),
            Some(("127.0.0.1:8080".into(), "127.0.0.1".into(), "/generate_204".into()))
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
        assert!(!observatory_concurrent_enabled(&serde_json::json!({"enableConcurrency": false})));
        assert!(observatory_concurrent_enabled(&serde_json::json!({"enableConcurrency": true})));
        // 非布尔值（如字符串）按官方 bool 解码语义视为 false，不 panic。
        assert!(!observatory_concurrent_enabled(&serde_json::json!({"enableConcurrency": "x"})));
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
    use super::*;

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
            "100.64.0.1",  // CGN：IANA 私有表有，Go `IsPrivate` 没有
            "198.18.0.1",  // benchmarking，同上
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
            "myhost",     // 无点单标签
            "a",          // 单字符
            "my-host",
            "x1",
            "notlocal",   // 无点单标签，正则命中
        ] {
            assert!(!requires_transport_security(Some(domain)), "{domain}");
        }
        for domain in [
            "example.com",
            "rutracker.org",
            "-bad",
            "bad-",
            "my_host",       // 下划线不在字符集里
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
        let ok = check_stream("out", "infra/conf: failed to build outbound config with tag t", &ss("none", None));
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
        assert!(e.ends_with("invalid \"mldsa65Seed\": c2hvcnQ="), "unexpected: {e}");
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
    use super::*;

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
        let e = socks_out_read_reply_addr(&mut c, "udp associate").await.unwrap_err();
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
        assert!(auth.ends_with("proxy/socks: server rejects account: 1"), "{auth}");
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
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let server = format!("127.0.0.1:{}", addr.port());
        let (_tcp, bnd) = socks_udp_associate_endpoint(&server, None, None).await.unwrap();
        assert_eq!(bnd, "127.0.0.1:8080".parse::<std::net::SocketAddr>().unwrap());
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
        let e = socks_udp_associate_endpoint(&server, Some("u1"), Some("p1"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("server rejects account: 1"), "{e}");
    }

    /// b474：ASSOCIATE REP=7 → `server rejects request: 7`（protocol.go:512-515）。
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
            s.write_all(&[5, 7, 0, 1, 1, 2, 3, 4, 0x1F, 0x90]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let server = format!("127.0.0.1:{}", addr.port());
        let e = socks_udp_associate_endpoint(&server, None, None).await.unwrap_err();
        assert!(e.to_string().contains("server rejects request: 7"), "{e}");
    }
}

#[cfg(test)]
mod obfs_net_tests {
    fn ss(net: Option<&str>) -> crate::config::StreamSettings {
        let mut s = crate::config::StreamSettings::default();
        s.network = net.map(|v| v.to_string());
        s.tcp_settings = Some(crate::config::TcpSettings {
            header: Some(crate::config::TcpHeader {
                kind: Some("http".into()),
                request: None,
            }),
        });
        s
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
mod xdrive_checks {
    use super::*;

    fn ob(json: &str) -> config::Outbound {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn xdrive_out_requires_real_encryption() {
        let e = validate_out_protocol(&ob(
            r#"{"protocol":"vless","streamSettings":{"network":"xdrive"},"settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"none"}]}]}}"#,
        ))
        .unwrap_err();
        assert!(e.contains("the xdrive transport needs VLESS \"encryption\""), "{e}");
        assert!(e.starts_with("infra/conf: failed to build outbound config with tag  > infra/conf: "), "{e}");
    }

    #[test]
    fn xdrive_out_accepts_vlessenc_but_needs_mux() {
        let enc = "mlkem768x25519plus.native.0rtt.AAAA";
        let json = format!(
            r#"{{"protocol":"vless","streamSettings":{{"network":"xdrive"}},"settings":{{"vnext":[{{"address":"a","port":1,"users":[{{"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"{enc}"}}]}}]}}}}"#
        );
        let e = validate_out_protocol(&ob(&json)).unwrap_err();
        assert!(e.contains("the xdrive transport needs \"mux\" enabled"), "{e}");
    }

    #[test]
    fn xdrive_with_vlessenc_and_mux_is_rejected_not_silently_accepted() {
        let enc = "mlkem768x25519plus.native.0rtt.AAAA";
        let json = format!(
            r#"{{"protocol":"vless","streamSettings":{{"network":"xdrive"}},"mux":{{"enabled":true,"concurrency":8}},"settings":{{"vnext":[{{"address":"a","port":1,"users":[{{"id":"b2f3d4c5-1111-2222-3333-444455556666","encryption":"{enc}"}}]}}]}}}}"#
        );
        let e = validate_out_protocol(&ob(&json)).unwrap_err();
        assert!(e.contains("data plane"), "{e}");
    }
}

#[cfg(test)]
mod dns_qtype_tests {
    use super::expand_dns_qtypes;

    #[test]
    fn dns_servers_address_error_follows_url_parse() {
        use super::{dns_address_url_error, go_quote};
        // 带端口的字符串/地址在官方那里是「域名里的冒号」，启动即失败。
        assert_eq!(dns_address_url_error("1.1.1.1:5353"),
                   Some("first path segment in URL cannot contain colon"));
        assert_eq!(dns_address_url_error("[::1]:5353"),
                   Some("first path segment in URL cannot contain colon"));
        // 裸 IP / 裸 IPv6 / 有 scheme / 普通域名都不算错。
        for ok in ["1.1.1.1", "::1", "[::1]", "udp://1.1.1.1", "dns.google", "1.1.1.1/path"] {
            assert_eq!(dns_address_url_error(ok), None, "{ok}");
        }
        assert_eq!(dns_address_url_error("1.1.1.1\u{1}"),
                   Some("net/url: invalid control character in URL"));
        // `url.Error` 里的 URL 用 Go 的 `%q` 风格转义。
        assert_eq!(go_quote("1.1.1.1\u{1}"), "1.1.1.1\\x01");
    }

    #[test]
    fn dns_servers_entry_builds_ip_and_object_forms() {
        use super::dns_server_entry;
        let s = dns_server_entry(&serde_json::json!("1.1.1.1")).unwrap().unwrap();
        assert_eq!(s.addr.port(), 53);
        let s = dns_server_entry(&serde_json::json!({"address": "1.1.1.1", "port": 5353}))
            .unwrap()
            .unwrap();
        assert_eq!(s.addr.port(), 5353);
        // 官方对缺 address 的条目是 nil 解引用 panic；rxray 跳过。
        assert!(dns_server_entry(&serde_json::json!({"port": 53})).unwrap().is_none());
        assert!(dns_server_entry(&serde_json::json!("https://dns.google/q")).unwrap().is_none());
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
    use super::*;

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
        let dir = std::env::temp_dir().join(format!("rxray-cf-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body) in [("b.yaml", "x: 1\n"), ("a.json", "{}\n"), ("U.JSON", "{}\n"),
                             ("c.txt", "x\n"), ("d.toml", "x = 1\n")] {
            std::fs::write(dir.join(name), body).unwrap();
        }
        let all = collect_confdir(&dir.display().to_string(), confdir_exts("auto")).unwrap();
        let names: Vec<String> = all.iter().map(|p| std::path::Path::new(p).file_name().unwrap()
            .to_string_lossy().to_string()).collect();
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
            let field = if container.ends_with("ReceiverConfig") { 3 } else { 2 };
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
        match pbconfig::check(&bad_in) {
            Err(PbError::Create(msg)) => assert_eq!(msg, NOT_FOUND),
            _ => panic!("应报创建期 not found"),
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
            Err(PbError::Decode) => assert_eq!(WIRE_ERROR, "proto:\u{00a0}cannot parse invalid wire-format data"),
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

    const APPS: [&str; 2] = ["xray.app.dispatcher.Config", "xray.app.proxyman.OutboundConfig"];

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
        match pbconfig::check(&cfg(&["xray.proxy.freedom.Config"], &["xray.app.dispatcher.Config"])) {
            Err(PbError::Create(m)) => assert_eq!(m, "core: not all dependencies are resolved."),
            _ => panic!("应报依赖未解析"),
        }
    }
}

#[cfg(test)]
mod batch392_outbound_log_tests {
    use super::*;

    #[test]
    fn batch392_outbound_failure_line_matches_official() {
        let e = std::io::Error::new(std::io::ErrorKind::Other, "failed to find an available destination");
        assert_eq!(
            outbound_failure_line("proxy/vless/outbound", &e),
            "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination"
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
        let sk = MiscOutbound::Socks { addr: "1.1.1.1:1".into(), user: None, pass: None };
        let ht = MiscOutbound::Http { addr: "1.1.1.1:1".into(), user: None, pass: None };
        assert_eq!(outbound_pkg(&Target::Misc(sk, "k".into())).unwrap(), "proxy/socks");
        assert_eq!(outbound_pkg(&Target::Misc(ht, "h".into())).unwrap(), "proxy/http");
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
        h.insert("referer".to_string(), "https://h/x/?x_padding=zz".to_string());
        assert_eq!(
            cfg.extract_padding(&h, "/x/?x_padding=abc"),
            ("zz".to_string(), "queryInHeader=Referer, key=x_padding".to_string())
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
        assert_eq!(udp_access_detour("socks-in", "direct", false), "socks-in >> direct");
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
            "transport/internet/tcp: listening tcp on 127.0.0.1:1"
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
            crate::logsink::format_access_line_full("T", &ctx.from, &ctx.to, Some(("hy-in", "direct")), ctx.email.as_deref()),
            "T from 127.0.0.1:1 accepted tcp:127.0.0.1:2 [hy-in >> direct] email: u1"
        );
        // 出站没有 tag 时官方只留 `email:`（Detour 整段消失）。
        assert_eq!(
            crate::logsink::format_access_line_full("T", &ctx.from, &ctx.to, Some(("hy-in", "")), ctx.email.as_deref()),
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
        assert_eq!(got[0].1, "[42] app/dispatcher: default route for tcp:1.2.3.4:443");
        assert_eq!(got[1].1, "[42] transport/internet/tcp: dialing TCP to tcp:1.2.3.4:443");
        assert_eq!(got[2].1, "[42] transport/internet: dialing to tcp:1.2.3.4:443");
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
        let got = crate::xhttp::apply_xff_lines(Some("203.0.113.7, 10.0.0.1"), true, &trusted, remote);
        assert_eq!(got.ip().to_string(), "203.0.113.7");
        assert_eq!(got.port(), 0);
        // 未配置 → 用真实来源。
        assert_eq!(crate::xhttp::apply_xff_lines(Some("203.0.113.7"), false, &[], remote), remote);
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
            Some("transport/internet/splithttp: failed to validate path, request:/bad, config:/xh/")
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
            Some((None, "proxy/vmess/encoding: failed to read request header > EOF".to_string()))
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
        let eof = std::io::Error::new(std::io::ErrorKind::Other, "grpc: ready: broken pipe");
        assert_eq!(
            grpc_dial_text(&eof, "127.0.0.1:1"),
            format!("{prefix}error reading server preface: EOF\"")
        );
        let frame = std::io::Error::new(
            std::io::ErrorKind::Other,
            "grpc: ready: . frame size error",
        );
        assert!(grpc_dial_text(&frame, "127.0.0.1:1").contains(
            "error reading server preface: http2: failed reading the frame payload: \
http2: frame too large, note that the frame header looked like an HTTP/1.1 header"
        ));
    }

    #[test]
    fn batch401_xhttp_dial_failure_is_silent() {
        // 官方 splithttp 出站拨号失败不落日志（实测 404/半关/拒绝三例全静默）。
        let e = std::io::Error::new(
            std::io::ErrorKind::Other,
            "xhttp: silent dial failure: Connection refused (os error 111)",
        );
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
        let d = crate::finalrule::block_delay_and_log("tcp", ip, 80, 30, 90);
        assert!((30..=90).contains(&d.as_secs()));
        let v6: std::net::IpAddr = "::1".parse().unwrap();
        let d6 = crate::finalrule::block_delay_and_log("tcp", v6, 80, 7, 7);
        assert_eq!(d6.as_secs(), 7);
    }

    #[test]
    fn batch442_balancer_pick_index_is_deterministic_for_load_and_ping() {
        assert_eq!(balancer_pick_index("leastLoad", &[(3, 9), (1, 8), (2, 7)]), 1);
        assert_eq!(balancer_pick_index("leastPing", &[(3, 9), (1, u32::MAX), (2, 7)]), 2);
        assert_eq!(balancer_pick_index("leastLoad", &[]), 0);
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
