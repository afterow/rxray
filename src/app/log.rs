//! 日志与告警：级别、时间戳、监听行、创建期告警队列。

#![allow(unused_imports)]

use crate::*;

/// Version line kept in the official shape (`Xray <ver> (<codename>) ...`) so
/// v2rayN's `SemVerRegex` + `Match = "Xray"` both find what they look for.
pub(crate) const VERSION: &str = "0.1.0";

/// 与官方 `core/version.go` 对齐的兼容版本号：v2rayN 与官方 CLI 都以
/// `Xray <版本>` 作为核心版本行，这里沿用官方 26.11.9 的兼容标识，
/// 但括号内如实标注 rxray 与自身版本，不冒充官方构建。
pub(crate) fn go_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

pub(crate) const XRAY_COMPAT_VERSION: &str = "26.11.9";

pub(crate) fn version_statement() -> String {
    format!(
        "Xray {XRAY_COMPAT_VERSION} (rxray, Rust core) rxray-{VERSION} ({}/{})\n\
         A unified platform for anti-censorship.",
        std::env::consts::OS,
        go_arch(std::env::consts::ARCH)
    )
}

pub(crate) fn usage() -> &'static str {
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
pub(crate) static LOG_LEVEL: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);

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
pub(crate) static WARN_QUEUE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// create-server 期（官方 `core.New` 建 client 时）才产生的 Warning。官方走异步 buffered
/// logger，`-test` 以 exit(23) 结束时这条会被丢掉，成功路径才稳定可见，所以单独入队、
/// 只在成功路径输出（KNOWN-DIFF #19 的第三类竞态）。
pub(crate) static WARN_CREATE_QUEUE: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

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
pub(crate) fn deprecated_feature_before_removal(source: &str, target: &str) {
    warn_pending(format!(
        "common/errors: This feature {source} is deprecated, will be removed soon and being migrated \
to {target}. Please update your config(s) according to release note and documentation before removal."
    ));
}

// 旧名包装，留给尚未迁移的调用方。
#[allow(dead_code)]
pub(crate) fn deprecated_feature(source: &str, target: &str) {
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
pub(crate) fn warn_freedom_strategy(o: &config::Outbound) {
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
pub(crate) fn warn_reality_port(i: &config::Inbound) {
    let Some(ss) = i.stream_settings.as_ref() else {
        return;
    };
    let sec = ss.security.as_deref().unwrap_or("").to_ascii_lowercase();
    if sec != "reality" || i.port == Some(443) {
        return;
    }
    warn_pending("infra/conf: REALITY: Listening on non-443 ports will increase the likelihood of your server's IP being blocked by the GFW".to_string());
}

pub(crate) fn warn_transport(ss: Option<&config::StreamSettings>) {
    let Some(ss) = ss else {
        return;
    };
    warn_network(ss.network.as_deref().unwrap_or("tcp"));
    // 批次 324：`headers.host` 迁移提示（官方 ws/httpupgrade/xhttp 三处一致）。
    for ws in [ss.ws_settings.as_ref(), ss.httpupgrade_settings.as_ref()]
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
pub(crate) fn warn_protocol(protocol: &str) {
    match protocol {
        "shadowsocks" => deprecation(
            "Shadowsocks (with no Forward Secrecy, etc.)",
            "VLESS Encryption",
        ),
        "vmess" => deprecation("VMess (with no Forward Secrecy, etc.)", "VLESS Encryption"),
        "trojan" => deprecation("Trojan (with no Flow, etc.)", "VLESS with Flow & Seed"),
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
        LOG_LEVEL.store(
            LogLevel::Warning as u8,
            std::sync::atomic::Ordering::Relaxed,
        );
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
pub(crate) fn inbound_has_stream(inbound: &crate::config::Inbound) -> bool {
    let net = inbound
        .settings
        .as_ref()
        .and_then(|s| s.network.as_deref())
        .or_else(|| {
            inbound
                .stream_settings
                .as_ref()
                .and_then(|s| s.network.as_deref())
        });
    network_has_stream(net)
}

/// `network` 是否含 TCP 方向（缺省 tcp；只有纯 `udp` 传输没有 stream worker）。
///
/// 批次 436 实测：`protocol: hysteria` 的入站**有** `creating stream worker` 行
/// （官方 `hub.go` 的 `Listen` 返回的是 `net.Listener`，proxyman 照常建 worker），
/// 早先把 `hysteria` 归进纯 UDP 集合是错的。
pub(crate) fn network_has_stream(net: Option<&str>) -> bool {
    let Some(net) = net else { return true };
    let parts: Vec<&str> = net
        .split(',')
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .collect();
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
    log_line(
        LogLevel::Info,
        &format!("transport/internet/tcp: listening tcp on {listen}"),
    );
}

/// 官方 `transport/internet/udp` 绑定成功后的一行（Info）。
pub(crate) fn log_udp_listening(listen: &str) {
    log_line(
        LogLevel::Info,
        &format!("transport/internet/udp: listening UDP on {listen}"),
    );
}

/// 各传输层绑定 TCP 后的官方 listen 行；`grpc` 复用共享 listener，官方不打任何行。
pub(crate) fn transport_listening_line(net: Option<&str>, listen: &str) -> Option<String> {
    let net = net.unwrap_or("tcp").trim();
    let line = match net {
        "ws" | "websocket" => {
            format!("transport/internet/websocket: listening tcp(for WS) on {listen}")
        }
        "httpupgrade" => {
            format!("transport/internet/httpupgrade: listening tcp(for HttpUpgrade) on {listen}")
        }
        "xhttp" | "splithttp" => {
            format!("transport/internet/splithttp: listening tcp for XHTTP on {listen}")
        }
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
pub(crate) fn install_shutdown_logger() {
    // 没开 tokio 的 `signal` feature：用 libc 的 handler 置位，再由任务轮询。
    static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    extern "C" fn on_signal(_sig: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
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
pub(crate) fn emit_dns_clients(cfg: &Config) {
    let Some(dns) = cfg.dns.as_ref() else { return };
    for v in &dns.servers {
        let (addr, port) = match v {
            serde_json::Value::String(a) => (a.as_str(), None),
            serde_json::Value::Object(o) => match o.get("address").and_then(|a| a.as_str()) {
                Some(a) => (
                    a,
                    o.get("port")
                        .and_then(|p| p.as_u64())
                        .and_then(|p| u16::try_from(p).ok()),
                ),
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
                &format!(
                    "app/dns: DNS: created UDP client initialized for {}",
                    std::net::SocketAddr::new(ip, port)
                ),
            );
        }
    }
}

/// 官方在 debug 级别、构建入站时打一行 `creating stream worker on <addr>`；
/// 每个入站前面还有 `app/stats: create new counter inbound>>><tag>>>traffic>>><dir>`。
pub(crate) fn emit_inbound_debug(cfg: &Config) {
    let stats = cfg.stats.is_some();
    for inbound in &cfg.inbounds {
        let listen = inbound
            .listen
            .clone()
            .unwrap_or_else(|| "0.0.0.0".to_string());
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
pub(crate) fn serial_timestamp() -> String {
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

pub(crate) fn print_serial_log(path: &str) {
    println!(
        "{} [Info] infra/conf/serial: Reading config: &{{Name:{} Format:{}}}",
        serial_timestamp(),
        path,
        crate::configfmt::config_format(path)
    );
}

/// 合并期官方 `infra/conf: [<file>] updated/appended/prepend ...` 的 Info 行（批次 312）。
pub(crate) fn print_conf_info(msg: &str) {
    println!("{} [Info] infra/conf: {msg}", serial_timestamp());
}
