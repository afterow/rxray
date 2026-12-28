//! 日志与告警：级别、时间戳、监听行、创建期告警队列。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

/// 版本行保持官方形状（`Xray <ver> (<codename>) ...`），
/// 以便 v2rayN 的 `SemVerRegex` 与 `Match = "Xray"` 都能命中。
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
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
    format!(
        "proxy/socks: TCP Connect request to tcp:{}",
        crate::logsink::fmt_host(host, port)
    )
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
/// 只在成功路径输出。
pub(crate) static WARN_CREATE_QUEUE: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

pub(crate) fn warn_pending(message: String) {
    // jsonspan 的顺序补检（只在 legacy 写法下跑）只借校验结果，不能重复打告警。
    if quiet_checks() {
        return;
    }
    WARN_QUEUE.lock_ok().push(message);
}

static QUIET_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn quiet_checks() -> bool {
    QUIET_CHECKS.load(std::sync::atomic::Ordering::SeqCst) > 0
}

/// 在「只要错误、不要告警」的校验调用外面套一层：期间 `warn_pending`/
/// `warn_create_phase` 入队全部丢弃（真正的告警留给后面的正常构建路径打）。
pub(crate) fn with_quiet<T>(f: impl FnOnce() -> T) -> T {
    QUIET_CHECKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let out = f();
    QUIET_CHECKS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    out
}

/// 建 server 期的 Warning：失败退出时丢弃、成功时输出（对齐官方异步 logger 的可见性）。
pub(crate) fn warn_create_phase(message: String) {
    if quiet_checks() {
        return;
    }
    WARN_CREATE_QUEUE.lock_ok().push(message);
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

/// 官方 `REALITYConfig.Build`（服务端）：`serverNames` 里出现苹果/微软/云上自有域名时逐条告警。
/// 匹配口径是**大小写不敏感的子串**（`pineapple.com`、`notmicrosoft.com` 同样命中），
/// 文案里回显的是转小写后的那个 `serverNames` 元素。
pub(crate) fn warn_reality_target(i: &config::Inbound) {
    let Some(ss) = i.stream_settings.as_ref() else {
        return;
    };
    let sec = ss.security.as_deref().unwrap_or("").to_ascii_lowercase();
    if sec != "reality" {
        return;
    }
    let Some(rs) = ss.reality_settings.as_ref() else {
        return;
    };
    // 官方这段告警只在服务端分支（`dest`/`target` 非 nil）里；客户端分支走 fingerprint 校验。
    if rs.dest.is_none() && rs.target.is_none() {
        return;
    }
    for name in &rs.server_names {
        let lower = name.to_lowercase();
        // 官方口径：`.ru`/`.ir`/`.cn` 后缀，或含 apple/icloud/microsoft 子串。
        if [".ru", ".ir", ".cn"].iter().any(|sfx| lower.ends_with(sfx))
            || ["apple", "microsoft", "icloud"]
                .iter()
                .any(|k| lower.contains(k))
        {
            warn_pending(format!(
                "infra/conf: REALITY: Choosing \"{lower}\" as the target will increase the \
likelihood of your server's IP being blocked by the GFW"
            ));
        }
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
    // `headers.host` 迁移提示只由 `WebSocketConfig.Build` 打：官方 `StreamConfig.Build`
    // 对所有非空 transport 段无条件构建，所以与 `network` 取值无关。httpupgrade / xhttp
    // 的同一字段是硬错误（`"headers" can't contain "host"`），由 stream 构建期先报，
    // 不会走到这条提示。
    if let Some(ws) = ss.ws_settings.as_ref() {
        if ws.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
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
        // v26.12.22 新增：blackhole 出站整体弃用（迁移到 freedom + firewall block 规则）。
        // 官方用异步 logger：该出站自己报错时这一行会丢，成功路径稳定可见。
        "blackhole" => warn_create_phase(
            "common/errors: This feature \"blackhole\" outbound is deprecated, will be removed soon \
and being migrated to \"freedom\" outbound with a blocking \"firewall\" rule. Please update your \
config(s) according to release note and documentation before removal."
                .to_string(),
        ),
        _ => {}
    }
}

/// 成功路径用：把 create 期的 Warning 并进主队列后统一输出。
pub(crate) fn flush_create_phase_warnings() {
    let drained: Vec<String> = std::mem::take(&mut *WARN_CREATE_QUEUE.lock_ok());
    WARN_QUEUE.lock_ok().extend(drained);
}

pub(crate) fn flush_pending_warnings() {
    let drained: Vec<String> = std::mem::take(&mut *WARN_QUEUE.lock_ok());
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

/// 官方 `transport/internet/raw` 绑定成功后的一行（Info）。
pub(crate) fn log_tcp_listening(listen: &str) {
    crate::app::startup::note_listen_line();
    log_line(
        LogLevel::Info,
        &format!("transport/internet/raw: listening tcp on {listen}"),
    );
}

/// 官方 `transport/internet/udp` 绑定成功后的一行（Info）。
pub(crate) fn log_udp_listening(listen: &str) {
    crate::app::startup::note_listen_line();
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
        _ => format!("transport/internet/raw: listening tcp on {listen}"),
    };
    Some(line)
}

pub(crate) fn log_transport_listening(net: Option<&str>, listen: &str) {
    if let Some(line) = transport_listening_line(net, listen) {
        // 与 `log_tcp_listening` / `log_udp_listening` 同一口径：这一行也是 `listening …`，
        // 要计入 started 行的门槛（否则 trojan 这类走 transport 文案的入站会让
        // `wait_started` 空等 500ms，把 started 推到第一条连接的日志之后）。
        crate::app::startup::note_listen_line();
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
        // 官方 `log.Instance.Close()` 先 `errors.LogDebug("Logger closing")` 再关句柄；
        // 日志是异步的，这条落不落盘/落不落屏本身是随机的（实测官方 file 目标 1/6、
        // Console 3/6 出现），rxray 固定打一次（对拍工具里按「可选行」处理）。
        log_line(LogLevel::Debug, "app/log: Logger closing");
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        {
            use std::io::Write;
            let _ = std::io::stdout().flush();
        }
        std::process::exit(0);
    });
}

/// 官方 `app/dns` 建各 client 的启动行（Info），顺序按 `dns.servers[]` 原序。
///
/// 位置要求：在 `app/log: Logger started` 之后、入站 `listening` 之前（官方在
/// `app/dns.Start` 里建 client，早于 proxyman 起监听）。因此这里在 boot 阶段就把
/// 配置解析成 `DnsServer`，借 `Resolver::log_created` 打出同一套文案；之后
/// `run` 阶段不再重复打印。
pub(crate) fn emit_dns_clients(cfg: &Config) {
    let Some(dns) = cfg.dns.as_ref() else { return };
    let mut servers = Vec::new();
    for v in &dns.servers {
        if let Ok(Some(s)) = crate::app::dnsconf::dns_server_entry(v) {
            servers.push(s);
        }
    }
    if servers.is_empty() {
        return;
    }
    crate::net::dns::Resolver::new(servers).log_created();
}

/// 官方在 debug 级别、构建入站时打一行 `creating stream worker on <addr>`；
/// 每个入站前面还有 `app/stats: create new counter inbound>>><tag>>>traffic>>><dir>`。
pub(crate) fn emit_inbound_debug(cfg: &Config) {
    let stats = cfg.stats.is_some();
    for inbound in &cfg.inbounds {
        // Unix Domain Socket 形式的 `listen` 官方连 handler 都不建（无
        // `creating stream worker` 行），这里一并跳过。
        if crate::app::validate::listen_is_unix_socket(inbound) {
            continue;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_arch_mapping() {
        assert_eq!(go_arch("x86_64"), "amd64");
        assert_eq!(go_arch("aarch64"), "arm64");
        // 未知架构原样透传。
        assert_eq!(go_arch("armv7"), "armv7");
        assert_eq!(go_arch("riscv64"), "riscv64");
        assert_eq!(go_arch(""), "");
    }

    #[test]
    fn version_statement_shape() {
        let out = version_statement();
        assert!(out.starts_with("Xray 26.11.9 (rxray, Rust core) rxray-0.1.0 ("));
        assert!(out.contains(&format!(
            "{}/{}",
            std::env::consts::OS,
            go_arch(std::env::consts::ARCH)
        )));
        assert!(out.contains("A unified platform for anti-censorship."));
    }

    #[test]
    fn usage_lists_commands() {
        let u = usage();
        assert!(u.starts_with("Xray is a platform for building proxies."));
        assert!(u.contains("Usage:"));
        for cmd in [
            "run", "version", "api", "base64", "convert", "tls", "uuid", "x25519", "wg", "mldsa65",
            "mlkem768", "vlessenc",
        ] {
            assert!(u.contains(cmd), "usage 缺少命令 {cmd}");
        }
        assert!(u.contains("xray help <command>"));
    }

    #[test]
    fn socks_connect_line_format() {
        assert_eq!(
            socks_connect_line("1.2.3.4", 8080),
            "proxy/socks: TCP Connect request to tcp:1.2.3.4:8080"
        );
        // IPv6 必须带方括号：官方 `ipv6Address.String()` 返回 `[<v6>]`，
        // 于是 `Destination.String()` 在 v6 目标上就是 `tcp:[::1]:443`。
        assert_eq!(
            socks_connect_line("::1", 443),
            "proxy/socks: TCP Connect request to tcp:[::1]:443"
        );
        assert_eq!(
            socks_connect_line("fd00::2", 26621),
            "proxy/socks: TCP Connect request to tcp:[fd00::2]:26621"
        );
        // 域名原样，不加括号。
        assert_eq!(
            socks_connect_line("example.com", 443),
            "proxy/socks: TCP Connect request to tcp:example.com:443"
        );
    }

    #[test]
    fn log_level_from_known() {
        assert_eq!(log_level_from(Some("debug")), LogLevel::Debug);
        assert_eq!(log_level_from(Some("info")), LogLevel::Info);
        assert_eq!(log_level_from(Some("error")), LogLevel::Error);
        assert_eq!(log_level_from(Some("none")), LogLevel::None);
        assert_eq!(log_level_from(Some("warning")), LogLevel::Warning);
        assert_eq!(log_level_from(Some("warn")), LogLevel::Warning);
    }

    #[test]
    fn log_level_from_case_insensitive() {
        assert_eq!(log_level_from(Some("DEBUG")), LogLevel::Debug);
        assert_eq!(log_level_from(Some("Info")), LogLevel::Info);
        assert_eq!(log_level_from(Some("Warning")), LogLevel::Warning);
    }

    #[test]
    fn log_level_from_defaults_to_warning() {
        // 空串、None 与未知值（含 trace/verbose）一律落到 Warning。
        assert_eq!(log_level_from(None), LogLevel::Warning);
        assert_eq!(log_level_from(Some("")), LogLevel::Warning);
        assert_eq!(log_level_from(Some("trace")), LogLevel::Warning);
        assert_eq!(log_level_from(Some("verbose")), LogLevel::Warning);
        assert_eq!(log_level_from(Some("unknown")), LogLevel::Warning);
    }

    #[test]
    fn network_has_stream_none_and_blank() {
        assert!(network_has_stream(None));
        assert!(network_has_stream(Some("")));
        assert!(network_has_stream(Some("   ")));
    }

    #[test]
    fn network_has_stream_tcp_raw() {
        assert!(network_has_stream(Some("tcp")));
        assert!(network_has_stream(Some("raw")));
        assert!(network_has_stream(Some("udp,tcp")));
        assert!(network_has_stream(Some("tcp,udp")));
        assert!(network_has_stream(Some(" tcp , raw ")));
    }

    #[test]
    fn network_has_stream_pure_udp() {
        assert!(!network_has_stream(Some("udp")));
        assert!(!network_has_stream(Some("udp,udp")));
        assert!(!network_has_stream(Some(" udp , ")));
        assert!(!network_has_stream(Some("udp,")));
    }

    #[test]
    fn network_has_stream_other_transports() {
        // kcp/grpc/xhttp/hysteria 都包成 conn/listener，仍有 stream worker。
        assert!(network_has_stream(Some("kcp")));
        assert!(network_has_stream(Some("grpc")));
        assert!(network_has_stream(Some("xhttp")));
        assert!(network_has_stream(Some("hysteria")));
        assert!(network_has_stream(Some("udp,kcp")));
    }

    #[test]
    fn transport_listening_line_ws() {
        let line = transport_listening_line(Some("ws"), "127.0.0.1:8080").unwrap();
        assert!(line.contains("websocket"));
        assert!(line.contains("127.0.0.1:8080"));
        let line2 = transport_listening_line(Some("websocket"), ":443").unwrap();
        assert!(line2.contains("websocket"));
        assert!(line2.contains(":443"));
    }

    #[test]
    fn transport_listening_line_httpupgrade() {
        let line = transport_listening_line(Some("httpupgrade"), ":80").unwrap();
        assert!(line.contains("httpupgrade"));
        assert!(line.contains(":80"));
    }

    #[test]
    fn transport_listening_line_xhttp() {
        let line = transport_listening_line(Some("xhttp"), ":443").unwrap();
        assert!(line.contains("splithttp"));
        let line2 = transport_listening_line(Some("splithttp"), ":443").unwrap();
        assert!(line2.contains("splithttp"));
    }

    #[test]
    fn transport_listening_line_grpc_returns_none() {
        assert!(transport_listening_line(Some("grpc"), ":80").is_none());
        assert!(transport_listening_line(Some("gun"), ":80").is_none());
    }

    #[test]
    fn transport_listening_line_default_tcp() {
        // None 与未知传输（含 kcp）都走默认 tcp 监听行。
        let line = transport_listening_line(None, ":8080").unwrap();
        assert!(line.contains("transport/internet/raw"));
        assert!(line.contains(":8080"));
        let line2 = transport_listening_line(Some("tcp"), ":8080").unwrap();
        assert!(line2.contains("transport/internet/raw"));
        let line3 = transport_listening_line(Some("kcp"), ":8080").unwrap();
        assert!(line3.contains("transport/internet/raw"));
    }

    #[test]
    fn transport_listening_line_trims_whitespace() {
        let line = transport_listening_line(Some("  ws  "), ":9").unwrap();
        assert!(line.contains("websocket"));
    }

    // 第 11 批：碰全局 LOG_LEVEL / WARN_QUEUE / WARN_CREATE_QUEUE 的用例共用一把锁，避免并行竞争。
    static WARN_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn drain_warn_queues() {
        WARN_QUEUE.lock_ok().clear();
        WARN_CREATE_QUEUE.lock_ok().clear();
    }

    fn warn_queue() -> Vec<String> {
        WARN_QUEUE.lock_ok().clone()
    }

    fn outbound(json: &str) -> config::Outbound {
        serde_json::from_str(json).expect("Outbound JSON 应可反序列化")
    }

    fn inbound(json: &str) -> config::Inbound {
        serde_json::from_str(json).expect("Inbound JSON 应可反序列化")
    }

    #[test]
    fn log_enabled_follows_threshold_and_none() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        let prev = LOG_LEVEL.load(std::sync::atomic::Ordering::Relaxed);
        set_log_level(LogLevel::Debug);
        assert!(log_enabled(LogLevel::Debug));
        assert!(log_enabled(LogLevel::Info));
        assert!(log_enabled(LogLevel::Warning));
        assert!(log_enabled(LogLevel::Error));
        set_log_level(LogLevel::Warning);
        assert!(!log_enabled(LogLevel::Debug));
        assert!(!log_enabled(LogLevel::Info));
        assert!(log_enabled(LogLevel::Warning));
        assert!(log_enabled(LogLevel::Error));
        set_log_level(LogLevel::Error);
        assert!(!log_enabled(LogLevel::Warning));
        assert!(log_enabled(LogLevel::Error));
        set_log_level(LogLevel::None);
        assert!(!log_enabled(LogLevel::Debug));
        assert!(!log_enabled(LogLevel::Info));
        assert!(!log_enabled(LogLevel::Warning));
        assert!(!log_enabled(LogLevel::Error));
        LOG_LEVEL.store(prev, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn deprecation_messages_match_official_wording() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        drain_warn_queues();
        deprecation("SRC", "TGT");
        assert_eq!(
            warn_queue().last().unwrap(),
            "common/errors: The feature SRC is deprecated, not recommended for using and might be removed. Please migrate to TGT as soon as possible."
        );

        drain_warn_queues();
        deprecated_feature_before_removal("SRC", "TGT");
        assert_eq!(
            warn_queue().last().unwrap(),
            "common/errors: This feature SRC is deprecated, will be removed soon and being migrated to TGT. Please update your config(s) according to release note and documentation before removal."
        );

        drain_warn_queues();
        deprecated_feature("SRC", "TGT");
        assert_eq!(
            warn_queue().last().unwrap(),
            "common/errors: This feature SRC is deprecated, will be removed soon and being migrated to TGT. Please update your config(s) according to release note and documentation."
        );
    }

    #[test]
    fn warn_network_branches() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        for (net, needle) in [
            ("grpc", "XHTTP stream-up H2"),
            ("ws", "XHTTP H2 & H3"),
            ("websocket", "XHTTP H2 & H3"),
            ("httpupgrade", "XHTTP H2 & H3"),
        ] {
            drain_warn_queues();
            warn_network(net);
            let q = warn_queue();
            assert_eq!(q.len(), 1, "{net} 应产生一条告警");
            assert!(q[0].contains(needle), "{net}: {}", q[0]);
        }
        for net in ["tcp", "quic", "kcp", ""] {
            drain_warn_queues();
            warn_network(net);
            assert!(warn_queue().is_empty(), "{net} 不应告警");
        }
    }

    #[test]
    fn warn_protocol_branches() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        for (p, needle) in [
            ("shadowsocks", "Shadowsocks"),
            ("vmess", "VMess"),
            ("trojan", "Trojan"),
        ] {
            drain_warn_queues();
            warn_protocol(p);
            let q = warn_queue();
            assert_eq!(q.len(), 1);
            assert!(q[0].contains(needle));
        }
        for p in ["freedom", "blackhole", "dns", ""] {
            drain_warn_queues();
            warn_protocol(p);
            assert!(warn_queue().is_empty());
        }
    }

    #[test]
    fn warn_freedom_strategy_branches() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        // 非 freedom 协议直接跳过。
        drain_warn_queues();
        warn_freedom_strategy(&outbound(r#"{"protocol":"vmess"}"#));
        assert!(warn_queue().is_empty());

        // targetStrategy 非 asis/空 → 第一条迁移文案。
        drain_warn_queues();
        warn_freedom_strategy(&outbound(r#"{"protocol":"freedom","targetStrategy":"x"}"#));
        let q = warn_queue();
        assert_eq!(q.len(), 1);
        assert!(q[0].contains("targetStrategy"));

        // target 为 asis，settings.domainStrategy 非 asis → 第二条弃用文案。
        drain_warn_queues();
        warn_freedom_strategy(&outbound(
            r#"{"protocol":"freedom","targetStrategy":"asis","settings":{"domainStrategy":"x"}}"#,
        ));
        let q = warn_queue();
        assert_eq!(q.len(), 1);
        assert!(q[0].contains("freedom.domainStrategy"));

        // 两者都缺省/asis（含大小写）→ 不告警。
        for json in [
            r#"{"protocol":"freedom"}"#,
            r#"{"protocol":"freedom","targetStrategy":"ASIS","settings":{"domainStrategy":"asis"}}"#,
            r#"{"protocol":"freedom","targetStrategy":"asis","settings":{}}"#,
        ] {
            drain_warn_queues();
            warn_freedom_strategy(&outbound(json));
            assert!(warn_queue().is_empty(), "应无告警: {json}");
        }
    }

    #[test]
    fn warn_reality_target_branches() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        // 注意：`format!` 里用 raw string 时反斜杠不是续行符，必须一行写完，
        // 否则 JSON 里会混入 `\` 与换行而反序列化失败。
        // 服务端分支（有 `dest`）才会告警。
        let re = |sn: &str| {
            format!(
                r#"{{"protocol":"vless","port":443,"streamSettings":{{"security":"reality","realitySettings":{{"dest":"443","serverNames":{sn}}}}}}}"#
            )
        };
        // 非 reality / 无 streamSettings / 无 serverNames → 不告警。
        for json in [
            r#"{"protocol":"vless","port":443}"#.to_string(),
            r#"{"protocol":"vless","port":443,"streamSettings":{"security":"tls"}}"#.to_string(),
            re(r#"["example.com"]"#),
            re("[]"),
        ] {
            drain_warn_queues();
            warn_reality_target(&inbound(&json));
            assert!(warn_queue().is_empty(), "应无告警: {json}");
        }

        // 子串命中（大小写不敏感），显示小写后的原值；多条命中就多条告警。
        drain_warn_queues();
        warn_reality_target(&inbound(&re(
            r#"["Microsoft.COM","apple.com","pineapple.com","example.com","icloud.com"]"#,
        )));
        let q = warn_queue();
        assert_eq!(q.len(), 4, "{q:?}");
        assert!(q[0].contains("Choosing \"microsoft.com\""), "{}", q[0]);
        assert!(q[1].contains("Choosing \"apple.com\""), "{}", q[1]);
        assert!(q[2].contains("Choosing \"pineapple.com\""), "{}", q[2]);
        assert!(q[3].contains("Choosing \"icloud.com\""), "{}", q[3]);
        assert!(
            q[0].contains("as the target will increase the likelihood"),
            "{}",
            q[0]
        );

        // 国家后缀 `.ru`/`.ir`/`.cn` 同样命中。
        drain_warn_queues();
        warn_reality_target(&inbound(&re(r#"["a.cn","b.RU","c.ir","d.com"]"#)));
        let q = warn_queue();
        assert_eq!(q.len(), 3, "{q:?}");
        assert!(q[0].contains("Choosing \"a.cn\""), "{}", q[0]);
        assert!(q[1].contains("Choosing \"b.ru\""), "{}", q[1]);
        assert!(q[2].contains("Choosing \"c.ir\""), "{}", q[2]);

        // 客户端分支（没有 dest/target）官方不打这段告警。
        drain_warn_queues();
        warn_reality_target(&inbound(
            r#"{"protocol":"vless","port":443,"streamSettings":{"security":"reality","realitySettings":{"serverNames":["a.cn"]}}}"#,
        ));
        assert!(warn_queue().is_empty());
    }

    #[test]
    fn warn_reality_port_branches() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        // 无 streamSettings。
        drain_warn_queues();
        warn_reality_port(&inbound(r#"{"protocol":"vless","port":8443}"#));
        assert!(warn_queue().is_empty());

        // 非 reality。
        drain_warn_queues();
        warn_reality_port(&inbound(
            r#"{"protocol":"vless","port":8443,"streamSettings":{"security":"tls"}}"#,
        ));
        assert!(warn_queue().is_empty());

        // reality + 443 不告警。
        drain_warn_queues();
        warn_reality_port(&inbound(
            r#"{"protocol":"vless","port":443,"streamSettings":{"security":"reality"}}"#,
        ));
        assert!(warn_queue().is_empty());

        // reality + 非 443（含大小写与缺省端口）→ 告警。
        for json in [
            r#"{"protocol":"vless","port":8443,"streamSettings":{"security":"Reality"}}"#,
            r#"{"protocol":"vless","streamSettings":{"security":"reality"}}"#,
        ] {
            drain_warn_queues();
            warn_reality_port(&inbound(json));
            let q = warn_queue();
            assert_eq!(q.len(), 1, "{json}");
            assert!(q[0].contains("non-443 ports"));
        }
    }

    #[test]
    fn warn_transport_network_and_host_headers() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        // None 直接返回。
        drain_warn_queues();
        warn_transport(None);
        assert!(warn_queue().is_empty());

        // grpc 走 warn_network。
        drain_warn_queues();
        let ss: config::StreamSettings = serde_json::from_str(r#"{"network":"grpc"}"#).unwrap();
        warn_transport(Some(&ss));
        assert_eq!(warn_queue().len(), 1);
        assert!(warn_queue()[0].contains("XHTTP stream-up H2"));

        // 只有 wsSettings 的 host 头（大小写不敏感）走迁移文案，且与 network 无关
        // （官方 `StreamConfig.Build` 对所有非空 transport 段都构建）。
        for (net, header_key) in [("tcp", "Host"), ("ws", "host"), ("xhttp", "HOST")] {
            drain_warn_queues();
            let json = format!(
                r#"{{"network":"{net}","wsSettings":{{"path":"/x","headers":{{"{header_key}":"example.com"}}}}}}"#
            );
            let ss: config::StreamSettings = serde_json::from_str(&json).unwrap();
            warn_transport(Some(&ss));
            let q = warn_queue();
            assert!(
                q.iter().any(|m| m.contains(r#""host" in "headers""#)),
                "{json}: {q:?}"
            );
        }

        // httpupgrade / xhttp 的 headers.host 是 stream 构建期硬错误，不在这里告警。
        for settings_key in ["httpupgradeSettings", "xhttpSettings"] {
            drain_warn_queues();
            let json = format!(
                r#"{{"network":"tcp","{settings_key}":{{"headers":{{"host":"example.com"}}}}}}"#
            );
            let ss: config::StreamSettings = serde_json::from_str(&json).unwrap();
            warn_transport(Some(&ss));
            assert!(
                !warn_queue()
                    .iter()
                    .any(|m| m.contains(r#""host" in "headers""#)),
                "{json}: {:?}",
                warn_queue()
            );
        }

        // 无 host 头且 network=tcp → 不告警。
        drain_warn_queues();
        let ss: config::StreamSettings =
            serde_json::from_str(r#"{"network":"tcp","wsSettings":{"headers":{"path":"/ws"}}}"#)
                .unwrap();
        warn_transport(Some(&ss));
        assert!(warn_queue().is_empty());

        // ws 网络告警 + host 头告警共两条。
        drain_warn_queues();
        let ss: config::StreamSettings =
            serde_json::from_str(r#"{"network":"ws","wsSettings":{"headers":{"host":"x"}}}"#)
                .unwrap();
        warn_transport(Some(&ss));
        assert_eq!(warn_queue().len(), 2);
    }

    #[test]
    fn inbound_has_stream_settings_and_stream_fallback() {
        // settings.network 优先；缺失时回退 streamSettings.network；都缺省为 tcp。
        let cases = [
            (
                r#"{"protocol":"dokodemo","settings":{"network":"udp"}}"#,
                false,
            ),
            (
                r#"{"protocol":"dokodemo","streamSettings":{"network":"tcp"}}"#,
                true,
            ),
            // settings 显式 udp 时不回退到 streamSettings.tcp。
            (
                r#"{"protocol":"dokodemo","settings":{"network":"udp"},"streamSettings":{"network":"tcp"}}"#,
                false,
            ),
            (r#"{"protocol":"vless"}"#, true),
            (r#"{"protocol":"ss","settings":{"network":"kcp"}}"#, true),
        ];
        for (json, expect) in cases {
            let ib = inbound(json);
            assert_eq!(inbound_has_stream(&ib), expect, "{json}");
        }
    }

    #[test]
    fn flush_create_phase_merges_into_main_queue() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        drain_warn_queues();
        warn_create_phase("create-phase-msg".to_string());
        assert_eq!(WARN_CREATE_QUEUE.lock_ok().len(), 1);
        assert!(WARN_QUEUE.lock_ok().is_empty());
        flush_create_phase_warnings();
        assert!(WARN_CREATE_QUEUE.lock_ok().is_empty());
        assert!(WARN_QUEUE.lock_ok().iter().any(|m| m == "create-phase-msg"));
    }

    #[test]
    fn flush_pending_warnings_drains_queue() {
        let _g = WARN_TEST_LOCK.lock().unwrap();
        drain_warn_queues();
        warn_pending("pending-msg".to_string());
        assert_eq!(WARN_QUEUE.lock_ok().len(), 1);
        flush_pending_warnings(); // 内部临时降到 Warning 输出后恢复原级别。
        assert!(WARN_QUEUE.lock_ok().is_empty());
    }

    #[test]
    fn timestamps_have_official_shape() {
        let ts = log_timestamp();
        assert_eq!(ts.len(), 26, "{ts}");
        assert_eq!(&ts[4..5], "/");
        assert_eq!(&ts[7..8], "/");
        assert_eq!(&ts[10..11], " ");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
        assert_eq!(&ts[19..20], ".");
        assert!(ts.chars().filter(|c| c.is_ascii_digit()).count() == 20);

        let ser = serial_timestamp();
        assert_eq!(ser.len(), 26);
        assert!(ser.ends_with(".000000"), "{ser}");
        assert!(ser.chars().filter(|c| c.is_ascii_digit()).count() == 20);
    }
}
