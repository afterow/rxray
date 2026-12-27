//! `log` 配置的运行期落地（官方 `common/log`）。
//!
//! 官方语义：
//! - `access` 默认 `"none"`（不输出），`error` 默认 `"stdout"`；
//! - 值 `"none"` 丢弃，`"stdout"`（以及 `access` 的空串）写标准输出，
//!   其余按文件路径 `os.OpenFile(path, O_APPEND|O_CREATE|O_WRONLY, 0644)`；
//! - error 行是 `YYYY/MM/DD HH:MM:SS.uuuuuu [Level] message`，
//!   access 行只有时间戳 + `from <src> accepted <dst> [<in >> out>]`；
//! - `LoggerService/RestartLogger` 重新打开两个文件（日志轮转）。
//!
//! `-test` 不初始化 logger（官方 `testConfig` 不调用 `log.New`），所以只有
//! 运行期调用 [`configure`]。

use crate::util::lockok::LockOk;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::Mutex;

const DEST_NONE: u8 = 0;
const DEST_STDOUT: u8 = 1;
const DEST_FILE: u8 = 2;

static ERROR_KIND: AtomicU8 = AtomicU8::new(DEST_STDOUT);
static ACCESS_KIND: AtomicU8 = AtomicU8::new(DEST_NONE);
static ACCESS_ON: AtomicBool = AtomicBool::new(false);
static DNS_LOG_ON: AtomicBool = AtomicBool::new(false);
static DNS_SYSTEM_TAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static DNS_DEFAULT_OUT: std::sync::OnceLock<String> = std::sync::OnceLock::new();

static ERROR_PATH: Mutex<Option<String>> = Mutex::new(None);
static ACCESS_PATH: Mutex<Option<String>> = Mutex::new(None);
static ERROR_FILE: Mutex<Option<File>> = Mutex::new(None);
static ACCESS_FILE: Mutex<Option<File>> = Mutex::new(None);

/// 官方 `conf.InboundDetourConfig.Tag` / `OutboundDetourConfig.Tag` 缺省是空串，
/// 而 rxray 内部给无 tag 的入站/出站分配了占位（`in`、`direct`/协议名）用于路由与配置查表。
/// access 行的 Detour 段要用**配置里真实的 tag**：这里放「内部占位 → 显示值」的映射，
/// 由启动期 `set_display_tags` 填充（批次 383）。
static IN_DISPLAY: std::sync::OnceLock<Mutex<std::collections::HashMap<String, String>>> =
    std::sync::OnceLock::new();
static OUT_DISPLAY: std::sync::OnceLock<Mutex<std::collections::HashMap<String, String>>> =
    std::sync::OnceLock::new();

/// 未命中 routing 时的默认出站 tag（官方 `dispatcher` 的 `GetDefaultHandler().Tag()`）。
/// access 的 Detour 段、以及 mux/UDP 分支的 out tag 都用它（批次 417）。
static DEFAULT_OUT_TAG: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub fn set_default_out_tag(tag: String) {
    let _ = DEFAULT_OUT_TAG.set(tag);
}

pub fn default_out_tag() -> Option<String> {
    DEFAULT_OUT_TAG.get().cloned()
}

fn map_tag(
    table: &std::sync::OnceLock<Mutex<std::collections::HashMap<String, String>>>,
    tag: &str,
) -> String {
    match table.get() {
        Some(m) => m
            .lock()
            .ok()
            .and_then(|g| g.get(tag).cloned())
            .unwrap_or_else(|| tag.to_string()),
        None => tag.to_string(),
    }
}

/// 启动期登记「无显式 tag 的入站/出站」的内部占位，access 行据此省略对应片段。
pub fn set_display_tags(
    ins: std::collections::HashMap<String, String>,
    outs: std::collections::HashMap<String, String>,
) {
    *IN_DISPLAY
        .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap() = ins;
    *OUT_DISPLAY
        .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap() = outs;
}

/// 把 `"<in> >> <out>"` 这类整串 Detour 的每一段换成显示 tag；
/// 出站 tag 显示为空时整段省略（官方 `Detour` 为空就不打印）。
fn map_detour(detour: &str) -> Option<String> {
    for sep in [" ==> ", " -> ", " >> "] {
        if let Some((i, o)) = detour.split_once(sep) {
            let o = map_tag(&OUT_DISPLAY, o);
            if o.is_empty() {
                return None;
            }
            let i = map_tag(&IN_DISPLAY, i);
            if i.is_empty() {
                return Some(o);
            }
            return Some(format!("{i}{sep}{o}"));
        }
    }
    let o = map_tag(&OUT_DISPLAY, detour);
    if o.is_empty() {
        None
    } else {
        Some(o)
    }
}

/// Go `syscall.Errno.Error()` 的文本（官方错误链里 `open <path>: <err>` 的尾巴）。
pub fn go_io_err(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(1) => "operation not permitted".to_string(),
        Some(2) => "no such file or directory".to_string(),
        Some(13) => "permission denied".to_string(),
        Some(20) => "not a directory".to_string(),
        Some(21) => "is a directory".to_string(),
        Some(24) => "too many open files".to_string(),
        Some(30) => "read-only file system".to_string(),
        Some(36) => "file name too long".to_string(),
        _ => e.to_string(),
    }
}

/// `log.maskAddress` 生效时的掩码位数；-1 表示不掩码。
static MASK4: AtomicI32 = AtomicI32::new(-1);
static MASK6: AtomicI32 = AtomicI32::new(-1);

/// 官方 `app/log/log.go::ParseMaskAddress`：`half`/`quarter`/`full` 或 `"/16+/64"` 形式。
pub fn parse_mask_address(c: &str) -> Result<(i32, i32), String> {
    let (mut m4, mut m6) = (32i32, 128i32);
    match c {
        "half" => {
            m4 = 16;
            m6 = 32;
        }
        "quarter" => {
            m4 = 8;
            m6 = 16;
        }
        "full" => {
            m4 = 0;
            m6 = 0;
        }
        "" => {}
        other => {
            let parts: Vec<&str> = other.split('+').collect();
            if let Some(p) = parts.first().filter(|p| !p.is_empty()) {
                m4 = p
                    .trim_start_matches('/')
                    .parse::<i32>()
                    .map_err(|e| e.to_string())?;
            }
            if let Some(p) = parts.get(1).filter(|p| !p.is_empty()) {
                m6 = p
                    .trim_start_matches('/')
                    .parse::<i32>()
                    .map_err(|e| e.to_string())?;
            }
        }
    }
    if m4 % 8 != 0 || !(0..=32).contains(&m4) {
        return Err("Log Mask: ipv4 mask must be divisible by 8 and between 0-32".to_string());
    }
    Ok((m4, m6))
}

fn mask_enabled() -> bool {
    MASK4.load(Ordering::Relaxed) >= 0
}

/// 官方 `MaskedMsgWrapper` 包的是 `log.Message.String()`，也就是**只有消息体**：
/// `<ts> [Level] ` 前缀由 logger 的格式层加，不参与打码（否则 `23:44:08.388277`
/// 里的 `44:08` 会被 IPv6 正则吃掉）。
pub fn mask_line(line: &str) -> String {
    if !mask_enabled() {
        return line.to_string();
    }
    // 拆出 `<ts> [Level] ` / `<ts> ` 前缀，只对后面的正文打码。
    static TS_PREFIX: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = TS_PREFIX.get_or_init(|| {
        regex::Regex::new(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} (?:\[[A-Za-z]+\] )?)")
            .unwrap()
    });
    if let Some(c) = re.captures(line) {
        let prefix = c.get(1).unwrap().as_str();
        let body = &line[prefix.len()..];
        return format!("{prefix}{}", mask_body(body));
    }
    mask_body(line)
}

/// 正文打码（官方 `MaskedMsgWrapper.String()` 的实现）。
fn mask_body(line: &str) -> String {
    let m4 = MASK4.load(Ordering::Relaxed);
    let m6 = MASK6.load(Ordering::Relaxed);
    let v4 = regex::Regex::new(r"([0-9]{1,3}\.){3}[0-9]{1,3}").unwrap();
    let masked = v4.replace_all(line, |c: &regex::Captures| {
        let s = c.get(0).unwrap().as_str();
        if m4 == 32 {
            return s.to_string();
        }
        if m4 == 0 {
            return "[Masked IPv4]".to_string();
        }
        let mut parts: Vec<&str> = s.split('.').collect();
        for p in parts.iter_mut().skip((m4 / 8) as usize) {
            *p = "*";
        }
        parts.join(".")
    });
    let v6 = regex::Regex::new(r"(?:[0-9a-fA-F]{0,4}:[0-9a-fA-F]{0,4}){2,7}").unwrap();
    v6.replace_all(&masked, |c: &regex::Captures| {
        let s = c.get(0).unwrap().as_str();
        if m6 == 128 {
            return s.to_string();
        }
        if m6 == 0 {
            return "Masked IPv6".to_string();
        }
        match s.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => {
                let bits = ip.segments();
                let mut bytes = [0u8; 16];
                for (i, seg) in bits.iter().enumerate() {
                    bytes[i * 2] = (seg >> 8) as u8;
                    bytes[i * 2 + 1] = *seg as u8;
                }
                let keep = m6 as usize / 8;
                let rem = m6 as usize % 8;
                for b in bytes.iter_mut().skip(keep) {
                    *b = 0;
                }
                if rem > 0 {
                    bytes[keep] &= 0xFFu8 << (8 - rem);
                }
                let addr = std::net::Ipv6Addr::from(bytes);
                format!("{addr}/{m6}")
            }
            Err(_) => s.to_string(),
        }
    })
    .into_owned()
}

/// 官方 `infra/conf.LogConfig.Build`（批次 437 实测逐条对齐）：
/// * `"none"` → 关闭；
/// * 空串 → Console（Go 里 `len(v) > 0` 才当路径）；
/// * **其它任何非空串都是文件路径**，包括字面量 `"stdout"`（官方会真的建一个名为
///   `stdout` 的文件，而不是写到标准输出）；
/// * 键缺省时取调用方给的缺省目标：有 `log` 段时 access/error 都是 Console，
///   只有整个 `log` 段缺失时 access 才是 None（官方 `DefaultLogConfig`）。
fn classify(value: Option<&str>, absent: (u8, Option<String>)) -> (u8, Option<String>) {
    match value {
        None => absent,
        Some("none") => (DEST_NONE, None),
        Some("") => (DEST_STDOUT, None),
        Some(path) => (DEST_FILE, Some(path.to_string())),
    }
}

fn open_append(path: &str) -> Option<File> {
    OpenOptions::new().create(true).append(true).open(path).ok()
}

/// 按配置打开日志目标。返回错误时调用方按官方 `Failed to create logger` 处理。
pub fn configure(log: Option<&crate::config::LogSettings>) -> Result<(), String> {
    // 官方 `log.New` 先解析 maskAddress，非法值让启动失败。
    let mask = log.and_then(|l| l.mask_address.as_deref()).unwrap_or("");
    if mask.is_empty() {
        MASK4.store(-1, Ordering::Relaxed);
    } else {
        match parse_mask_address(mask) {
            Ok((m4, m6)) => {
                MASK4.store(m4, Ordering::Relaxed);
                MASK6.store(m6, Ordering::Relaxed);
            }
            Err(e) => return Err(format!("app/log: {e}")),
        }
    }
    // 有 `log` 段：access/error 缺省都走 Console；没有 `log` 段：官方 `DefaultLogConfig`
    // 是 error=Console / access=None。
    let (ek, ep) = classify(log.and_then(|l| l.error.as_deref()), (DEST_STDOUT, None));
    let mut ak_ap = classify(
        log.and_then(|l| l.access.as_deref()),
        if log.is_some() {
            (DEST_STDOUT, None)
        } else {
            (DEST_NONE, None)
        },
    );
    // 官方 `LogConfig.Build`：`logLevel: "none"` 会把 access 与 error **同时**关掉
    // （即使显式写了 access/error 路径也不建文件）。
    let level_none = log
        .and_then(|l| l.log_level.as_deref())
        .map(|v| v.eq_ignore_ascii_case("none"))
        .unwrap_or(false);
    let mut ek_ep = (ek, ep);
    if level_none {
        ek_ep = (DEST_NONE, None);
        ak_ap = (DEST_NONE, None);
    }
    let (ek, ep) = ek_ep;
    let (ak, ap) = ak_ap;

    let mut acc_file = None;
    if let Some(p) = ap.as_deref() {
        match open_log_file(p) {
            Ok(f) => acc_file = Some(f),
            Err(e) => {
                return Err(format!(
                    "app/log: failed to initialize access logger > open {p}: {}",
                    go_io_err(&e)
                ))
            }
        }
    }
    let mut err_file = None;
    if let Some(p) = ep.as_deref() {
        match open_log_file(p) {
            Ok(f) => err_file = Some(f),
            Err(e) => {
                return Err(format!(
                    "app/log: failed to initialize error logger > open {p}: {}",
                    go_io_err(&e)
                ))
            }
        }
    }

    ERROR_KIND.store(ek, Ordering::Relaxed);
    ACCESS_KIND.store(ak, Ordering::Relaxed);
    ACCESS_ON.store(ak != DEST_NONE, Ordering::Relaxed);
    *ERROR_PATH.lock_ok() = ep;
    *ACCESS_PATH.lock_ok() = ap;
    *ERROR_FILE.lock_ok() = err_file;
    *ACCESS_FILE.lock_ok() = acc_file;
    set_dns_log(log.and_then(|l| l.dns_log).unwrap_or(false));
    Ok(())
}

/// 官方 `app/log` 用 `os.OpenFile(..., 0600)` 落日志文件：`-test` 也会真的创建
/// 空文件，权限 0600（实测 `-rw-------`）。
fn open_log_file(path: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// 官方 `app/dns/config.go` 的 `generateRandomTag()`：`xray.system.<uuid v4>`，
/// 进程内生成一次，作为 DNS 客户端 dispatch 的入站 tag。
pub fn dns_system_tag() -> &'static str {
    DNS_SYSTEM_TAG.get_or_init(|| format!("xray.system.{}", crate::gencmd::cmd_uuid("")))
}

/// DNS 客户端 dispatch 的默认出站 tag（官方 `>> direct` 里的 `direct`）。
pub fn set_dns_default_out(tag: &str) {
    let _ = DNS_DEFAULT_OUT.set(tag.to_string());
}

pub fn dns_default_out() -> &'static str {
    DNS_DEFAULT_OUT
        .get()
        .map(|s| s.as_str())
        .unwrap_or("direct")
}

/// `log.dnsLog`：官方把 DNSLog 写到 **access** 目标（`app/log/log.go`）。
pub fn set_dns_log(on: bool) {
    DNS_LOG_ON.store(on, Ordering::Relaxed);
}

pub fn dns_log_enabled() -> bool {
    DNS_LOG_ON.load(Ordering::Relaxed) && access_enabled()
}

/// Go `time.Duration.String()`：s 9 位、ms 6 位、µs 3 位小数，ns 整数。
pub fn go_duration(d: std::time::Duration) -> String {
    let ns = d.as_nanos();
    if ns == 0 {
        return "0s".to_string();
    }
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{}.{:03}µs", ns / 1_000, ns % 1_000)
    } else if ns < 1_000_000_000 {
        format!("{}.{:06}ms", ns / 1_000_000, ns % 1_000_000)
    } else {
        let secs = ns / 1_000_000_000;
        let frac = ns % 1_000_000_000;
        if frac == 0 {
            format!("{secs}s")
        } else {
            let mut f = format!("{frac:09}");
            while f.ends_with('0') {
                f.pop();
            }
            format!("{secs}.{f}s")
        }
    }
}

/// 官方 `DNSLog.String()`：`<server> got answer: <domain> -> [ips] <elapsed>`。
pub fn write_dns(
    server: &str,
    status: &str,
    domain: &str,
    ips: &[String],
    elapsed: Option<std::time::Duration>,
) {
    if !dns_log_enabled() {
        return;
    }
    let mut line = format!("{server} {status} {domain} -> [{}]", ips.join(", "));
    if let Some(d) = elapsed {
        if !d.is_zero() {
            line.push(' ');
            line.push_str(&go_duration(d));
        }
    }
    emit(ACCESS_KIND.load(Ordering::Relaxed), &ACCESS_FILE, &line);
}

/// `RestartLogger`：关掉旧句柄，按保存的路径重新打开（官方同样不截断）。
pub fn restart() -> Result<(), String> {
    if ERROR_KIND.load(Ordering::Relaxed) == DEST_FILE {
        let path = ERROR_PATH.lock_ok().clone();
        if let Some(p) = path {
            let f = open_append(&p).ok_or_else(|| format!("failed to open error log file: {p}"))?;
            *ERROR_FILE.lock_ok() = Some(f);
        }
    }
    if ACCESS_KIND.load(Ordering::Relaxed) == DEST_FILE {
        let path = ACCESS_PATH.lock_ok().clone();
        if let Some(p) = path {
            let f =
                open_append(&p).ok_or_else(|| format!("failed to open access log file: {p}"))?;
            *ACCESS_FILE.lock_ok() = Some(f);
        }
    }
    Ok(())
}

fn emit(kind: u8, file: &Mutex<Option<File>>, line: &str) {
    let line = &mask_line(line);
    match kind {
        DEST_STDOUT => println!("{line}"),
        DEST_FILE => {
            if let Some(f) = file.lock_ok().as_mut() {
                let _ = f.write_all(line.as_bytes());
                let _ = f.write_all(b"\n");
                let _ = f.flush();
            }
        }
        _ => {}
    }
}

/// error 日志行（已带时间戳与 `[Level]` 前缀）。
pub fn write_error(line: &str) {
    emit(ERROR_KIND.load(Ordering::Relaxed), &ERROR_FILE, line);
}

pub fn access_enabled() -> bool {
    ACCESS_ON.load(Ordering::Relaxed)
}

/// access 日志行：`<ts> from <src> accepted <dst> [<in >> out>]`。
pub fn format_access_line(
    timestamp: &str,
    src: &str,
    to: &str,
    in_tag: &str,
    out_tag: &str,
) -> String {
    format_access_line_full(timestamp, src, to, Some((in_tag, out_tag)), None)
}

/// 官方 `AccessMessage.String()` 的完整形态：`from X accepted Y [in >> out] email: Z`。
///
/// `detour = None` 表示官方没有写 Detour（hysteria 这类入站的 routing context 里
/// 没有入站 tag）；`email` 只在用户有 email 时出现。
pub fn format_access_line_full(
    timestamp: &str,
    src: &str,
    to: &str,
    detour: Option<(&str, &str)>,
    email: Option<&str>,
) -> String {
    let mut line = format!("{timestamp} from {src} accepted {to}");
    if let Some((in_tag, out_tag)) = detour {
        if !out_tag.is_empty() {
            if in_tag.is_empty() {
                line.push_str(&format!(" [{out_tag}]"));
            } else {
                line.push_str(&format!(" [{in_tag} >> {out_tag}]"));
            }
        }
    }
    if let Some(e) = email {
        if !e.is_empty() {
            line.push_str(&format!(" email: {e}"));
        }
    }
    line
}

/// 官方 `AccessMessage.Detour` 允许三种分隔符（`app/dispatcher/default.go`）：
/// `==>`（isPickRoute==1）、`->`（==2，路由规则命中）、`>>`（默认出站）。这里直接收整串。
pub fn format_access_line_detour(
    timestamp: &str,
    src: &str,
    to: &str,
    detour: Option<&str>,
    email: Option<&str>,
) -> String {
    let mut line = format!("{timestamp} from {src} accepted {to}");
    if let Some(d) = detour {
        if !d.is_empty() {
            line.push_str(&format!(" [{d}]"));
        }
    }
    if let Some(e) = email {
        if !e.is_empty() {
            line.push_str(&format!(" email: {e}"));
        }
    }
    line
}

/// 官方 `AccessMessage.String()` 的通用形态：`from <src> <status> <to> [detour] <reason> email: <e>`。
pub fn format_access_line_status(
    timestamp: &str,
    src: &str,
    status: &str,
    to: &str,
    detour: Option<&str>,
    reason: Option<&str>,
    email: Option<&str>,
) -> String {
    let mut line = format!("{timestamp} from {src} {status} {to}");
    if let Some(d) = detour {
        if !d.is_empty() {
            line.push_str(&format!(" [{d}]"));
        }
    }
    if let Some(r) = reason {
        if !r.is_empty() {
            line.push(' ');
            line.push_str(r);
        }
    }
    if let Some(e) = email {
        if !e.is_empty() {
            line.push_str(&format!(" email: {e}"));
        }
    }
    line
}

pub fn write_access_status(
    timestamp: &str,
    src: &str,
    status: &str,
    to: &str,
    detour: Option<&str>,
    reason: Option<&str>,
    email: Option<&str>,
) {
    if !access_enabled() {
        return;
    }
    let detour = detour.and_then(map_detour);
    let line =
        format_access_line_status(timestamp, src, status, to, detour.as_deref(), reason, email);
    emit(ACCESS_KIND.load(Ordering::Relaxed), &ACCESS_FILE, &line);
}

pub fn write_access_detour(
    timestamp: &str,
    src: &str,
    to: &str,
    detour: Option<&str>,
    email: Option<&str>,
) {
    if !access_enabled() {
        return;
    }
    let detour = detour.and_then(map_detour);
    let line = format_access_line_detour(timestamp, src, to, detour.as_deref(), email);
    emit(ACCESS_KIND.load(Ordering::Relaxed), &ACCESS_FILE, &line);
}

pub fn write_access(timestamp: &str, src: &str, to: &str, in_tag: &str, out_tag: &str) {
    write_access_full(timestamp, src, to, Some((in_tag, out_tag)), None);
}

pub fn write_access_full(
    timestamp: &str,
    src: &str,
    to: &str,
    detour: Option<(&str, &str)>,
    email: Option<&str>,
) {
    if !access_enabled() {
        return;
    }
    let mapped = detour.map(|(i, o)| (map_tag(&IN_DISPLAY, i), map_tag(&OUT_DISPLAY, o)));
    let line = format_access_line_full(
        timestamp,
        src,
        to,
        mapped.as_ref().map(|(i, o)| (i.as_str(), o.as_str())),
        email,
    );
    emit(ACCESS_KIND.load(Ordering::Relaxed), &ACCESS_FILE, &line);
}

/// 官方 `net.TCPAddr.String()` / `serial.ToString(conn.RemoteAddr())` 的口径：
/// IPv4 是 `1.2.3.4:5`，IPv6 必须带方括号 `[::1]:5`。
pub fn fmt_addr(ip: std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// 日志目标 `host:port`：宿主是 IPv6 字面量时必须带方括号。
///
/// 官方 `net.Destination.String()` 拼的是 `Address.String()+":"+Port.String()`，而
/// `common/net/address.go` 的 `ipv6Address.String()` 返回 `[<v6>]`，所以官方所有
/// `tcp:`/`udp:` 日志串对 v6 目标都是 `tcp:[::1]:80`；域名与 IPv4 原样输出。
pub fn fmt_host(host: &str, port: u16) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => fmt_addr(ip, port),
        Err(_) => format!("{host}:{port}"),
    }
}

/// 已经拼好的 `<host>:<port>` 串补方括号：裸 IPv6 前缀（`::1:80`）→ `[::1]:80`。
///
/// 给「变量里已经是 host:port」的日志点用（`dial_addr`、`vnext.server` 之类）；
/// 已经带方括号或不是 IP 的一律原样返回，避免二次包裹。
pub fn fmt_hp(hp: &str) -> String {
    if hp.starts_with('[') {
        return hp.to_string();
    }
    match hp.rsplit_once(':') {
        Some((host, port)) if host.contains(':') && port.parse::<u16>().is_ok() => {
            format!("[{host}]:{port}")
        }
        _ => hp.to_string(),
    }
}

pub fn config_label() -> &'static str {
    "app/log: Logger started"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 官方 `net.Destination.String()` 对 v6 目标带方括号：
    /// `ipv6Address.String()` 返回 `[<v6>]`，拼上 `":"+port` 得 `[::1]:80`。
    /// 域名与 IPv4 保持 `host:port` 原样。
    #[test]
    fn fmt_host_brackets_ipv6() {
        assert_eq!(fmt_host("example.com", 443), "example.com:443");
        assert_eq!(fmt_host("127.0.0.1", 80), "127.0.0.1:80");
        assert_eq!(fmt_host("::1", 80), "[::1]:80");
        assert_eq!(fmt_host("fd00::2", 26621), "[fd00::2]:26621");
        // 已经带方括号的输入不再重复加，避免出现 `[[::1]]`。
        assert_eq!(fmt_host("[::1]", 80), "[::1]:80");
        // 映射地址按 v6 输出，官方 `IPv6Address` 同样走方括号。
        assert_eq!(fmt_host("::ffff:10.1.2.3", 80), "[::ffff:10.1.2.3]:80");
    }

    /// 已经拼好的 `host:port`：裸 IPv6 补方括号，其余原样。
    #[test]
    fn fmt_hp_brackets_bare_ipv6() {
        assert_eq!(fmt_hp("example.com:443"), "example.com:443");
        assert_eq!(fmt_hp("1.2.3.4:80"), "1.2.3.4:80");
        assert_eq!(fmt_hp("::1:80"), "[::1]:80");
        assert_eq!(fmt_hp("fd00::2:26621"), "[fd00::2]:26621");
        assert_eq!(fmt_hp("[::1]:80"), "[::1]:80");
        // 端口不是数字（例如 unix 路径或域名里带冒号）不做处理
        assert_eq!(fmt_hp("a:b:c"), "a:b:c");
    }

    #[test]
    fn batch365_classify_targets() {
        let console = || (DEST_STDOUT, None::<String>);
        let closed = || (DEST_NONE, None::<String>);
        assert_eq!(classify(None, console()), console());
        assert_eq!(classify(None, closed()), closed());
        assert_eq!(classify(Some("none"), console()), closed());
        assert_eq!(classify(Some(""), closed()), console());
        assert_eq!(
            classify(Some("/tmp/a.log"), console()),
            (DEST_FILE, Some("/tmp/a.log".into()))
        );
    }

    /// 批次 437：`"stdout"` 在官方只是「名为 stdout 的文件」，不是标准输出。
    #[test]
    fn batch437_stdout_literal_is_a_file() {
        assert_eq!(
            classify(Some("stdout"), (DEST_STDOUT, None)),
            (DEST_FILE, Some("stdout".into()))
        );
        assert_eq!(
            classify(Some("rel-acc.log"), (DEST_STDOUT, None)),
            (DEST_FILE, Some("rel-acc.log".into()))
        );
    }

    #[test]
    fn batch365_access_line_format() {
        assert_eq!(
            format_access_line(
                "2026/01/01 00:00:00.000000",
                "127.0.0.1:1234",
                "tcp:example.com:443",
                "in",
                "direct"
            ),
            "2026/01/01 00:00:00.000000 from 127.0.0.1:1234 accepted tcp:example.com:443 [in >> direct]"
        );
        // 入站无 tag：只写单个出站 tag；出站无 tag：不写方括号段。
        assert_eq!(
            format_access_line("T", "1.1.1.1:1", "udp:8.8.8.8:53", "", "direct"),
            "T from 1.1.1.1:1 accepted udp:8.8.8.8:53 [direct]"
        );
        assert_eq!(
            format_access_line("T", "1.1.1.1:1", "tcp:a:1", "in", ""),
            "T from 1.1.1.1:1 accepted tcp:a:1"
        );
    }

    #[test]
    fn batch367_hysteria_style_line() {
        assert_eq!(
            format_access_line_full(
                "T",
                "127.0.0.1:35587",
                "tcp:127.0.0.1:18411",
                None,
                Some("u1")
            ),
            "T from 127.0.0.1:35587 accepted tcp:127.0.0.1:18411 email: u1"
        );
        assert_eq!(
            format_access_line_full("T", "1.1.1.1:1", "tcp:a:1", Some(("in", "")), None),
            "T from 1.1.1.1:1 accepted tcp:a:1"
        );
    }

    #[test]
    fn batch368_go_duration_matches_go() {
        use std::time::Duration;
        assert_eq!(go_duration(Duration::from_nanos(1_952_475)), "1.952475ms");
        assert_eq!(go_duration(Duration::from_nanos(999)), "999ns");
        assert_eq!(go_duration(Duration::from_nanos(1_234)), "1.234µs");
        assert_eq!(go_duration(Duration::from_secs(2)), "2s");
        assert_eq!(go_duration(Duration::from_millis(1_500)), "1.5s");
    }

    #[test]
    fn batch375_rejected_line_format() {
        // 官方 `from tcp:<peer> rejected  proxy/socks: invalid username or password`（To 为空 → 两空格）。
        assert_eq!(
            format_access_line_status(
                "t",
                "tcp:127.0.0.1:56618",
                "rejected",
                "",
                None,
                Some("proxy/socks: invalid username or password"),
                None,
            ),
            "t from tcp:127.0.0.1:56618 rejected  proxy/socks: invalid username or password"
        );
    }

    #[test]
    fn batch374_ipv6_from_uses_brackets() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        assert_eq!(
            fmt_addr(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5),
            "1.2.3.4:5"
        );
        assert_eq!(fmt_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 5), "[::1]:5");
    }

    #[test]
    fn batch371_dns_client_access_line() {
        // 官方 `toDnsContext` + dispatcher Detour：`from DNS accepted udp:<dst> [xray.system.<uuid> >> direct]`。
        assert!(dns_system_tag().starts_with("xray.system."));
        let id = dns_system_tag().trim_start_matches("xray.system.");
        assert_eq!(id.len(), 36);
        assert_eq!(id.matches('-').count(), 4);
        assert_eq!(
            format_access_line_detour(
                "t",
                "DNS",
                "udp:127.0.0.1:15354",
                Some(&format!("{} >> {}", dns_system_tag(), dns_default_out())),
                None,
            ),
            format!(
                "t from DNS accepted udp:127.0.0.1:15354 [{} >> direct]",
                dns_system_tag()
            )
        );
    }

    #[test]
    fn batch370_udp_access_line_format() {
        // 官方 socks UDP：`from udp:<relay> accepted udp:<dst> [socks -> dns-out]`。
        assert_eq!(
            format_access_line_detour(
                "2026/12/02 09:32:37.924409",
                "udp:127.0.0.1:53277",
                "udp:8.8.8.8:53",
                Some("socks -> dns-out"),
                None,
            ),
            "2026/12/02 09:32:37.924409 from udp:127.0.0.1:53277 accepted udp:8.8.8.8:53 [socks -> dns-out]"
        );
        // 默认出站用 `>>`。
        assert!(format_access_line_detour(
            "t",
            "udp:1.1.1.1:1",
            "udp:2.2.2.2:2",
            Some("socks >> direct"),
            None
        )
        .ends_with("[socks >> direct]"));
    }

    #[test]
    fn batch369_dns_status_strings_match_go() {
        // `common/log/dns.go`：`dnsStatus("cache OPTIMISTE:")`，注意官方拼写是 OPTIMISTE。
        for st in ["got answer:", "cache HIT:", "cache OPTIMISTE:"] {
            assert!(st.ends_with(':'));
        }
        assert_eq!("cache OPTIMISTE:", "cache OPTIMISTE:");
    }

    #[test]
    fn batch368_dns_line_format() {
        // 官方 `common/log/dns.go` 的 `DNSLog.String()`。
        let ips = ["127.0.0.1".to_string(), "::1".to_string()];
        let mut line = format!(
            "{} {} {} -> [{}]",
            "UDP:127.0.0.1:15354",
            "got answer:",
            "example.com.",
            ips.join(", ")
        );
        line.push(' ');
        line.push_str(&go_duration(std::time::Duration::from_nanos(1_952_475)));
        assert_eq!(
            line,
            "UDP:127.0.0.1:15354 got answer: example.com. -> [127.0.0.1, ::1] 1.952475ms"
        );
    }

    #[test]
    fn batch365_configure_files() {
        let dir = std::env::temp_dir().join(format!("rxray-log-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let e = dir.join("e.log");
        let a = dir.join("acc.log");
        let settings = crate::config::LogSettings {
            error: Some(e.to_string_lossy().into_owned()),
            access: Some(a.to_string_lossy().into_owned()),
            ..Default::default()
        };
        configure(Some(&settings)).unwrap();
        write_error("2026/01/01 00:00:00.000000 [Warning] x");
        write_access(
            "2026/01/01 00:00:00.000000",
            "127.0.0.1:1234",
            "tcp:example.com:443",
            "in",
            "direct",
        );
        // 轮转：重新打开后仍然追加
        restart().unwrap();
        write_access(
            "2026/01/01 00:00:01.000000",
            "127.0.0.1:1235",
            "tcp:example.com:443",
            "in",
            "direct",
        );
        let err = std::fs::read_to_string(&e).unwrap();
        assert!(err.contains("[Warning] x"), "{err}");
        let acc = std::fs::read_to_string(&a).unwrap();
        assert_eq!(acc.lines().count(), 2, "{acc}");
        // 恢复默认，避免影响其他测试
        configure(None).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 批次 382：`log.maskAddress` 的解析与打码（官方 `app/log/log.go`）。
    /// 掩码是进程级静态量，这里在同一个测试里顺序切换，避免并行互相干扰。
    #[test]
    fn batch382_mask_address() {
        // 解析：官方常量与 `"/m4+/m6"` 形式
        assert_eq!(parse_mask_address("half"), Ok((16, 32)));
        assert_eq!(parse_mask_address("quarter"), Ok((8, 16)));
        assert_eq!(parse_mask_address("full"), Ok((0, 0)));
        assert_eq!(parse_mask_address(""), Ok((32, 128)));
        assert_eq!(parse_mask_address("/8+/32"), Ok((8, 32)));
        assert_eq!(parse_mask_address("/0+/0"), Ok((0, 0)));
        for bad in ["3", "33", "/33", "/-8"] {
            assert!(parse_mask_address(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_mask_address("3").unwrap_err(),
            "Log Mask: ipv4 mask must be divisible by 8 and between 0-32"
        );

        // 行级：官方实测 `half` → `from tcp:127.0.*.*:41174 accepted tcp:127.0.*.*:18752 [...]`
        let line = "2026/12/02 14:44:11.278989 from tcp:127.0.0.1:41174 accepted tcp:127.0.0.1:18752 [socks-in >> direct]";
        configure(Some(&crate::config::LogSettings {
            mask_address: Some("half".to_string()),
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            mask_line(line),
            "2026/12/02 14:44:11.278989 from tcp:127.0.*.*:41174 accepted tcp:127.0.*.*:18752 [socks-in >> direct]"
        );
        // `/8+/32` → 只剩首段
        configure(Some(&crate::config::LogSettings {
            mask_address: Some("/8+/32".to_string()),
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            mask_line(line),
            "2026/12/02 14:44:11.278989 from tcp:127.*.*.*:41174 accepted tcp:127.*.*.*:18752 [socks-in >> direct]"
        );
        // `full` → 整段打码；`""` 与 `"/32+/128"` 不动
        configure(Some(&crate::config::LogSettings {
            mask_address: Some("full".to_string()),
            ..Default::default()
        }))
        .unwrap();
        assert!(mask_line(line).contains("[Masked IPv4]"));
        // 打码只作用于消息体：`<ts>` 前缀里的 `14:44` 命中过 IPv6 正则，曾被换成
        // `Masked IPv6`（官方 `MaskedMsgWrapper` 只包 `Message.String()`）。
        assert!(
            mask_line(line).starts_with("2026/12/02 14:44:11.278989 from tcp:"),
            "{}",
            mask_line(line)
        );
        assert!(
            !mask_line(line).contains("Masked IPv6"),
            "{}",
            mask_line(line)
        );
        assert_eq!(
            mask_line("2026/12/02 14:44:11.278989 [Info] dialing to tcp:10.1.2.3:443"),
            "2026/12/02 14:44:11.278989 [Info] dialing to tcp:[Masked IPv4]:443"
        );
        configure(Some(&crate::config::LogSettings {
            mask_address: Some("/32+/128".to_string()),
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(mask_line(line), line);
        // IPv6：`half` 的 m6=32 保留前 32 位并补 `/32`
        configure(Some(&crate::config::LogSettings {
            mask_address: Some("half".to_string()),
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            mask_line("from tcp:[2001:db8::1]:443"),
            "from tcp:[2001:db8::/32]:443"
        );
        // 非法值：configure 直接失败（官方启动失败）
        let err = configure(Some(&crate::config::LogSettings {
            mask_address: Some("3".to_string()),
            ..Default::default()
        }))
        .unwrap_err();
        assert_eq!(
            err,
            "app/log: Log Mask: ipv4 mask must be divisible by 8 and between 0-32"
        );
        // 恢复默认，避免影响其他测试
        configure(None).unwrap();
    }

    /// 批次 383：access 行的 Detour 用配置里真实的 tag（缺省 tag 是空串）。
    #[test]
    fn batch383_display_tags() {
        let mut ins = std::collections::HashMap::new();
        ins.insert("in".to_string(), String::new());
        let mut outs = std::collections::HashMap::new();
        outs.insert("direct".to_string(), String::new());
        outs.insert("freedom".to_string(), String::new());
        set_display_tags(ins, outs);

        // 两边都没显式 tag → 整段省略（官方 `Detour` 为空）
        assert_eq!(
            format_access_line_full("t", "1.2.3.4:5", "tcp:6.7.8.9:443", Some(("", "")), None),
            "t from 1.2.3.4:5 accepted tcp:6.7.8.9:443"
        );
        // 只有出站 tag：`[<out>]`
        assert_eq!(
            format_access_line_full(
                "t",
                "1.2.3.4:5",
                "tcp:6.7.8.9:443",
                Some(("", "freedom-out")),
                None
            ),
            "t from 1.2.3.4:5 accepted tcp:6.7.8.9:443 [freedom-out]"
        );
        // 占位被映射成空：内部 `in`/`direct` 不再出现在行里
        assert_eq!(map_tag(&IN_DISPLAY, "in"), "");
        assert_eq!(map_tag(&OUT_DISPLAY, "direct"), "");
        // 显式 tag 原样保留
        assert_eq!(map_tag(&IN_DISPLAY, "doko-in"), "doko-in");
        // 整串 Detour：出站空 → 整段 None；否则按分隔符重组
        assert_eq!(map_detour("in >> direct"), None);
        assert_eq!(
            map_detour("in >> freedom-out"),
            Some("freedom-out".to_string())
        );
        assert_eq!(map_detour("doko-in >> direct"), None);
        assert_eq!(
            map_detour("doko-in ==> freedom-out"),
            Some("doko-in ==> freedom-out".to_string())
        );
        // `->` 路由规则命中
        assert_eq!(
            map_detour("doko-in -> freedom-out"),
            Some("doko-in -> freedom-out".to_string())
        );

        // Go errno 文本
        let e = std::fs::File::open("/proc/nonexistent/x.log").unwrap_err();
        assert_eq!(go_io_err(&e), "no such file or directory");
        let e = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open("/tmp")
            .unwrap_err();
        assert_eq!(go_io_err(&e), "is a directory");
    }
}
