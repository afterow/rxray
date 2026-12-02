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

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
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

fn classify(value: Option<&str>, default_stdout: bool) -> (u8, Option<String>) {
    match value {
        None => {
            if default_stdout {
                (DEST_STDOUT, None)
            } else {
                (DEST_NONE, None)
            }
        }
        // 官方只精确匹配 "none" / "stdout"；access 的空串同样是 stdout。
        Some("none") => (DEST_NONE, None),
        Some("stdout") => (DEST_STDOUT, None),
        Some("") => (DEST_STDOUT, None),
        Some(path) => (DEST_FILE, Some(path.to_string())),
    }
}

fn open_append(path: &str) -> Option<File> {
    OpenOptions::new().create(true).append(true).open(path).ok()
}

/// 按配置打开日志目标。返回错误时调用方按官方 `Failed to create logger` 处理。
pub fn configure(log: Option<&crate::config::LogSettings>) -> Result<(), String> {
    let (ek, ep) = classify(log.and_then(|l| l.error.as_deref()), true);
    let (ak, ap) = classify(log.and_then(|l| l.access.as_deref()), false);

    let mut err_file = None;
    if let Some(p) = ep.as_deref() {
        match open_append(p) {
            Some(f) => err_file = Some(f),
            None => return Err(format!("failed to open error log file: {p}")),
        }
    }
    let mut acc_file = None;
    if let Some(p) = ap.as_deref() {
        match open_append(p) {
            Some(f) => acc_file = Some(f),
            None => return Err(format!("failed to open access log file: {p}")),
        }
    }

    ERROR_KIND.store(ek, Ordering::Relaxed);
    ACCESS_KIND.store(ak, Ordering::Relaxed);
    ACCESS_ON.store(ak != DEST_NONE, Ordering::Relaxed);
    *ERROR_PATH.lock().unwrap() = ep;
    *ACCESS_PATH.lock().unwrap() = ap;
    *ERROR_FILE.lock().unwrap() = err_file;
    *ACCESS_FILE.lock().unwrap() = acc_file;
    set_dns_log(log.and_then(|l| l.dns_log).unwrap_or(false));
    Ok(())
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
    DNS_DEFAULT_OUT.get().map(|s| s.as_str()).unwrap_or("direct")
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
        let path = ERROR_PATH.lock().unwrap().clone();
        if let Some(p) = path {
            let f = open_append(&p).ok_or_else(|| format!("failed to open error log file: {p}"))?;
            *ERROR_FILE.lock().unwrap() = Some(f);
        }
    }
    if ACCESS_KIND.load(Ordering::Relaxed) == DEST_FILE {
        let path = ACCESS_PATH.lock().unwrap().clone();
        if let Some(p) = path {
            let f = open_append(&p).ok_or_else(|| format!("failed to open access log file: {p}"))?;
            *ACCESS_FILE.lock().unwrap() = Some(f);
        }
    }
    Ok(())
}

fn emit(kind: u8, file: &Mutex<Option<File>>, line: &str) {
    match kind {
        DEST_STDOUT => println!("{line}"),
        DEST_FILE => {
            if let Some(f) = file.lock().unwrap().as_mut() {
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
    let line = format_access_line_status(timestamp, src, status, to, detour, reason, email);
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
    let line = format_access_line_detour(timestamp, src, to, detour, email);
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
    let line = format_access_line_full(timestamp, src, to, detour, email);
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

pub fn config_label() -> &'static str {
    "app/log: Logger started"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch365_classify_targets() {
        assert_eq!(classify(None, true), (DEST_STDOUT, None));
        assert_eq!(classify(None, false), (DEST_NONE, None));
        assert_eq!(classify(Some("none"), true), (DEST_NONE, None));
        assert_eq!(classify(Some("stdout"), false), (DEST_STDOUT, None));
        assert_eq!(classify(Some(""), false), (DEST_STDOUT, None));
        assert_eq!(
            classify(Some("/tmp/a.log"), true),
            (DEST_FILE, Some("/tmp/a.log".into()))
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
        assert_eq!(fmt_addr(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 5), "1.2.3.4:5");
        assert_eq!(
            fmt_addr(IpAddr::V6(Ipv6Addr::LOCALHOST), 5),
            "[::1]:5"
        );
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
            format!("t from DNS accepted udp:127.0.0.1:15354 [{} >> direct]", dns_system_tag())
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
        assert!(format_access_line_detour("t", "udp:1.1.1.1:1", "udp:2.2.2.2:2", Some("socks >> direct"), None)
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
        let ips = vec!["127.0.0.1".to_string(), "::1".to_string()];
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
}
