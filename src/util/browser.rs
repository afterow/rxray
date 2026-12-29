//! 官方 `common/utils/browser.go` 的复刻：按 CPU 指纹播种的浏览器版本与 UA。
//!
//! 官方不用固定的浏览器版本，而是把 CPU 的 family/model/核心数/缓存行/每核线程拼成一个字符串，
//! 取 FNV-1a 64 做种子起一个 Go `math/rand`，然后**按 curl → Firefox → Safari → Chrome 的固定
//! 顺序各抽一次**，把版本号从「发布基准日 + 4 周一个版本」的推算值上再随机前移 0~3 个版本。
//!
//! 这套 UA 与 Client Hints 会被写进 tcp http 混淆的默认请求头，也会出现在 `convert pb` 的默认
//! header 里，所以必须逐字复刻，否则与官方对不上（同一台机器上官方是稳定的，因为种子只取决于 CPU）。
//!
//! 抽取顺序是硬约束：`ChromeVersion()` 是第四个 `Float64()`，前面三个虽然只影响 curl / Firefox /
//! Safari，但少抽一次 Chrome 的版本就会错一代。

use crate::util::go_rand::GoRand;

/// curl 8.0.0 发布日（2023-03-20）的 unix day。
const CURL_START_DAY: i64 = 19436;
/// Firefox 155 发布日（2026-09-01）的 unix day。
const FIREFOX_START_DAY: i64 = 20697;
const FIREFOX_START_VERSION: i64 = 155;
/// Chrome 153 发布日（2026-09-08）的 unix day。
const CHROME_START_DAY: i64 = 20704;
const CHROME_START_VERSION: i64 = 153;

/// 官方 `safariMinorMap`：按 15 天一段映射 Safari 次版本号。
const SAFARI_MINOR_MAP: [i64; 25] = [
    0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
];

/// 官方 `clientHintGreaseNA` / `clientHintVersionNA` / `clientHintShuffle3`。
const GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const GREASE_VERSION_NA: [&str; 3] = ["8", "99", "24"];
const SHUFFLE3: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

/// 官方 `GetRandomizer` 用到的 CPU 指纹字段（顺序即 FNV 输入的拼接顺序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuFingerprint {
    pub family: i64,
    pub model: i64,
    pub physical_cores: i64,
    pub logical_cores: i64,
    pub cache_line: i64,
    pub threads_per_core: i64,
}

impl CpuFingerprint {
    /// 官方拼种子用的十进制串：`"%d%d%d%d%d%d"`。
    pub fn seed_string(&self) -> String {
        format!(
            "{}{}{}{}{}{}",
            self.family,
            self.model,
            self.physical_cores,
            self.logical_cores,
            self.cache_line,
            self.threads_per_core
        )
    }

    /// 官方 `int64(fnvHash.Sum64())`。
    pub fn seed(&self) -> i64 {
        fnv1_64(self.seed_string().as_bytes()) as i64
    }
}

/// FNV-1 64（注意：官方用的是 `hash/fnv.New64()`，即 **FNV-1**，不是 `New64a` 的 FNV-1a，
/// 两者的「先乘后异或」顺序相反，种子完全不同）。
fn fnv1_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        hash ^= *b as u64;
    }
    hash
}

/// unix day（UTC），与 Go `time.Now().Unix() / 86400` 同口径。
fn today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86400) as i64)
        .unwrap_or(0)
}

/// 官方 `CurlVersion()`：`"8." + (timeDiff/57) + ".0"`。
fn curl_version(day: i64, r: f64) -> String {
    let time_diff = (day - CURL_START_DAY - 60) - (r * r * 165.0).floor() as i64;
    format!("8.{}.0", time_diff / 57)
}

/// 官方 `twoWeekVersion`（26.12.22 起）：Chrome / Firefox 自 2026 年 9 月起两周发一版。
///
/// `days = 今天-发布日 - 7 天灰度 - late^2*42 天（用户更新滞后）`，再按 16 天一代折算；
/// 时钟早于发布日时按 0 算（`max(days, 0)`）。
fn two_week_version(anchor: i64, released_day: i64, day: i64, late: f64) -> i64 {
    let days = (day - released_day) - 7 - (late * late * 42.0).floor() as i64;
    anchor + days.max(0) / 16
}

/// 官方 `FirefoxVersion()`：`twoWeekVersion(155, 2026-09-01)`。
fn firefox_version(day: i64, r: f64) -> i64 {
    two_week_version(FIREFOX_START_VERSION, FIREFOX_START_DAY, day, r)
}

/// 官方 `SafariVersion()`：年份锚在 9 月 23 日再加 0~74 天的延迟，次版本号按 15 天一段查表。
fn safari_version(now_day: i64, r: f64) -> String {
    let now_secs = now_day * 86400;
    let delayed_days = (r * r * r * 75.0).floor() as i64;
    let mut release_year = civil_from_days(now_day).0;
    let mut split_point = days_from_civil(release_year, 9, 23) + delayed_days;
    if now_day < split_point {
        release_year -= 1;
        split_point = days_from_civil(release_year, 9, 23) + delayed_days;
    }
    let index = ((now_secs - split_point * 86400) / 1_296_000).clamp(0, 24) as usize;
    format!("{}.{}", release_year - 1999, SAFARI_MINOR_MAP[index])
}

/// 官方 `ChromeVersion()`：`twoWeekVersion(153, 2026-09-08)`。
fn chrome_version(day: i64, r: f64) -> i64 {
    two_week_version(CHROME_START_VERSION, CHROME_START_DAY, day, r)
}

/// 官方 `getGreasedChInvalidBrand`：`"Not<na>A<na>Brand";v="<8|99|24>"`。
fn greased_invalid_brand(seed: usize) -> String {
    format!(
        "\"Not{}A{}Brand\";v=\"{}\"",
        GREASE_NA[seed % GREASE_NA.len()],
        GREASE_NA[(seed + 1) % GREASE_NA.len()],
        GREASE_VERSION_NA[seed % GREASE_VERSION_NA.len()]
    )
}

/// 官方 `getGreasedChUa(majorVersion, forkName)`：`chrome` 输出 Google Chrome 品牌，
/// `edge` 输出 Microsoft Edge 品牌；顺序由版本号做种子洗牌。
pub fn greased_ch_ua(major_version: i64, fork: &str) -> String {
    let seed = major_version as usize;
    let mut ungreased = vec![
        greased_invalid_brand(seed),
        format!("\"Chromium\";v=\"{major_version}\""),
    ];
    match fork {
        "chrome" => ungreased.push(format!("\"Google Chrome\";v=\"{major_version}\"")),
        "edge" => ungreased.push(format!("\"Microsoft Edge\";v=\"{major_version}\"")),
        _ => {}
    }
    let mut shuffled = vec![String::new(); ungreased.len()];
    match ungreased.len() {
        0 | 1 => return ungreased.concat(),
        2 => {
            let order = [seed % 2, (seed + 1) % 2];
            for (i, e) in order.iter().enumerate() {
                shuffled[*e] = ungreased[i].clone();
            }
        }
        _ => {
            for (i, e) in SHUFFLE3[seed % SHUFFLE3.len()].iter().enumerate() {
                shuffled[*e] = ungreased[i].clone();
            }
        }
    }
    shuffled.join(", ")
}

/// 官方 `ChromeUA`：`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36
/// (KHTML, like Gecko) Chrome/<major>.0.0.0 Safari/537.36`。
pub fn chrome_ua(version: i64) -> String {
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
Chrome/{version}.0.0.0 Safari/537.36"
    )
}

/// 官方 `MSEdgeUA`：ChromeUA 尾部再拼 `Edg/<major>.0.0.0`。
pub fn edge_ua(version: i64) -> String {
    format!("{}Edg/{version}.0.0.0", chrome_ua(version))
}

/// 一套按包初始化顺序算好的默认浏览器指纹（官方是包级 `var`，进程内只算一次）。
#[derive(Debug, Clone)]
pub struct BrowserDefaults {
    pub curl_ua: String,
    pub firefox_ua: String,
    pub safari_ua: String,
    pub chrome_version: i64,
    pub chrome_ua: String,
    pub chrome_uach: String,
    pub edge_ua: String,
    pub edge_uach: String,
}

/// 用给定种子复刻官方包初始化里那四次抽取（测试可注入种子）。
pub fn defaults_with_seed(seed: i64) -> BrowserDefaults {
    defaults_at(seed, today())
}

/// 同上，但把「今天」显式传进来（单测用固定日期，避免随时间腐烂）。
pub fn defaults_at(seed: i64, day: i64) -> BrowserDefaults {
    let mut rng = GoRand::new(seed);
    // 顺序即官方 `var (...)` 块里的声明顺序，不能改：
    // CurlUA → Firefox → Safari → Chrome，Chrome 拿到的是第四次 `Float64()`。
    let curl = curl_version(day, rng.float64());
    let firefox = firefox_version(day, rng.float64());
    let safari = safari_version(day, rng.float64());
    let chrome = chrome_version(day, rng.float64());
    BrowserDefaults {
        curl_ua: format!("curl/{curl}"),
        firefox_ua: format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox}.0) Gecko/20100101 Firefox/{firefox}.0"
        ),
        safari_ua: format!(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{safari} Safari/605.1.15"
        ),
        chrome_version: chrome,
        chrome_ua: chrome_ua(chrome),
        chrome_uach: greased_ch_ua(chrome, "chrome"),
        edge_ua: edge_ua(chrome),
        edge_uach: greased_ch_ua(chrome, "edge"),
    }
}

/// 进程内唯一的默认指纹。
pub fn defaults() -> &'static BrowserDefaults {
    static DEFAULTS: std::sync::OnceLock<BrowserDefaults> = std::sync::OnceLock::new();
    DEFAULTS.get_or_init(|| defaults_with_seed(cpu_fingerprint().seed()))
}

/// 当前机器的 CPU 指纹。
pub fn cpu_fingerprint() -> CpuFingerprint {
    platform::fingerprint()
}

/// 官方 `ChromeUA`。
pub fn default_chrome_ua() -> &'static str {
    &defaults().chrome_ua
}

/// 官方 `ChromeUACH`。
pub fn default_chrome_uach() -> &'static str {
    &defaults().chrome_uach
}

/// 官方 `ChromeVersion()`。
pub fn default_chrome_version() -> i64 {
    defaults().chrome_version
}

/// 按官方 `applyMasqueradedHeaders` 往头表里补浏览器指纹。
///
/// 语义要点（照抄官方，顺序也照抄）：
/// 1. 先按 `browser` 铺浏览器固定头（chrome/edge 会铺 `Sec-CH-UA` 三件套 + DNT）；
/// 2. `golang` 是「删掉 UA、让 net/http 自己加」，`curl` 只换 UA 就 **提前返回**，
///    不再走 variant 分支——这两条都是官方的原样行为；
/// 3. 再按 `variant`（`nav`/`ws`/`fetch`）补上下文头，凡是「已存在就不覆盖」的键
///    （`Accept`/`Cache-Control`/`Pragma`/`Priority`）都必须先判空。
pub fn apply_masqueraded_headers(
    h: &mut std::collections::BTreeMap<String, String>,
    browser: &str,
    variant: &str,
) {
    let d = defaults();
    // 浏览器相关。
    match browser {
        "chrome" => {
            h.insert("Sec-CH-UA".into(), d.chrome_uach.clone());
            h.insert("Sec-CH-UA-Mobile".into(), "?0".into());
            h.insert("Sec-CH-UA-Platform".into(), "\"Windows\"".into());
            h.insert("DNT".into(), "1".into());
            h.insert("User-Agent".into(), d.chrome_ua.clone());
            h.insert("Accept-Language".into(), "en-US,en;q=0.9".into());
        }
        "edge" => {
            h.insert("Sec-CH-UA".into(), d.edge_uach.clone());
            h.insert("Sec-CH-UA-Mobile".into(), "?0".into());
            h.insert("Sec-CH-UA-Platform".into(), "\"Windows\"".into());
            h.insert("DNT".into(), "1".into());
            h.insert("User-Agent".into(), d.edge_ua.clone());
            h.insert("Accept-Language".into(), "en-US,en;q=0.9".into());
        }
        "firefox" => {
            h.insert("User-Agent".into(), d.firefox_ua.clone());
            h.insert("DNT".into(), "1".into());
            h.insert("Accept-Language".into(), "en-US,en;q=0.5".into());
        }
        "safari" => {
            h.insert("User-Agent".into(), d.safari_ua.clone());
            h.insert("Accept-Language".into(), "en-US,en;q=0.9".into());
        }
        "golang" => {
            // 官方：交给 net/http 自己发默认 UA，variant 也不再补。
            h.remove("User-Agent");
            return;
        }
        "curl" => {
            h.insert("User-Agent".into(), d.curl_ua.clone());
            return;
        }
        _ => {}
    }
    // 场景相关。
    match variant {
        "nav" => {
            if h.get("Cache-Control")
                .map(String::as_str)
                .unwrap_or("")
                .is_empty()
            {
                match browser {
                    "chrome" | "edge" => {
                        h.insert("Cache-Control".into(), "max-age=0".into());
                    }
                    _ => {}
                }
            }
            h.insert("Upgrade-Insecure-Requests".into(), "1".into());
            if h.get("Accept").map(String::as_str).unwrap_or("").is_empty() {
                match browser {
                    "chrome" | "edge" => {
                        h.insert(
                            "Accept".into(),
                            "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
                                .into(),
                        );
                    }
                    "firefox" | "safari" => {
                        h.insert(
                            "Accept".into(),
                            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
                                .into(),
                        );
                    }
                    _ => {}
                }
            }
            h.insert("Sec-Fetch-Site".into(), "none".into());
            h.insert("Sec-Fetch-Mode".into(), "navigate".into());
            if browser != "safari" {
                h.insert("Sec-Fetch-User".into(), "?1".into());
            }
            h.insert("Sec-Fetch-Dest".into(), "document".into());
            h.insert("Priority".into(), "u=0, i".into());
        }
        "ws" => {
            h.insert("Sec-Fetch-Mode".into(), "websocket".into());
            // 官方注释：Safari 这里不符合 web 规范，dest 仍写 websocket。
            h.insert(
                "Sec-Fetch-Dest".into(),
                if browser == "safari" {
                    "websocket"
                } else {
                    "empty"
                }
                .into(),
            );
            h.insert("Sec-Fetch-Site".into(), "same-origin".into());
            if h.get("Cache-Control")
                .map(String::as_str)
                .unwrap_or("")
                .is_empty()
            {
                h.insert("Cache-Control".into(), "no-cache".into());
            }
            if h.get("Pragma").map(String::as_str).unwrap_or("").is_empty() {
                h.insert("Pragma".into(), "no-cache".into());
            }
            if h.get("Accept").map(String::as_str).unwrap_or("").is_empty() {
                h.insert("Accept".into(), "*/*".into());
            }
        }
        "fetch" => {
            h.insert("Sec-Fetch-Mode".into(), "cors".into());
            h.insert("Sec-Fetch-Dest".into(), "empty".into());
            h.insert("Sec-Fetch-Site".into(), "same-origin".into());
            if h.get("Priority")
                .map(String::as_str)
                .unwrap_or("")
                .is_empty()
            {
                let p = match browser {
                    "chrome" | "edge" => "u=1, i",
                    "firefox" => "u=4",
                    "safari" => "u=3, i",
                    _ => "",
                };
                if !p.is_empty() {
                    h.insert("Priority".into(), p.into());
                }
            }
            if h.get("Cache-Control")
                .map(String::as_str)
                .unwrap_or("")
                .is_empty()
            {
                h.insert("Cache-Control".into(), "no-cache".into());
            }
            if h.get("Pragma").map(String::as_str).unwrap_or("").is_empty() {
                h.insert("Pragma".into(), "no-cache".into());
            }
            if h.get("Accept").map(String::as_str).unwrap_or("").is_empty() {
                h.insert("Accept".into(), "*/*".into());
            }
        }
        _ => {}
    }
}

/// 官方 `TryDefaultHeadersWith`：没有 UA 就用 chrome 指纹补全；UA 恰好是
/// `chrome`/`firefox`/`safari`/`edge`/`curl`/`golang` 这类「特殊值」时按对应浏览器补；
/// 其余（用户写了具体 UA 串）一律不动——这是配置里 `"User-Agent": "chrome"` 的语义。
pub fn try_default_headers_with(h: &mut std::collections::BTreeMap<String, String>, variant: &str) {
    let browser: Option<&'static str> = match h.get("User-Agent").map(String::as_str) {
        None | Some("") => Some("chrome"),
        Some("chrome") => Some("chrome"),
        Some("firefox") => Some("firefox"),
        Some("safari") => Some("safari"),
        Some("edge") => Some("edge"),
        Some("curl") => Some("curl"),
        Some("golang") => Some("golang"),
        // 用户写的是具体 UA 串：官方一个字都不加。
        Some(_) => None,
    };
    if let Some(browser) = browser {
        apply_masqueraded_headers(h, browser, variant);
    }
}

/// `days_from_civil`：Howard Hinnant 的民用历转 unix day（1970-01-01 为 0）。
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = (m + 9) % 12; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// `civil_from_days`：unix day 还原成 `(年, 月, 日)`。
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(target_arch = "x86_64")]
mod platform {
    //! 复刻 `klauspost/cpuid/v2` 在 x86 上算这几个字段的口径。

    use super::CpuFingerprint;

    const VENDOR_INTEL: u8 = 1;
    const VENDOR_AMD: u8 = 2;
    const VENDOR_HYGON: u8 = 3;

    fn cpuid(leaf: u32) -> [u32; 4] {
        // 这些 intrinsic 在 std 里已是安全函数（不依赖特性开关）。
        let r = std::arch::x86_64::__cpuid(leaf);
        [r.eax, r.ebx, r.ecx, r.edx]
    }

    fn cpuid_count(leaf: u32, sub: u32) -> [u32; 4] {
        let r = std::arch::x86_64::__cpuid_count(leaf, sub);
        [r.eax, r.ebx, r.ecx, r.edx]
    }

    fn max_basic() -> u32 {
        cpuid(0)[0]
    }

    fn max_extended() -> u32 {
        cpuid(0x8000_0000)[0]
    }

    fn vendor() -> u8 {
        let r = cpuid(0);
        let mut raw = [0u8; 12];
        raw[..4].copy_from_slice(&r[1].to_le_bytes());
        raw[4..8].copy_from_slice(&r[3].to_le_bytes());
        raw[8..].copy_from_slice(&r[2].to_le_bytes());
        match &raw {
            b"GenuineIntel" => VENDOR_INTEL,
            b"AuthenticAMD" => VENDOR_AMD,
            b"HygonGenuine" => VENDOR_HYGON,
            _ => 0,
        }
    }

    fn family_model() -> (i64, i64) {
        if max_basic() < 1 {
            return (0, 0);
        }
        let eax = cpuid(1)[0];
        let mut family = ((eax >> 8) & 0xf) as i64;
        let mut ext = family == 0x6;
        if family == 0xf {
            family += ((eax >> 20) & 0xff) as i64;
            ext = true;
        }
        let mut model = ((eax >> 4) & 0xf) as i64;
        if ext {
            model += ((eax >> 12) & 0xf0) as i64;
        }
        (family, model)
    }

    fn threads_per_core(vend: u8) -> i64 {
        let mfi = max_basic();
        if mfi < 0x4 || (vend != VENDOR_INTEL && vend != VENDOR_AMD) {
            return 1;
        }
        if mfi < 0xb {
            if vend != VENDOR_INTEL {
                return 1;
            }
            let leaf1 = cpuid(1);
            if leaf1[3] & (1 << 28) != 0 {
                let logical = (leaf1[1] >> 16) & 0xff;
                if logical > 1 {
                    // klauspost 的 `threads_per_core = logical / cores`，官方不判零
                    // （leaf 4 的 cores 字段最小为 1，除零不可达），这里只为通过 clippy。
                    let cores = (cpuid(4)[0] >> 26) + 1;
                    if let Some(tpc) = logical.checked_div(cores) {
                        return tpc as i64;
                    }
                }
            }
            return 1;
        }
        let ebx = cpuid_count(0xb, 0)[1];
        if ebx & 0xffff == 0 {
            if vend == VENDOR_AMD {
                let (family, _) = family_model();
                let leaf1 = cpuid(1);
                if leaf1[3] & (1 << 28) != 0 && family >= 23 {
                    if max_extended() >= 0x8000_001e {
                        return (((cpuid(0x8000_001e)[1] >> 8) & 0xff) + 1) as i64;
                    }
                    return 2;
                }
            }
            return 1;
        }
        (ebx & 0xffff) as i64
    }

    fn logical_cores(vend: u8) -> i64 {
        let mfi = max_basic();
        match vend {
            VENDOR_INTEL => {
                if mfi < 0xb {
                    if mfi < 1 {
                        return 0;
                    }
                    return ((cpuid(1)[1] >> 16) & 0xff) as i64;
                }
                (cpuid_count(0xb, 1)[1] & 0xffff) as i64
            }
            VENDOR_AMD | VENDOR_HYGON => ((cpuid(1)[1] >> 16) & 0xff) as i64,
            _ => 0,
        }
    }

    fn physical_cores(vend: u8) -> i64 {
        match vend {
            VENDOR_INTEL => {
                let (logical, threads) = (logical_cores(vend), threads_per_core(vend));
                if logical > 0 && threads > 0 {
                    return logical / threads;
                }
                0
            }
            VENDOR_AMD | VENDOR_HYGON => {
                let (logical, threads) = (logical_cores(vend), threads_per_core(vend));
                if logical > 0 && threads > 0 {
                    return logical / threads;
                }
                if max_extended() >= 0x8000_0008 {
                    let ecx = cpuid(0x8000_0008)[2];
                    if ecx & 0xff > 0 {
                        return ((ecx & 0xff) + 1) as i64;
                    }
                }
                0
            }
            _ => 0,
        }
    }

    fn cache_line() -> i64 {
        if max_basic() < 1 {
            return 0;
        }
        let mut cache = (cpuid(1)[1] & 0xff00) >> 5;
        if cache == 0 && max_extended() >= 0x8000_0006 {
            cache = cpuid(0x8000_0006)[2] & 0xff;
        }
        cache as i64
    }

    pub fn fingerprint() -> CpuFingerprint {
        let vend = vendor();
        let (family, model) = family_model();
        CpuFingerprint {
            family,
            model,
            physical_cores: physical_cores(vend),
            logical_cores: logical_cores(vend),
            cache_line: cache_line(),
            threads_per_core: threads_per_core(vend),
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
mod platform {
    //! 非 x86 平台没有 cpuid，官方那边走的是各架构 `os_*` 分支（读 sysctl / `runtime.NumCPU`）。
    //! 这里只保住「种子仍然由 CPU 相关数字拼成」这一点，数值必然与官方不同，UA 依旧是合理的值。

    use super::CpuFingerprint;

    pub fn fingerprint() -> CpuFingerprint {
        let logical = std::thread::available_parallelism()
            .map(|n| n.get() as i64)
            .unwrap_or(1);
        CpuFingerprint {
            family: 0,
            model: 0,
            physical_cores: logical,
            logical_cores: logical,
            cache_line: 64,
            threads_per_core: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 本机（AMD EPYC 9Y24，2 vCPU 的 KVM 云主机）官方 Go 侧的真值：
    /// `family=25 model=17 phys=8 logical=16 cacheline=64 tpc=2`，
    /// FNV-1 种子 `15607874731656162549`（即 int64 `-2838869342053389067`），前四次 `Float64()` 分别是
    /// 0.89275952846698881 / 0.50074203113430737 / 0.70226645682325783 / 0.87883355855881129。
    const SEED: i64 = 15_607_874_731_656_162_549_u64 as i64;

    #[test]
    fn fnv1_matches_official_seed_string() {
        let fp = CpuFingerprint {
            family: 25,
            model: 17,
            physical_cores: 8,
            logical_cores: 16,
            cache_line: 64,
            threads_per_core: 2,
        };
        assert_eq!(fp.seed_string(), "2517816642");
        assert_eq!(fp.seed(), SEED);
    }

    #[test]
    fn go_rand_float64_sequence_matches_go() {
        let mut rng = GoRand::new(SEED);
        let want = [
            0.892_759_528_466_988_8_f64,
            0.500_742_031_134_307_4,
            0.702_266_456_823_257_8,
            0.878_833_558_558_811_3,
            0.463_233_223_698_356_7,
        ];
        for w in want {
            let got = rng.float64();
            assert!((got - w).abs() < 1e-16, "got {got} want {w}");
        }
    }

    #[test]
    fn defaults_match_official_at_fixed_day() {
        // 2026-12-25 = unix day 20812，按官方 `twoWeekVersion` 公式推得这套值。
        let d = defaults_at(SEED, 20812);
        assert_eq!(d.chrome_version, 157);
        assert_eq!(
            d.chrome_ua,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like \
Gecko) Chrome/157.0.0.0 Safari/537.36"
        );
        assert_eq!(
            d.chrome_uach,
            "\"Not-A.Brand\";v=\"99\", \"Google Chrome\";v=\"157\", \"Chromium\";v=\"157\""
        );
        assert_eq!(d.curl_ua, "curl/8.20.0");
        assert_eq!(
            d.firefox_ua,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"
        );
        assert_eq!(
            d.safari_ua,
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like \
Gecko) Version/27.1 Safari/605.1.15"
        );
    }

    #[test]
    fn civil_days_roundtrip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 9, 8), CHROME_START_DAY);
        assert_eq!(civil_from_days(CHROME_START_DAY), (2026, 9, 8));
        assert_eq!(civil_from_days(FIREFOX_START_DAY), (2026, 9, 1));
        assert_eq!(
            days_from_civil(2024, 2, 29),
            days_from_civil(2024, 3, 1) - 1
        );
    }

    #[test]
    fn greased_brand_follows_version_seed() {
        // 官方 `getGreasedChUa(150, "edge")`：种子 150 = 3*11 + 7 → na 取 `;` / `=`，版本取 `8`。
        assert_eq!(
            greased_ch_ua(150, "edge"),
            "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Microsoft Edge\";v=\"150\""
        );
    }
}
