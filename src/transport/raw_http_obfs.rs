//! RAW `tcpSettings.header.type=http` 的线格式实现（批次 259）。
//!
//! 官方 26.11.9 实测（见 `artifacts/http-obfs-wire.md`）：
//! - 客户端**首个 payload** 时一次性写出「HTTP 请求头 + payload」，之后不再加头；
//! - 服务端读到第一个 `\r\n\r\n` 为止丢弃请求头，其余字节按 payload 交给上游；
//! - 默认两方向都不写响应头；没有 payload 时客户端一个字节都不发。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 默认请求头（Host 在 baidu / bing、`Sec-Fetch-Mode` 在 cors / same-origin / no-cors
/// 之间随机，与官方实测样本一致）。
pub fn default_request_head() -> Vec<u8> {
    head_from_request(None)
}

/// 官方 `tcpSettings.header.request` 的线格式（批次 260 实测）：
/// - `headers` **非空**时完全替换内置模板（不合并、不补默认）；键按字母序、多值只取第一个；
/// - `headers` 缺失或空对象时用内置模板，仅 `version`/`method`/`path` 生效；
/// - `method` 缺省 `GET`、`version` 缺省 `1.1`、`path` 缺失或空数组视为 `/`；
/// - 头部一行一个，`\r\n\r\n` 收尾；未配 `Host` 就不写 Host 行。
pub fn head_from_request(req: Option<&serde_json::Value>) -> Vec<u8> {
    let method = req
        .and_then(|r| r.get("method"))
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or("GET");
    let version = req
        .and_then(|r| r.get("version"))
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or("1.1");
    let path = req
        .and_then(|r| r.get("path"))
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or("/");
    let headers = req
        .and_then(|r| r.get("headers"))
        .and_then(|v| v.as_object());
    let mut s = String::new();
    s.push_str(&format!("{method} {path} HTTP/{version}\r\n"));
    match headers.filter(|h| !h.is_empty()) {
        Some(h) => {
            // Go `http.Header.write` 按 key 字典序输出。
            let mut keys: Vec<&String> = h.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(first) = h[k]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                {
                    s.push_str(&format!("{k}: {first}\r\n"));
                }
            }
        }
        None => {
            let host = if rand_bool() {
                "www.baidu.com"
            } else {
                "www.bing.com"
            };
            let mode = match rand_u8() % 3 {
                0 => "cors",
                1 => "same-origin",
                _ => "no-cors",
            };
            s.push_str(&format!("Host: {host}\r\n"));
            // 官方默认模板直接取 `utils.ChromeUA` / `utils.ChromeUACH`（CPU 指纹播种的动态版本），
            // 写死版本号会在官方每两周升一版后与线上样本脱节。
            s.push_str(&format!(
                "User-Agent: {}\r\n",
                crate::util::browser::default_chrome_ua()
            ));
            s.push_str(&format!(
                "Sec-CH-UA: {}\r\n",
                crate::util::browser::default_chrome_uach()
            ));
            s.push_str("Sec-CH-UA-Mobile: ?0\r\n");
            s.push_str("Sec-CH-UA-Platform: Windows\r\n");
            s.push_str(&format!("Sec-Fetch-Mode: {mode}\r\n"));
            s.push_str("Sec-Fetch-Dest: empty\r\n");
            s.push_str("Sec-Fetch-Site: none\r\n");
            s.push_str("Sec-Fetch-User: ?1\r\n");
            s.push_str("Accept-Encoding: gzip, deflate\r\n");
            s.push_str("Connection: keep-alive\r\n");
            s.push_str("Pragma: no-cache\r\n");
        }
    }
    s.push_str("\r\n");
    s.into_bytes()
}

fn rand_u8() -> u8 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.subsec_nanos() >> 8) as u8)
        .unwrap_or(0)
}

fn legacy_default_head() -> Vec<u8> {
    head_from_request(None)
}

fn rand_bool() -> bool {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    n.is_multiple_of(2)
}

pub struct HttpObfsStream<S> {
    inner: S,
    client: bool,
    /// 客户端待写出的请求头（写完后置 None）。
    pending_head: Option<Vec<u8>>,
    /// 服务端：请求头是否已剥离。
    stripped: bool,
    /// 服务端剥头时读到的、属于 payload 的多余字节。
    carry: Vec<u8>,
}

impl<S: AsyncRead + Unpin> HttpObfsStream<S> {
    pub fn new(inner: S, client: bool) -> Self {
        Self::with_request(inner, client, None)
    }

    /// `req` 为 `tcpSettings.header.request` 原值；服务端忽略它。
    pub fn with_request(inner: S, client: bool, req: Option<&serde_json::Value>) -> Self {
        Self {
            inner,
            client,
            pending_head: if client {
                Some(head_from_request(req))
            } else {
                None
            },
            // 服务端必须显式 `strip_head()`；客户端从不剥。
            stripped: false,
            carry: Vec::new(),
        }
    }

    pub fn inner_ref(&self) -> &S {
        &self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// 读一个字节并留在 `carry` 里（不消费），用于判断内层协议首字节。
    pub async fn peek_first(&mut self) -> io::Result<Option<u8>> {
        use tokio::io::AsyncReadExt;
        if self.carry.is_empty() {
            let mut one = [0u8; 64];
            let n = self.inner.read(&mut one).await?;
            if n == 0 {
                return Ok(None);
            }
            self.carry.extend_from_slice(&one[..n]);
        }
        Ok(self.carry.first().copied())
    }

    /// 服务端主动剥头（在把连接交给上层之前调用一次即可）。
    pub async fn strip_head(&mut self) -> io::Result<()> {
        use tokio::io::AsyncReadExt;
        if self.stripped {
            return Ok(());
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "http obfs: connection closed before request head",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_head_end(&buf) {
                self.carry = buf[pos..].to_vec();
                self.stripped = true;
                return Ok(());
            }
            if buf.len() > 8 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http obfs: request head too large",
                ));
            }
        }
    }
}

/// 官方 obfs 失败响应的固定头（`Date` 为当前 UTC，RFC1123 格式）。
pub fn bad_request_response() -> Vec<u8> {
    format!(
        "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: private\r\nContent-Length: 0\r\nDate: {}\r\n\r\n",
        now_http_date()
    )
    .into_bytes()
}

/// `Date:` 用 RFC1123 / GMT（例：`Sun, 29 Nov 2026 07:03:34 GMT`）。
///
/// 官方 Go 用 `time.Now().Format(http.TimeFormat)`：**格式化的是本地时区的年月日时分秒，
/// 但字面照样写 `GMT`**（伪装头不纠正时区，批次 298 实测 2026-11-30 03:35 CST →
/// `Mon, 30 Nov 2026 03:35:06 GMT`）。所以这里必须走 `localtime`，不能用 UTC 秒直接换算。
pub fn now_http_date() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        #[cfg(unix)]
        libc::localtime_r(&now, &mut tm);
        #[cfg(windows)]
        libc::localtime_s(&mut tm, &now);
        const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MON: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let wd = WD.get(tm.tm_wday as usize).copied().unwrap_or("Sun");
        let mon = MON.get(tm.tm_mon as usize).copied().unwrap_or("Jan");
        format!(
            "{wd}, {:02} {mon} {} {:02}:{:02}:{:02} GMT",
            tm.tm_mday,
            tm.tm_year + 1900,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

/// 同 `now_http_date()`，但用给定 epoch 秒（便于单测）。
pub fn http_date_from_secs(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // 1970-01-01 是周四。
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
    let (y, m, d) = civil_from_days(days);
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!("{wd}, {d:02} {mon} {y} {h:02}:{mi:02}:{s:02} GMT")
}

/// Howard Hinnant 的 `civil_from_days`：把 1970-01-01 起的天数还原成 (年, 月, 日)。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

impl<S: AsyncRead + AsyncWrite + Unpin> HttpObfsStream<S> {
    /// 读够 `n` 字节并存进 `carry`（不消费）；返回 `false` 表示对端在补齐前关闭。
    pub async fn fill_carry(&mut self, n: usize) -> io::Result<bool> {
        use tokio::io::AsyncReadExt;
        const MAX: usize = 4096;
        if n > MAX {
            return Ok(false);
        }
        while self.carry.len() < n {
            let mut chunk = [0u8; 512];
            let k = self.inner.read(&mut chunk).await?;
            if k == 0 {
                return Ok(false);
            }
            self.carry.extend_from_slice(&chunk[..k]);
        }
        Ok(true)
    }

    /// 已缓冲的字节（`fill_carry` 之后可安全读取）。
    pub fn carry_ref(&self) -> &[u8] {
        &self.carry
    }

    /// 服务端直接写回一段字节（obfs 失败时的 400 响应）。
    pub async fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        self.inner.write_all(data).await?;
        self.inner.flush().await
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.carry.is_empty() {
            let take = me.carry.len().min(buf.remaining());
            buf.put_slice(&me.carry[..take]);
            me.carry.drain(..take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if let Some(head) = me.pending_head.as_mut() {
            while !head.is_empty() {
                match Pin::new(&mut me.inner).poll_write(cx, head) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "http obfs: failed to write request head",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        head.drain(..n);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            me.pending_head = None;
        }
        Pin::new(&mut me.inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_matches_official_sample() {
        let h = default_request_head();
        let s = String::from_utf8(h.clone()).unwrap();
        assert!(s.starts_with("GET / HTTP/1.1\r\nHost: www."));
        assert!(s.contains("Sec-CH-UA-Mobile: ?0\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn request_custom_matches_official() {
        // 官方实测（批次 260，POST /abc/def + 3 个头）
        let req = serde_json::json!({
            "version": "1.1",
            "method": "POST",
            "path": ["/abc/def"],
            "headers": {"Host": ["x.example.com"], "X-Test": ["1", "2"], "Accept-Encoding": ["identity"]}
        });
        let got = head_from_request(Some(&req));
        assert_eq!(
            got,
            b"POST /abc/def HTTP/1.1\r\nAccept-Encoding: identity\r\nHost: x.example.com\r\nX-Test: 1\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn bad_request_date_uses_local_time_like_go() {
        // 官方 `time.Now().Format(http.TimeFormat)`：本地时区的年月日时分秒，但字面写 GMT。
        // 所以这里的星期/日期必须与 `localtime` 的 `tm` 一致，而不是 UTC 日期。
        let resp = String::from_utf8(bad_request_response()).unwrap();
        let line = resp
            .lines()
            .find(|l| l.starts_with("Date: "))
            .expect("Date line");
        let value = line.trim_start_matches("Date: ").trim_end_matches('\r');
        assert!(value.ends_with(" GMT"), "{value}");
        unsafe {
            let now = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            #[cfg(unix)]
            libc::localtime_r(&now, &mut tm);
            #[cfg(windows)]
            libc::localtime_s(&mut tm, &now);
            let wd = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][tm.tm_wday as usize];
            let mon = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ][tm.tm_mon as usize];
            let expect_head = format!("{wd}, {:02} {mon} {} ", tm.tm_mday, tm.tm_year + 1900);
            assert!(value.starts_with(&expect_head), "{value} vs {expect_head}");
        }
        // 其余头顺序与内容固定。
        assert!(resp.starts_with(
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nCache-Control: private\r\nContent-Length: 0\r\nDate: "
        ));
        assert!(resp.ends_with("\r\n\r\n"));
    }

    #[test]
    fn request_without_host() {
        let req = serde_json::json!({"method": "PUT", "path": ["/p"], "headers": {"X-A": ["v"]}});
        assert_eq!(
            head_from_request(Some(&req)),
            b"PUT /p HTTP/1.1\r\nX-A: v\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn request_empty_headers_falls_back() {
        let req = serde_json::json!({"version": "1.0", "headers": {}});
        let got = head_from_request(Some(&req));
        let t = String::from_utf8(got).unwrap();
        assert!(t.starts_with("GET / HTTP/1.0\r\n"));
        assert!(t.contains("User-Agent: Mozilla/5.0"));
        assert!(t.ends_with("Pragma: no-cache\r\n\r\n"));
    }

    #[test]
    fn http_date_format() {
        // 2026-11-29 07:03:34 UTC 是周日。
        assert_eq!(civil_from_days(20_786), (2026, 11, 29));
        assert_eq!(
            http_date_from_secs(1_795_935_814),
            "Sun, 29 Nov 2026 07:03:34 GMT"
        );
        // 闰年边界：2024-02-29 00:00:00 UTC
        assert_eq!(
            http_date_from_secs(1_709_164_800),
            "Thu, 29 Feb 2024 00:00:00 GMT"
        );
    }

    #[test]
    fn find_head_works() {
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nPAYLOAD";
        assert_eq!(find_head_end(buf), Some(27));
        assert_eq!(&buf[27..], b"PAYLOAD");
    }

    #[test]
    fn head_from_request_falls_back_on_empty_or_malformed() {
        // 空 method/version、空 path 数组 → GET / HTTP/1.1；空 headers 走内置模板。
        let req = serde_json::json!({
            "method": "", "version": "", "path": [], "headers": {}
        });
        let h = String::from_utf8(head_from_request(Some(&req))).unwrap();
        assert!(h.starts_with("GET / HTTP/1.1\r\n"), "{h}");
        assert!(h.contains("User-Agent: Mozilla/5.0"));

        // path 为字符串（非数组）→ 视为缺失 → /，method 保留。
        let req = serde_json::json!({"method": "POST", "path": "/not-array"});
        let h = String::from_utf8(head_from_request(Some(&req))).unwrap();
        assert!(h.starts_with("POST / HTTP/1.1\r\n"), "{h}");

        // path 数组首元素非字符串 → /。
        let req = serde_json::json!({"path": [123]});
        let h = String::from_utf8(head_from_request(Some(&req))).unwrap();
        assert!(h.starts_with("GET / HTTP/1.1\r\n"), "{h}");

        // headers 为数组（非 object）→ 回退内置模板。
        let req = serde_json::json!({"headers": ["x"]});
        let h = String::from_utf8(head_from_request(Some(&req))).unwrap();
        assert!(h.starts_with("GET / HTTP/1.1\r\n"));
        assert!(h.contains("User-Agent: Mozilla/5.0"));

        // headers object 中值非数组、数组首元素非字符串的键跳过，合法键保留。
        let req = serde_json::json!({
            "headers": {"X-Str": "v", "X-Num": [1], "X-Ok": ["keep"]}
        });
        assert_eq!(
            head_from_request(Some(&req)),
            b"GET / HTTP/1.1\r\nX-Ok: keep\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn http_date_from_secs_epoch_and_month_end() {
        // 1970-01-01 00:00:00 UTC 周四。
        assert_eq!(http_date_from_secs(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date_from_secs(1), "Thu, 01 Jan 1970 00:00:01 GMT");
        // 2000-01-01 00:00:00 UTC 周六（距 epoch 10957 天）。
        assert_eq!(
            http_date_from_secs(10_957 * 86400),
            "Sat, 01 Jan 2000 00:00:00 GMT"
        );
        // 2024-12-31 23:59:59 UTC（2025-01-01 00:00:00 = 1735689600，减 1 秒）。
        assert_eq!(
            http_date_from_secs(1_735_689_599),
            "Tue, 31 Dec 2024 23:59:59 GMT"
        );
    }

    #[test]
    fn find_head_end_boundaries() {
        // 无结束标记。
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\nHost: a\r\n"), None);
        // 标记恰在末尾（无 payload）。
        let buf = b"GET / HTTP/1.1\r\n\r\n";
        assert_eq!(find_head_end(buf), Some(buf.len()));
        // 短于 4 字节或空。
        assert_eq!(find_head_end(b"\r\n\r"), None);
        assert_eq!(find_head_end(b""), None);
        // 标记后紧跟 payload，返回标记结束位置。
        let buf = b"X: y\r\n\r\n";
        assert_eq!(find_head_end(buf), Some(8));
    }
}
