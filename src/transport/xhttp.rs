//! XHTTP 传输（`network: "xhttp"`，对应 xray-core 的 `transport/internet/splithttp`）。
//!
//! 移植的第一步：HTTP/1.1 上的 `stream-up` 模式。一个 `POST {path}{session}`
//! 请求，分块请求体承载上行，分块响应体承载下行。
//! xray 会校验每个请求的 `x_padding`（默认范围 100..1000，`repeat-x`），
//! 因此客户端把它追加到查询串。
//! 这个值刻意不走 `Referer` 传递：一旦请求带上 Referer，
//! 服务端还会把 `X` 保活填充一并写进响应体，
//! 从而破坏下行数据。

use crate::util::lockok::LockOk;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

pub const PLACEMENT_PATH: &str = "path";
pub const PLACEMENT_QUERY: &str = "query";
pub const PLACEMENT_HEADER: &str = "header";
pub const PLACEMENT_COOKIE: &str = "cookie";
pub const PLACEMENT_QUERY_IN_HEADER: &str = "queryInHeader";
pub const PLACEMENT_BODY: &str = "body";
pub const PLACEMENT_AUTO: &str = "auto";

#[derive(Debug, Clone, Default)]
pub struct XhttpConfig {
    pub path: String,
    pub host: Option<String>,
    /// `xhttpSettings` 里的 `mode`；`stream-one` 会把会话放进路径，
    /// 并以单个 POST 的响应体作为下行。
    pub mode: String,
    /// `xhttpSettings` 里的 `httpVersion`（"2" / "3"）；为空表示 HTTP/1.1。
    pub http_version: String,
    /// 会话 / 序号放在哪里（`sessionPlacement` 等）。
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    /// 未配置时按 100..1000 归一化的 `xPaddingBytes`。
    pub x_padding_from: i32,
    pub x_padding_to: i32,
    pub x_padding_placement: String,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_method: String,
    pub x_padding_obfs: bool,
    /// `uplinkDataPlacement`（body/header/cookie/auto）及其键名。
    pub uplink_placement: String,
    pub uplink_key: String,
    /// `uplinkHTTPMethod`（默认 POST）；GET 只在 packet-up 下允许。
    pub uplink_method: String,
    /// `uplinkChunkSize`：header/cookie 载荷分块的大小范围。
    pub uplink_chunk_from: i32,
    pub uplink_chunk_to: i32,
    /// 自定义请求头（`headers`）
    pub extra_headers: Vec<(String, String)>,
    /// `noGRPCHeader`：stream 类请求体上不写 `Content-Type: application/grpc`
    pub no_grpc_header: bool,
    /// `noSSEHeader`：服务端不写 `Content-Type: text/event-stream`
    pub no_sse_header: bool,
    /// 未配置时按 1000000 归一化的 `scMaxEachPostBytes`
    pub max_post_from: i32,
    pub max_post_to: i32,
    /// 未配置时按 30 ms 归一化的 `scMinPostsIntervalMs`
    pub min_interval_from: i32,
    pub min_interval_to: i32,
    /// `serverMaxHeaderBytes`：服务端可接受的请求行加头块的
    /// 上限。0 表示官方默认值（4096）。
    pub server_max_header_bytes: usize,
    /// `scMaxBufferedPosts`：在 `poll_write` 施加背压之前，客户端
    /// 可以预坐在套接字前面的上行块数。0 表示 30。
    pub max_buffered_posts: usize,
    /// `scStreamUpServerSecs`：服务端上行的空闲窗口（秒）。0/0
    /// 表示官方默认区间 20-80；下界会被强制生效。
    pub stream_up_secs_from: i32,
    pub stream_up_secs_to: i32,
    /// `downloadSettings` 派生出的下载方向配置（官方 `transportConfiguration.DownloadSettings`）。
    /// 只有其中的 `xhttpSettings` 生效：下载方向（GET）用它的 path/host/`xPadding*`，
    /// 上行（POST）仍用本配置。`stream-one` 不允许携带它（批次 270 已对齐报错）。
    pub download: Option<Box<XhttpConfig>>,
    /// 下载方向自己的对端地址（`downloadSettings.address:port`）；None 表示沿用主 server。
    pub peer: Option<String>,
    /// 官方 `h2Params`（`http.HTTP2Config` 原始 JSON）；h2 服务端启动时 best-effort 应用。
    pub h2_params: Option<serde_json::Value>,
}

/// 一个具体的 xhttp 请求目标：路径，加上 xray 可能用来承载
/// `session`、`seq` 和 `x_padding` 的查询串 / 头 / cookie。
#[derive(Debug, Clone, Default)]
pub struct HttpTarget {
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
}

impl HttpTarget {
    pub fn uri(&self, host: &str) -> String {
        let mut u = format!("https://{}{}", host, self.path);
        if !self.query.is_empty() {
            u.push('?');
            u.push_str(&self.query_string());
        }
        u
    }

    pub fn query_string(&self) -> String {
        self.query
            .iter()
            .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
            .collect::<Vec<_>>()
            .join("&")
    }

    pub fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect()
}

fn norm_meta_placement(p: &str) -> String {
    match p {
        "" => PLACEMENT_PATH.to_string(),
        other => other.to_string(),
    }
}

impl XhttpConfig {
    /// `scMaxEachPostBytes`，被夹到合理区间（xray 默认 1 MB）。
    pub fn max_post_bytes(&self) -> usize {
        let (from, to) = if self.max_post_to <= 0 {
            (1_000_000, 1_000_000)
        } else {
            (self.max_post_from.max(1), self.max_post_to)
        };
        let span = (to - from).max(1) as u64;
        let pick = from + (rand_u64() % span) as i32;
        pick.clamp(64, 8 * 1024 * 1024) as usize
    }

    /// 服务端 `scMaxEachPostBytes` 校验上限：取配置上界（默认 1MB），
    /// 对齐官方 `GetNormalizedScMaxEachPostBytes().To`（hub.go:188,293,323）。
    pub fn max_post_limit(&self) -> usize {
        if self.max_post_to <= 0 {
            1_000_000
        } else {
            (self.max_post_to.max(64)) as usize
        }
    }

    pub fn min_interval_ms(&self) -> u64 {
        let (from, to) = if self.min_interval_to <= 0 {
            (30, 30)
        } else {
            (self.min_interval_from.max(0), self.min_interval_to)
        };
        let span = (to - from).max(1) as u64;
        (from + (rand_u64() % span) as i32).max(0) as u64
    }

    pub fn grpc_content_type(&self) -> bool {
        !self.no_grpc_header
    }

    /// `serverMaxHeaderBytes`：请求行加头块的预算，默认 4096。
    pub fn header_budget(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            4096
        } else {
            self.server_max_header_bytes
        }
    }

    /// `scMaxBufferedPosts`：排在套接字前面的上行块数，默认 30。
    pub fn buffered_posts(&self) -> usize {
        if self.max_buffered_posts == 0 {
            30
        } else {
            self.max_buffered_posts
        }
    }

    /// `scStreamUpServerSecs`：服务端上行的空闲窗口，默认 20-80。
    pub fn stream_up_idle(&self) -> std::time::Duration {
        let from = if self.stream_up_secs_from <= 0 {
            20
        } else {
            self.stream_up_secs_from
        };
        let to = if self.stream_up_secs_to <= 0 {
            80
        } else {
            self.stream_up_secs_to
        };
        let secs = from.min(to).clamp(1, 3600) as u64;
        std::time::Duration::from_secs(secs)
    }

    /// 官方 `GetNormalizedScStreamUpServerSecs().rand()`：stream-up POST 响应体周期写
    /// `X` 保活填充的随机间隔，默认 20-80 秒（hub.go:222-234）。
    pub fn stream_up_keepalive_interval(&self) -> std::time::Duration {
        let from = if self.stream_up_secs_from <= 0 {
            20
        } else {
            self.stream_up_secs_from
        };
        let to = if self.stream_up_secs_to <= 0 {
            80
        } else {
            self.stream_up_secs_to
        };
        let lo = from.min(to).max(1) as u64;
        let hi = from.max(to).max(1) as u64;
        let span = (hi - lo + 1).max(1);
        std::time::Duration::from_secs(lo + rand::random::<u64>() % span)
    }

    pub fn stream_one(&self) -> bool {
        self.mode.is_empty() || self.mode == "auto" || self.mode == "stream-one"
    }

    pub fn session_placement(&self) -> String {
        norm_meta_placement(&self.session_placement)
    }

    pub fn seq_placement(&self) -> String {
        norm_meta_placement(&self.seq_placement)
    }

    pub fn session_key(&self) -> String {
        if !self.session_key.is_empty() {
            return self.session_key.clone();
        }
        match self.session_placement().as_str() {
            PLACEMENT_HEADER => "X-Session".to_string(),
            PLACEMENT_QUERY | PLACEMENT_COOKIE => "x_session".to_string(),
            _ => String::new(),
        }
    }

    pub fn seq_key(&self) -> String {
        if !self.seq_key.is_empty() {
            return self.seq_key.clone();
        }
        match self.seq_placement().as_str() {
            PLACEMENT_HEADER => "X-Seq".to_string(),
            PLACEMENT_QUERY | PLACEMENT_COOKIE => "x_seq".to_string(),
            _ => String::new(),
        }
    }

    pub fn uplink_placement(&self) -> &str {
        if self.uplink_placement.is_empty() {
            PLACEMENT_BODY
        } else {
            &self.uplink_placement
        }
    }

    fn uplink_key(&self) -> String {
        if !self.uplink_key.is_empty() {
            return self.uplink_key.clone();
        }
        match self.uplink_placement() {
            PLACEMENT_COOKIE => "x_data".to_string(),
            _ => "X-Data".to_string(),
        }
    }

    pub fn uplink_method(&self) -> String {
        if self.uplink_method.is_empty() {
            "POST".to_string()
        } else {
            self.uplink_method.to_ascii_uppercase()
        }
    }

    fn uplink_chunk_range(&self) -> (usize, usize) {
        if self.uplink_chunk_to > 0 {
            let from = self.uplink_chunk_from.max(64) as usize;
            return (from, (self.uplink_chunk_to.max(64) as usize).max(from));
        }
        match self.uplink_placement() {
            PLACEMENT_COOKIE => (2 * 1024, 3 * 1024),
            PLACEMENT_HEADER => (3 * 1000, 4 * 1000),
            _ => (1000, 1000),
        }
    }

    fn padding_range(&self) -> (i32, i32) {
        if self.x_padding_to <= 0 {
            (100, 1000)
        } else {
            (self.x_padding_from.max(0), self.x_padding_to)
        }
    }

    pub fn padding_value(&self) -> String {
        let (from, to) = self.padding_range();
        let span = (to - from + 1).max(1) as u32;
        let len = from as u32 + rand::random::<u32>() % span;
        crate::xpadding::generate(self.padding_method(), len as usize)
    }

    fn padding_method(&self) -> &str {
        if self.x_padding_method.is_empty() {
            "repeat-x"
        } else {
            &self.x_padding_method
        }
    }

    pub fn padding_valid(&self, value: &str) -> bool {
        let (from, to) = self.padding_range();
        crate::xpadding::is_valid(value, from, to, self.padding_method())
    }

    fn obfs_placement(&self) -> (String, String, String) {
        let key = if self.x_padding_key.is_empty() {
            "x_padding".to_string()
        } else {
            self.x_padding_key.clone()
        };
        let header = if self.x_padding_header.is_empty() {
            "X-Padding".to_string()
        } else {
            self.x_padding_header.clone()
        };
        (self.x_padding_placement.clone(), key, header)
    }

    /// 按官方 `FillStreamRequest` / `FillPacketRequest` 加
    /// `ApplyMetaToRequest` 的方式构造请求目标。
    pub fn build_target(&self, session: Option<&str>, seq: Option<&str>) -> HttpTarget {
        let mut t = HttpTarget {
            path: self.normalized_path(),
            ..Default::default()
        };
        let value = self.padding_value();
        let (placement, key, header) = if self.x_padding_obfs {
            self.obfs_placement()
        } else {
            (
                PLACEMENT_QUERY_IN_HEADER.to_string(),
                "x_padding".to_string(),
                "Referer".to_string(),
            )
        };
        match placement.as_str() {
            PLACEMENT_HEADER => {
                if !header.is_empty() {
                    t.headers.push((header, value));
                }
            }
            PLACEMENT_QUERY_IN_HEADER => {
                let k = if key.is_empty() {
                    "x_padding".to_string()
                } else {
                    key
                };
                let h = if header.is_empty() {
                    "X-Padding".to_string()
                } else {
                    header
                };
                let mut referer = format!(
                    "https://{}",
                    self.host.clone().unwrap_or_else(|| "localhost".into())
                );
                referer.push_str(&t.path);
                referer.push('?');
                referer.push_str(&format!("{}={}", urlencode(&k), urlencode(&value)));
                t.headers.push((h, referer));
            }
            PLACEMENT_QUERY => t.query.push((key, value)),
            PLACEMENT_COOKIE => t.cookies.push((key, value)),
            _ => {}
        }
        self.apply_meta(&mut t, session, seq);
        t
    }

    /// 对应 `GetRequestHeaderWithPayload` / `GetRequestCookiesWithPayload`：
    /// 把载荷做 base64url 编码后拆成 `key-0`、`key-1`…… 的头，或 `key_0`
    /// 开头的 cookie，每块大小取自 `uplinkChunkSize`。
    fn apply_payload(&self, t: &mut HttpTarget, payload: &[u8]) {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let key = self.uplink_key();
        let (from, to) = self.uplink_chunk_range();
        let span = (to - from + 1).max(1) as u32;
        let mut rest = encoded.as_str();
        let mut i = 0usize;
        while !rest.is_empty() {
            let n = (from as u32 + rand::random::<u32>() % span) as usize;
            let cut = n.min(rest.len());
            let (chunk, tail) = rest.split_at(cut);
            match self.uplink_placement() {
                PLACEMENT_COOKIE => t
                    .cookies
                    .push((format!("{}_{}", key, i), chunk.to_string())),
                _ => t
                    .headers
                    .push((format!("{}-{}", key, i), chunk.to_string())),
            }
            rest = tail;
            i += 1;
        }
    }

    /// 构造 packet-up 的目标：与 `build_target` 类似，但当
    /// `uplinkDataPlacement` 指定时，上行载荷放在头 / cookie 里。
    pub fn build_packet_target(
        &self,
        session: Option<&str>,
        seq: Option<&str>,
        payload: &[u8],
    ) -> HttpTarget {
        let mut t = self.build_target(session, seq);
        match self.uplink_placement() {
            PLACEMENT_HEADER | PLACEMENT_COOKIE | PLACEMENT_AUTO => {
                self.apply_payload(&mut t, payload);
                t
            }
            _ => t,
        }
    }

    /// 服务端侧：按 `uplinkDataPlacement` 从 header/cookie/body
    /// 解出上行载荷。请求没有 body 时 `body` 为 `None`。
    pub fn extract_payload(
        &self,
        headers: &HashMap<String, String>,
        body: Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        use base64::Engine;
        let placement = self.uplink_placement();
        let key = self.uplink_key();
        let mut collected = String::new();
        if matches!(placement, PLACEMENT_AUTO | PLACEMENT_HEADER) {
            let mut i = 0usize;
            loop {
                match headers.get(&format!("{}-{}", key, i).to_ascii_lowercase()) {
                    Some(v) if !v.is_empty() => collected.push_str(v),
                    _ => break,
                }
                i += 1;
            }
        }
        if matches!(placement, PLACEMENT_AUTO | PLACEMENT_COOKIE) {
            let mut i = 0usize;
            loop {
                match Self::cookie_get(headers, &format!("{}_{}", key, i)) {
                    Some(v) if !v.is_empty() => collected.push_str(&v),
                    _ => break,
                }
                i += 1;
            }
        }
        if !collected.is_empty() {
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(collected.as_bytes())
                .ok()?;
            return Some(decoded);
        }
        if matches!(placement, PLACEMENT_AUTO | PLACEMENT_BODY) {
            return body;
        }
        Some(Vec::new())
    }

    fn apply_meta(&self, t: &mut HttpTarget, session: Option<&str>, seq: Option<&str>) {
        if let Some(id) = session.filter(|s| !s.is_empty()) {
            let key = self.session_key();
            match self.session_placement().as_str() {
                PLACEMENT_PATH => {
                    if !t.path.ends_with('/') {
                        t.path.push('/');
                    }
                    t.path.push_str(id);
                }
                PLACEMENT_QUERY => t.query.push((key, id.to_string())),
                PLACEMENT_HEADER => t.headers.push((key, id.to_string())),
                PLACEMENT_COOKIE => t.cookies.push((key, id.to_string())),
                _ => {}
            }
        }
        if let Some(sq) = seq.filter(|s| !s.is_empty()) {
            let key = self.seq_key();
            match self.seq_placement().as_str() {
                PLACEMENT_PATH => {
                    if !t.path.ends_with('/') {
                        t.path.push('/');
                    }
                    t.path.push_str(sq);
                }
                PLACEMENT_QUERY => t.query.push((key, sq.to_string())),
                PLACEMENT_HEADER => t.headers.push((key, sq.to_string())),
                PLACEMENT_COOKIE => t.cookies.push((key, sq.to_string())),
                _ => {}
            }
        }
    }

    /// xray 会把路径归一化为以 `/` 开头、以 `/` 结尾。
    pub fn normalized_path(&self) -> String {
        let mut p = if self.path.is_empty() {
            "/".to_string()
        } else {
            self.path.split('?').next().unwrap_or("/").to_string()
        };
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        if !p.ends_with('/') {
            p.push('/');
        }
        p
    }
}

impl XhttpConfig {
    /// 构造绝对 https URI，以及请求所需的头列表。
    pub fn http_request(
        &self,
        session: Option<&str>,
        seq: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (String, Vec<(String, String)>) {
        let t = self.build_target(session, seq);
        let host = self.host.clone().unwrap_or_else(|| "localhost".to_string());
        let uri = t.uri(&host);
        let mut headers: Vec<(String, String)> = self.extra_headers.clone();
        headers.extend(
            extra
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<Vec<_>>(),
        );
        headers.extend(t.headers.clone());
        if let Some(c) = t.cookie_header() {
            headers.push(("cookie".to_string(), c));
        }
        (uri, headers)
    }

    /// packet-up 的请求行：`(method, uri, headers)`；配置了头 / cookie 承载时
    /// 载荷放在头或 cookie 里，否则由调用方放进 body。
    pub fn http_packet_request(
        &self,
        session: Option<&str>,
        seq: Option<&str>,
        payload: &[u8],
    ) -> (String, String, Vec<(String, String)>) {
        let t = self.build_packet_target(session, seq, payload);
        let host = self.host.clone().unwrap_or_else(|| "localhost".to_string());
        let uri = t.uri(&host);
        let mut headers = self.extra_headers.clone();
        headers.extend(t.headers.clone());
        if let Some(c) = t.cookie_header() {
            headers.push(("cookie".to_string(), c));
        }
        (self.uplink_method(), uri, headers)
    }

    fn cookie_get(headers: &HashMap<String, String>, key: &str) -> Option<String> {
        let cookie = headers.get("cookie")?;
        for pair in cookie.split(';') {
            let (k, v) = pair.trim().split_once('=')?;
            if k.trim() == key {
                return Some(v.trim().to_string());
            }
        }
        None
    }

    /// 官方 `ExtractXPaddingFromRequest` 的返回值与 placement 文案（用于 `invalid padding (...)`）。
    pub fn extract_padding(
        &self,
        headers: &std::collections::HashMap<String, String>,
        target: &str,
    ) -> (String, String) {
        let qget = |q: &str, k: &str| -> Option<String> {
            q.split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(kk, _)| *kk == k)
                .map(|(_, v)| v.to_string())
        };
        fn key_of(q: &str) -> &str {
            q.split('?').nth(1).unwrap_or("")
        }
        if !self.x_padding_obfs {
            // 非 obfs：Referer 优先，其次 query。
            if let Some(referer) = headers.get("referer").filter(|r| !r.is_empty()) {
                let v = qget(key_of(referer), "x_padding").unwrap_or_default();
                return (v, "queryInHeader=Referer, key=x_padding".to_string());
            }
            let v = qget(target.split('?').nth(1).unwrap_or(""), "x_padding").unwrap_or_default();
            return (v, "query, key=x_padding".to_string());
        }
        let key = if self.x_padding_key.is_empty() {
            "x_padding".to_string()
        } else {
            self.x_padding_key.clone()
        };
        let header = if self.x_padding_header.is_empty() {
            "X-Padding".to_string()
        } else {
            self.x_padding_header.clone()
        };
        // 取值优先级：cookie → header → query。
        if let Some(cv) = Self::cookie_get(headers, &key) {
            if !cv.is_empty() {
                return (cv, format!("cookie, key={key}"));
            }
        }
        if let Some(hv) = headers
            .get(&header.to_ascii_lowercase())
            .filter(|v| !v.is_empty())
        {
            if self.x_padding_placement == PLACEMENT_HEADER {
                return (hv.clone(), format!("header={header}"));
            }
            let v = qget(key_of(hv), &key).unwrap_or_default();
            return (v, format!("queryInHeader={header}, key={key}"));
        }
        let v = qget(target.split('?').nth(1).unwrap_or(""), &key).unwrap_or_default();
        if !v.is_empty() {
            return (v, format!("query, key={key}"));
        }
        (String::new(), String::new())
    }

    /// 对应 `ExtractMetaFromRequest` 加 `ExtractXPaddingFromRequest` 的服务端侧。
    /// 返回 `(session, seq, padding)`；padding 非法时返回 `None`。
    /// 从 query / referer / cookie / header 里按 `xPadding*` 配置取 padding 值。
    fn padding_from(&self, headers: &HashMap<String, String>, target: &str) -> Option<String> {
        let (_, query) = match target.split_once('?') {
            Some((_, q)) => ("", q),
            None => ("", ""),
        };
        let qget = |k: &str| -> Option<String> {
            query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(kk, _)| *kk == k)
                .map(|(_, v)| v.to_string())
        };
        if !self.x_padding_obfs {
            return match headers.get("referer").filter(|r| !r.is_empty()) {
                Some(referer) => referer.split_once('?').and_then(|(_, q)| {
                    q.split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(kk, _)| *kk == "x_padding")
                        .map(|(_, v)| v.to_string())
                }),
                None => qget("x_padding"),
            };
        }
        let (_, key) = self.padding_placement_key();
        let header = if self.x_padding_header.is_empty() {
            "X-Padding".to_string()
        } else {
            self.x_padding_header.clone()
        };
        Self::cookie_get(headers, &key)
            .or_else(|| {
                let hv = headers.get(&header.to_ascii_lowercase())?;
                if self.x_padding_placement == PLACEMENT_HEADER {
                    Some(hv.clone())
                } else {
                    hv.split_once('?').and_then(|(_, q)| {
                        q.split('&')
                            .filter_map(|kv| kv.split_once('='))
                            .find(|(kk, _)| *kk == key)
                            .map(|(_, v)| v.to_string())
                    })
                }
            })
            .or_else(|| qget(&key))
    }

    /// 官方 `invalid padding (<placement>, key=<key>) length=<n>` 里的两个名字。
    fn padding_placement_key(&self) -> (String, String) {
        let key = if self.x_padding_key.is_empty() {
            "x_padding".to_string()
        } else {
            self.x_padding_key.clone()
        };
        let placement = if self.x_padding_obfs && !self.x_padding_placement.is_empty() {
            self.x_padding_placement.clone()
        } else {
            "query".to_string()
        };
        (placement, key)
    }

    /// path 已通过、`extract_meta` 仍返回 None 时，失败只可能是 x_padding
    /// （官方 `transport/internet/splithttp: invalid padding (query, key=x_padding) length:0`）。
    pub fn padding_error_line(&self, headers: &HashMap<String, String>, target: &str) -> String {
        let (placement, key) = self.padding_placement_key();
        let len = self
            .padding_from(headers, target)
            .map(|v| v.len())
            .unwrap_or(0);
        format!("invalid padding ({placement}, key={key}) length:{len}")
    }

    pub fn extract_meta(
        &self,
        headers: &HashMap<String, String>,
        target: &str,
    ) -> Option<(String, Option<String>, String)> {
        let (path_only, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };
        let qget = |k: &str| -> Option<String> {
            query
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .find(|(kk, _)| *kk == k)
                .map(|(_, v)| v.to_string())
        };
        let cget = |k: &str| Self::cookie_get(headers, k);
        let padding = self.padding_from(headers, target)?;
        if !self.padding_valid(&padding) {
            return None;
        }

        let base = self.normalized_path();
        let mut segs = path_only
            .strip_prefix(base.as_str())
            .unwrap_or("")
            .split('/')
            .filter(|s| !s.is_empty());
        let session = match self.session_placement().as_str() {
            PLACEMENT_PATH => segs.next()?.to_string(),
            PLACEMENT_QUERY => qget(&self.session_key())?,
            PLACEMENT_HEADER => headers
                .get(&self.session_key().to_ascii_lowercase())?
                .clone(),
            PLACEMENT_COOKIE => cget(&self.session_key())?,
            _ => return None,
        };
        let seq = match self.seq_placement().as_str() {
            PLACEMENT_PATH => segs.next().map(|v| v.to_string()),
            PLACEMENT_QUERY => qget(&self.seq_key()),
            PLACEMENT_HEADER => headers.get(&self.seq_key().to_ascii_lowercase()).cloned(),
            PLACEMENT_COOKIE => cget(&self.seq_key()),
            _ => None,
        };
        Some((session, seq, padding))
    }
}

fn rand_u64() -> u64 {
    use rand::RngCore;
    rand::rngs::OsRng.next_u64()
}

pub fn random_session() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let mut s = String::with_capacity(36);
    for (i, x) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push_str(&format!("{:02x}", x));
    }
    s
}

async fn write_chunk<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    w.write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    w.write_all(data).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

async fn finish_body<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    w.write_all(b"0\r\n\r\n").await?;
    w.flush().await
}

async fn read_line<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let mut line = Vec::new();
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).await?;
        if b[0] == b'\n' {
            break;
        }
        if b[0] != b'\r' {
            line.push(b[0]);
        }
        if line.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xhttp: header line too long",
            ));
        }
    }
    String::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "xhttp: bad utf8"))
}

/// 读取分块体中的一块。遇到结束的零长度块时返回 `None`。
async fn read_chunk<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let line = read_line(r).await?;
    let size_str = line.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_str, 16).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("xhttp: bad chunk size {size_str:?}"),
        )
    })?;
    if size == 0 {
        let _ = read_line(r).await;
        return Ok(None);
    }
    let mut buf = vec![0u8; size];
    r.read_exact(&mut buf).await?;
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    Ok(Some(buf))
}

/// 单个 xhttp 请求上的双工：`tx` 写入请求体，`rx` 读取响应体。
pub struct XhttpStream {
    tx: Option<UnboundedSender<Vec<u8>>>,
    rx: UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    /// 服务端侧：流存活期间保持写任务不退出。
    _guard: Option<tokio::task::JoinHandle<()>>,
    /// 客户端 xmux：把这条隧道计入共享的 h2 会话活跃数。
    pool_slot: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    /// 客户端 `scMaxBufferedPosts`：每个可能排在套接字前面的
    /// 上行块占一个槽位。`poll_write` 先占槽，写任务在块真正
    /// 上线后归还。
    flow: Option<std::sync::Arc<BufferedPosts>>,
}

/// `scMaxBufferedPosts` 的槽位；用普通计数器而不是信号量，
/// 是为了让 `poll_write` 能同步占位，占满时挂起任务。
#[derive(Debug)]
pub struct BufferedPosts {
    cap: usize,
    queued: std::sync::atomic::AtomicUsize,
    waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl BufferedPosts {
    pub fn new(cap: usize) -> std::sync::Arc<Self> {
        std::sync::Arc::new(BufferedPosts {
            cap: cap.max(1),
            queued: std::sync::atomic::AtomicUsize::new(0),
            waker: std::sync::Mutex::new(None),
        })
    }

    /// 不阻塞地占用一个槽位；返回 false 表示缓冲区已满。
    fn try_acquire(&self) -> bool {
        use std::sync::atomic::Ordering::{AcqRel, Relaxed};
        loop {
            let cur = self.queued.load(Relaxed);
            if cur >= self.cap {
                return false;
            }
            if self
                .queued
                .compare_exchange(cur, cur + 1, AcqRel, Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// 块送达套接字后归还槽位。
    fn release(&self) {
        use std::sync::atomic::Ordering::AcqRel;
        self.queued.fetch_sub(1, AcqRel);
        if let Some(w) = self.waker.lock_ok().take() {
            w.wake();
        }
    }

    fn park(&self, cx: &mut Context<'_>) {
        *self.waker.lock_ok() = Some(cx.waker().clone());
    }
}

/// 上行带 `scMaxBufferedPosts` 背压的流（`packet-up` 的两条路径共用同一套槽位）：
/// `poll_write` 先占槽，写任务把块真正送出去后再归还；槽位占满时调用方被挂起，
/// 不会在内存里无界堆积。
fn uplink_stream(
    up_tx: UnboundedSender<Vec<u8>>,
    down_rx: UnboundedReceiver<Vec<u8>>,
    flow: std::sync::Arc<BufferedPosts>,
) -> XhttpStream {
    XhttpStream {
        tx: Some(up_tx),
        rx: down_rx,
        pending: None,
        _guard: None,
        pool_slot: None,
        flow: Some(flow),
    }
}

impl XhttpStream {
    pub(crate) fn from_parts(
        tx: Option<UnboundedSender<Vec<u8>>>,
        rx: UnboundedReceiver<Vec<u8>>,
        guard: Option<tokio::task::JoinHandle<()>>,
    ) -> Self {
        XhttpStream {
            tx,
            rx,
            pending: None,
            _guard: guard,
            pool_slot: None,
            flow: None,
        }
    }

    /// 把这条隧道记到一个共享的 xmux 连接槽位上。
    pub fn with_pool_slot(mut self, slot: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Self {
        self.pool_slot = Some(slot);
        self
    }
}

impl Drop for XhttpStream {
    fn drop(&mut self) {
        self.tx = None;
        if let Some(slot) = self.pool_slot.take() {
            slot.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl AsyncRead for XhttpStream {
    // poll_read 的循环体当前每个分支都直接 return，clippy 判定「不会循环」；
    // 保留 loop 形态与官方 Read 实现一致，后续补分支时才是真正的循环。
    #[allow(clippy::never_loop)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(p) = self.pending.take() {
                let take = p.len().min(buf.remaining());
                buf.put_slice(&p[..take]);
                if take < p.len() {
                    self.pending = Some(p[take..].to_vec());
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.pending = Some(chunk[take..].to_vec());
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let my = self;
        // `scMaxBufferedPosts`：块进入队列前先施加背压。
        if let Some(flow) = my.flow.clone() {
            if !flow.try_acquire() {
                flow.park(cx);
                // 挂起后重新检查，避免中间释放的槽位丢失。
                if !flow.try_acquire() {
                    return Poll::Pending;
                }
            }
        }
        match my.tx.as_ref() {
            Some(tx) => match tx.send(buf.to_vec()) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(_) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "xhttp: uplink closed",
                ))),
            },
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xhttp: closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

fn rand_u32() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
}

fn h1_head(cfg: &XhttpConfig, method: &str, t: &HttpTarget, extra: &[(&str, &str)]) -> String {
    let host = cfg.host.clone().unwrap_or_else(|| "localhost".to_string());
    let mut head = format!("{method} {}", t.path);
    if !t.query.is_empty() {
        head.push('?');
        head.push_str(&t.query_string());
    }
    head.push_str(" HTTP/1.1\r\n");
    // 官方 `splithttp.Config.GetRequestHeader`：先铺配置里的头，再 `TryDefaultHeadersWith("fetch")`。
    // 顺序照 Go `Request.Write`：Host、User-Agent、Transfer-Encoding 在前，其余按字典序，
    // `Accept-Encoding` / `Connection` 收尾。UA 不再是写死的版本号，而是运行时指纹。
    let mut sorted: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (k, v) in &cfg.extra_headers {
        sorted.insert(crate::ws::canonical_header_key(k), v.clone());
    }
    crate::util::browser::try_default_headers_with(&mut sorted, "fetch");
    // `golang` 变体是「删掉 UA 交给 net/http 发默认值」，等于 `Go-http-client/1.1`；
    // 显式写空串在 Go 里则是整行不发。
    let ua = match sorted.remove("User-Agent") {
        None => Some("Go-http-client/1.1".to_string()),
        Some(v) if v.is_empty() => None,
        Some(v) => Some(v),
    };
    head.push_str(&format!("Host: {host}\r\n"));
    if let Some(ua) = &ua {
        head.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    let mut transfer: Option<String> = None;
    sorted
        .entry("Priority".into())
        .or_insert_with(|| "u=1, i".into());
    let pad = 100 + (rand_u32() % 901) as usize;
    let referer_path = format!(
        "{}{}",
        t.path,
        if t.query.is_empty() {
            String::new()
        } else {
            format!("?{}", t.query_string())
        }
    );
    sorted.insert(
        "Referer".into(),
        format!("http://{host}{referer_path}?x_padding={}", "X".repeat(pad)),
    );
    // 配置头已在上方铺过并参与了指纹展开，这里不再重复插入（否则会覆盖展开结果）。
    for (k, v) in extra {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            transfer = Some((*v).to_string());
            continue;
        }
        sorted.insert((*k).to_string(), (*v).to_string());
    }
    for (k, v) in &t.headers {
        // Referer 统一由上面的 `x_padding` 模板产出（官方只用 http:// 一种写法）。
        if k.eq_ignore_ascii_case("referer") {
            continue;
        }
        sorted.insert(k.clone(), v.clone());
    }
    if let Some(cookie) = t.cookie_header() {
        sorted.insert("Cookie".into(), cookie);
    }
    if let Some(v) = transfer {
        head.push_str(&format!("Transfer-Encoding: {v}\r\n"));
    }
    for (k, v) in sorted {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Accept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!(
            "XDBG head {method}: {}",
            head.lines().collect::<Vec<_>>().join(" | ")
        );
    }
    head
}

/// 把 `cookie` 头拆成浏览器拨号器要的 `(name, value)` 列表：
/// 浏览器里 `Set-Cookie`/`Cookie` 头是禁止设置的，官方改用 `document.cookie`。
fn split_cookie_header(
    headers: Vec<(String, String)>,
) -> (Vec<(String, String)>, Vec<(String, String)>) {
    let mut hs = Vec::with_capacity(headers.len());
    let mut cookies = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=') {
                    cookies.push((name.trim().to_string(), value.trim().to_string()));
                }
            }
            continue;
        }
        hs.push((k, v));
    }
    (hs, cookies)
}

/// 浏览器拨号器版的 `packet-up`，对应官方 `BrowserDialerClient`：
/// 下行是一条 GET（`FillStreamRequest`，body 为 nil），上行每片是一次非流式请求
/// （`FillPacketRequest` → `DialPacket`，浏览器回 `ok` 才算送出一片）。
///
/// 官方在 `OpenStream` 里对带 body 的请求直接报
/// `bidirectional streaming for browser dialer not implemented yet`，
/// 所以 `stream-one` / `stream-up` 在浏览器模式下没有可用路径。
/// 官方 `dialer.go:302-320` 的浏览器 URI：scheme 由是否有 TLS 决定
/// （浏览器模式下 REALITY 已被排除，所以只有 `https` / `http` 两种），
/// host 取 `xhttpSettings.host` → 目标地址，非默认端口才带端口。
fn browser_uri(cfg: &XhttpConfig, t: &HttpTarget, server: &str, secure: bool) -> String {
    let (target_host, port) = match server.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => (server, ""),
    };
    let mut host = match cfg.host.as_deref() {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => target_host.to_string(),
    };
    let scheme = if secure { "https" } else { "http" };
    let default_port = (scheme == "http" && port == "80") || (scheme == "https" && port == "443");
    if !default_port && !port.is_empty() {
        host.push(':');
        host.push_str(port);
    }
    let mut u = format!("{scheme}://{host}{}", t.path);
    if !t.query.is_empty() {
        u.push('?');
        u.push_str(&t.query_string());
    }
    u
}

pub async fn connect_browser_packet_up(
    cfg: &XhttpConfig,
    session: &str,
    server: &str,
    secure: bool,
) -> io::Result<XhttpStream> {
    let down_target = cfg.build_target(Some(session), None);
    let down_uri = browser_uri(cfg, &down_target, server, secure);
    let mut down_headers = cfg.extra_headers.clone();
    down_headers.extend(down_target.headers.clone());
    if let Some(c) = down_target.cookie_header() {
        down_headers.push(("cookie".to_string(), c));
    }
    let (down_headers, down_cookies) = split_cookie_header(down_headers);
    let down = crate::transport::browser_dialer::dial_get(&down_uri, &down_headers, &down_cookies)
        .await
        .map_err(|e| io::Error::other(format!("browser dialer: {e}")))?;

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let mut rd = down;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if down_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    // 与 TCP 的 `packet-up` 一致：排队中的上行块占槽位，浏览器一侧慢
    // （或标签页被关掉）时调用方会被挂起，而不是把整个隧道的上行数据
    // 都堆在内存里。
    let flow = BufferedPosts::new(cfg.buffered_posts());
    let flow_w = flow.clone();
    let cfgc = cfg.clone();
    let session = session.to_string();
    let server = server.to_string();
    tokio::spawn(async move {
        let mut seq = 0u64;
        while let Some(chunk) = up_rx.recv().await {
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("XDBG browser packet {} bytes seq={}", chunk.len(), seq);
            }
            let seq_str = seq.to_string();
            seq += 1;
            // `uplinkDataPlacement` 为 body（缺省）时载荷走 body，
            // 否则由 `build_packet_target` 编进头 / cookie。
            let in_body = cfgc.uplink_placement() == PLACEMENT_BODY;
            let target = cfgc.build_packet_target(Some(&session), Some(&seq_str), &chunk);
            let uri = browser_uri(&cfgc, &target, &server, secure);
            let mut headers = cfgc.extra_headers.clone();
            headers.extend(target.headers.clone());
            if let Some(c) = target.cookie_header() {
                headers.push(("cookie".to_string(), c));
            }
            let (method, headers) = (cfgc.uplink_method(), headers);
            let (headers, cookies) = split_cookie_header(headers);
            let body: &[u8] = if in_body { &chunk } else { &[] };
            let r = crate::transport::browser_dialer::dial_packet(
                &method, &uri, &headers, &cookies, body,
            )
            .await;
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!(
                    "XDBG browser packet result {:?}",
                    r.as_ref().err().map(|e| e.to_string())
                );
            }
            // 不论成功失败都要还槽：失败会跳出循环，但已占的槽位仍要清掉，
            // 否则同一流上残留的许可会永久少一个。
            flow_w.release();
            if r.is_err() {
                break;
            }
        }
    });

    Ok(uplink_stream(up_tx, down_rx, flow))
}

pub async fn connect<S>(stream: S, cfg: &XhttpConfig, session: &str) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let meta_session = if cfg.stream_one() {
        None
    } else {
        Some(session)
    };
    let t = cfg.build_target(meta_session, None);
    let mut extra: Vec<(&str, &str)> = Vec::new();
    if cfg.grpc_content_type() {
        extra.push(("Content-Type", "application/grpc"));
    }
    extra.push(("Transfer-Encoding", "chunked"));
    let head = h1_head(cfg, "POST", &t, &extra);
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    if dbg {
        eprintln!("XDBG sending head: {}", head.lines().next().unwrap_or(""));
    }
    wr.write_all(head.as_bytes()).await?;
    wr.flush().await?;
    if dbg {
        eprintln!("XDBG head written");
    }

    // 服务端只有在请求体开始流动后才刷出 200（以及下行数据），
    // 所以必须先启动请求体写入任务，再去等
    // 响应头。
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("XDBG up chunk {}", chunk.len());
            }
            if write_chunk(&mut wr, &chunk).await.is_err() {
                break;
            }
        }
        let _ = finish_body(&mut wr).await;
    });

    // 响应头同样要等上行数据开始流动才到达（服务端把 200 和
    // 首批下行字节一起刷出），因此在读任务里惰性解析，
    // 而不是在这里阻塞等待。
    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let status = match read_line(&mut rd).await {
            Ok(s) => s,
            Err(e) => {
                if dbg {
                    eprintln!("XDBG status error: {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("XDBG status: {status}");
        }
        let code: u16 = match status
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
        {
            Some(c) => c,
            None => return,
        };
        loop {
            match read_line(&mut rd).await {
                Ok(l) if l.is_empty() => break,
                Ok(_) => {}
                Err(_) => return,
            }
        }
        if code != 200 {
            if dbg {
                eprintln!("XDBG unexpected status {code}");
            }
            return;
        }
        loop {
            match read_chunk(&mut rd).await {
                Ok(Some(data)) => {
                    if down_tx.send(data).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    if dbg {
                        eprintln!("XDBG down error: {e}");
                    }
                    break;
                }
            }
        }
    });

    Ok(XhttpStream {
        tx: Some(up_tx),
        rx: down_rx,
        pending: None,
        _guard: None,
        pool_slot: None,
        flow: None,
    })
}

pub async fn accept<S>(stream: S) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_cfg(stream, &XhttpConfig::default()).await
}

/// 官方 `transport/internet/splithttp.Config.normalizePath`：空串按 `/`，
/// 不以 `/` 开头补头，不以 `/` 结尾补尾。
pub fn normalize_path(p: &str) -> String {
    if p.is_empty() {
        return "/".to_string();
    }
    let mut s = String::with_capacity(p.len() + 2);
    if !p.starts_with('/') {
        s.push('/');
    }
    s.push_str(p);
    if !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// 官方 `Config.WriteResponseHeader` + `ApplyXPaddingToResponse` 的响应头集合：
/// - `Access-Control-Allow-Origin`：请求带 `Origin` 时回显，否则 `*`；
/// - 任一 placement 用 cookie 时额外 `Access-Control-Allow-Credentials: true`；
/// - OPTIONS 预检补 `Access-Control-Allow-Methods` / `Access-Control-Allow-Headers`；
/// - padding：header 放置时 `X-Padding: <padding>`，cookie 放置时 `Set-Cookie`。
impl XhttpConfig {
    pub fn response_headers(
        &self,
        headers: &HashMap<String, String>,
        method: &str,
    ) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        match headers.get("origin").filter(|v| !v.is_empty()) {
            Some(origin) => out.push(("Access-Control-Allow-Origin".into(), origin.clone())),
            None => out.push(("Access-Control-Allow-Origin".into(), "*".into())),
        }
        let cookie_placed = [
            self.session_placement.as_str(),
            self.seq_placement.as_str(),
            self.x_padding_placement.as_str(),
            self.uplink_placement(),
        ]
        .contains(&PLACEMENT_COOKIE);
        if cookie_placed {
            out.push(("Access-Control-Allow-Credentials".into(), "true".into()));
        }
        if method == "OPTIONS" {
            let m = headers
                .get("access-control-request-method")
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| "*".into());
            out.push(("Access-Control-Allow-Methods".into(), m));
            let h = headers
                .get("access-control-request-headers")
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| "*".into());
            out.push(("Access-Control-Allow-Headers".into(), h));
        }
        let (placement, key, header) = self.obfs_placement();
        let value = self.padding_value();
        if self.x_padding_obfs && placement == PLACEMENT_COOKIE {
            out.push(("Set-Cookie".into(), format!("{key}={value}; Path=/")));
        } else {
            let name = if self.x_padding_obfs && placement == "queryinheader" {
                "Referer".to_string()
            } else {
                header
            };
            out.push((name, value));
        }
        out
    }
}

fn head_block(status: &str, headers: &[(String, String)], tail: &str) -> String {
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(tail);
    head.push_str("\r\n");
    head
}

/// `stream-one` 的服务端侧：读一个分块 POST，双向流式转发。
/// `cfg` 提供 `serverMaxHeaderBytes` 和 `scStreamUpServerSecs`。
pub async fn accept_cfg<S>(stream: S, cfg: &XhttpConfig) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_cfg_with_xff(
        stream,
        cfg,
        &[],
        std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
    )
    .await
    .map(|(s, _)| s)
}

/// 官方 `common/protocol/http/headers.go::ApplyTrustedXForwardedFor` 的日志口径：
/// 告警文案：`received "X-Forwarded-For" from <peer> but "sockopt.trustedXForwardedFor" is not configured; ...`
/// 与 Error `ignored potentially forged "X-Forwarded-For" from <peer>: <value>`，
/// 都挂在 `context.Background()` 上（无 `[id]`），包名前缀是 `common/protocol/http`。
pub(crate) fn apply_xff_lines(
    value: Option<&str>,
    trusted_hit: bool,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> std::net::SocketAddr {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return remote;
    };
    if trusted_hit {
        let first = match value.find(',') {
            Some(idx) => &value[..idx],
            None => value,
        };
        return match first.parse::<std::net::IpAddr>() {
            Ok(ip) => std::net::SocketAddr::new(ip, 0),
            Err(_) => remote,
        };
    }
    if trusted.is_empty() {
        crate::log_line(
            crate::LogLevel::Warning,
            &format!(
                "common/protocol/http: received \"X-Forwarded-For\" from {remote} but \"sockopt.trustedXForwardedFor\" is not configured; ignoring it and using the real remote address"
            ),
        );
    } else {
        crate::log_line(
            crate::LogLevel::Error,
            &format!("common/protocol/http: ignored potentially forged \"X-Forwarded-For\" from {remote}: {value}"),
        );
    }
    remote
}

/// `accept_cfg` + `sockopt.trustedXForwardedFor`（官方 splithttp/hub.go 同口径：
/// 只有配置的信任头出现时才采信 `X-Forwarded-For` 的首段 IP，端口 0）。
pub async fn accept_cfg_with_xff<S>(
    stream: S,
    cfg: &XhttpConfig,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> io::Result<(XhttpStream, std::net::SocketAddr)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let budget = cfg.header_budget();
    let mut xff_value: Option<String> = None;
    let mut trusted_hit = false;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let request_line = read_line(&mut rd).await?;
    let mut used = request_line.len() + 2;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    // 官方 `transport/internet/splithttp` 先校验 path（`normalizePath` 会给配置补尾部 `/`），
    // 再管其余语义；之前 rxray 没有这一步，`GET /bad` 会一路走到 method 检查报错。
    {
        let got = target.split('?').next().unwrap_or("");
        let want = normalize_path(&cfg.path);
        // 官方是前缀匹配：真正的 target 是 `{path}{sessionId}`（stream-one 把 session 拼在 path 后），
        // 所以只要求以归一化后的 path 开头；`/xh` 不以 `/xh/` 开头，因此仍然算 bad path。
        if !got.starts_with(&want) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to validate path, request:{got}, config:{want}"),
            ));
        }
    }
    let mut chunked = false;
    let mut headers: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    loop {
        let line = read_line(&mut rd).await?;
        used += line.len() + 2;
        if used > budget {
            let _ = wr
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("xhttp: headers exceed serverMaxHeaderBytes ({budget})"),
            ));
        }
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            if name.eq_ignore_ascii_case("X-Forwarded-For") {
                xff_value = Some(v.trim().to_string());
            }
            if trusted.iter().any(|t| name.eq_ignore_ascii_case(t)) {
                trusted_hit = true;
            }
            headers.insert(name.to_ascii_lowercase(), v.trim().to_string());
        }
    }
    // 官方顺序：`WriteResponseHeader` + `ApplyXPaddingToResponse` 先把 CORS / X-Padding 放进
    // 响应头，再判 CORS 预检（`OPTIONS` + `Access-Control-Request-Method`），最后才校验 padding。
    let resp_extra = cfg.response_headers(&headers, method);
    let preflight = method == "OPTIONS"
        && headers
            .get("access-control-request-method")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
    if preflight {
        wr.write_all(head_block("200 OK", &resp_extra, "").as_bytes())
            .await?;
        wr.flush().await?;
        return Err(io::Error::other("xhttp: cors preflight handled"));
    }
    // 官方 `hub.go` 在 path 校验之后、meta 提取之前校验 `x_padding`，失败是
    // `invalid padding (<placement>) length:<n>` 加 400。
    {
        let (value, placement) = cfg.extract_padding(&headers, target);
        if !cfg.padding_valid(&value) {
            let _ = wr
                .write_all(
                    head_block("400 Bad Request", &resp_extra, "Content-Length: 0\r\n\r\n")
                        .as_bytes(),
                )
                .await;
            let _ = wr.flush().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid padding ({placement}) length:{}", value.len()),
            ));
        }
    }
    // 官方 `hub.go:182`：padding 校验通过后立刻算 `ApplyTrustedXForwardedFor`（含两条
    // Warning/Error 日志），之后才按 method 分流。所以 rxray 即使后面不支持这个方向，
    // 这两行也必须先按官方口径出现。
    let peer = apply_xff_lines(xff_value.as_deref(), trusted_hit, trusted, remote);
    // 官方 `hub.go` 的 method 分流：`POST` 走上行；其余方法在 `sessionId == ""`（stream-one /
    // stream-down）时**全部**进下载方向开流（实测 PUT/OPTIONS 也回 200 + SSE 并长挂），
    // 不会出现 `xhttp: unexpected method`。
    let is_down = method != "POST";
    if !is_down && !chunked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "xhttp: request body must be chunked",
        ));
    }
    let content_length: Option<usize> = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("XDBG server stream {target}");
    }

    // 官方 GET 下载方向：`X-Accel-Buffering: no` + `Cache-Control: no-store` +
    // `Content-Type: text/event-stream`（`noSSEHeader` 时整条不发），再 200 + Flush。
    if is_down {
        // `noSSEHeader` 在官方是「整条 Content-Type 都不发」，不是换成 octet-stream。
        let ct = if cfg.no_sse_header {
            ""
        } else {
            "Content-Type: text/event-stream\r\n"
        };
        wr.write_all(
            head_block(
                "200 OK",
                &resp_extra,
                &format!("{ct}Cache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n"),
            )
            .as_bytes(),
        )
        .await?;
        wr.flush().await?;
    } else {
        wr.write_all(
            head_block(
                "200 OK",
                &resp_extra,
                "Content-Type: application/octet-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n",
            )
            .as_bytes(),
        )
        .await?;
        wr.flush().await?;
    }

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    // `scStreamUpServerSecs`：上行空闲超过该时长就断开。
    let idle = cfg.stream_up_idle();
    let has_body = chunked || content_length.unwrap_or(0) > 0;
    let reader = tokio::spawn(async move {
        if is_down && !has_body {
            // GET 通常没有请求体：官方 `request.Body` 立即 EOF，上行就此结束。
            return;
        }
        if is_down {
            if let Some(len) = content_length.filter(|_| !chunked) {
                let mut buf = vec![0u8; len];
                if tokio::time::timeout(idle, rd.read_exact(&mut buf))
                    .await
                    .is_ok()
                {
                    let _ = down_tx.send(buf);
                }
                return;
            }
        }
        loop {
            let next = match tokio::time::timeout(idle, read_chunk(&mut rd)).await {
                Ok(v) => v,
                Err(_) => break,
            };
            match next {
                Ok(Some(data)) => {
                    if down_tx.send(data).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("XDBG up chunk {}", chunk.len());
            }
            if write_chunk(&mut wr, &chunk).await.is_err() {
                break;
            }
        }
        let _ = finish_body(&mut wr).await;
        let _ = reader.await;
    });

    // 官方 `ApplyTrustedXForwardedFor` 的同一套判定与文案。
    Ok((
        XhttpStream {
            tx: Some(up_tx),
            rx: down_rx,
            pending: None,
            _guard: Some(writer),
            pool_slot: None,
            flow: None,
        },
        peer,
    ))
}

async fn spawn_get_reader<R>(
    mut rd: R,
    down_tx: UnboundedSender<Vec<u8>>,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    tokio::spawn(async move {
        let status = match read_line(&mut rd).await {
            Ok(s) => s,
            Err(e) => {
                if dbg {
                    eprintln!("XDBG get status error: {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("XDBG get status: {status}");
        }
        loop {
            match read_line(&mut rd).await {
                Ok(l) if l.is_empty() => break,
                Ok(_) => {}
                Err(_) => return,
            }
        }
        loop {
            match read_chunk(&mut rd).await {
                Ok(Some(data)) => {
                    if down_tx.send(data).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    })
}

/// `packet-up`：上行是每块一个 POST（每次新建连接），
/// 下行是一条长连接的 GET。
///
/// 无 TLS/REALITY 时每片上行的连接就是裸 TCP（`connect_packet_up`）；带了安全层
/// 就必须走 `connect_packet_up_with`，让调用方提供「重新握手同一份安全层」的拨号器
/// ——官方 `splithttp` 的每个 POST 都是独立 `httpClient`，本实现保持一致。
pub async fn connect_packet_up<S>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
    server: &str,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server = server.to_string();
    let dial = move || -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<tokio::net::TcpStream>> + Send>> {
        let server = server.clone();
        Box::pin(async move {
            let tcp = tokio::net::TcpStream::connect(server).await?;
            tcp.set_nodelay(true).ok();
            Ok(tcp)
        })
    };
    connect_packet_up_with(stream, cfg, session, dial).await
}

/// `packet-up` 的通用形态：上行每片的连接由 `dial` 提供（可以带 TLS/REALITY）。
pub async fn connect_packet_up_with<S, D, F>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
    dial: F,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<D>> + Send>>
        + Send
        + 'static,
{
    // 下载方向（GET 长连接）走 `downloadSettings`，上行 packet POST 仍用主配置。
    let dl = cfg.download.as_deref().unwrap_or(cfg);
    let t = dl.build_target(Some(session), None);
    let (rd, mut wr) = tokio::io::split(stream);
    let head = h1_head(dl, "GET", &t, &[]);
    wr.write_all(head.as_bytes()).await?;
    wr.flush().await?;

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let reader = spawn_get_reader(rd, down_tx).await;

    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    let cfg_for_task = cfg.clone();
    let session_for_task = session.to_string();
    // `scMaxBufferedPosts` 在这里同样生效：每个排队的块占一个槽位。
    let flow = BufferedPosts::new(cfg.buffered_posts());
    let flow_w = flow.clone();
    tokio::spawn(async move {
        let mut seq = 0u64;
        let max = cfg_for_task.max_post_bytes();
        let interval = cfg_for_task.min_interval_ms();
        while let Some(chunk) = up_rx.recv().await {
            for piece in chunk.chunks(max) {
                let conn = match dial().await {
                    Ok(c) => c,
                    Err(_) => return,
                };
                if post_packet(conn, &cfg_for_task, &session_for_task, seq, piece)
                    .await
                    .is_err()
                {
                    return;
                }
                seq += 1;
                if interval > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(interval)).await;
                }
            }
            flow_w.release();
        }
    });

    Ok(XhttpStream {
        tx: Some(up_tx),
        rx: down_rx,
        pending: None,
        _guard: Some(reader),
        pool_slot: None,
        flow: Some(flow),
    })
}

async fn post_packet<D>(
    mut tcp: D,
    cfg: &XhttpConfig,
    session: &str,
    seq: u64,
    body: &[u8],
) -> io::Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    let t = cfg.build_packet_target(Some(session), Some(&seq.to_string()), body);
    let method = cfg.uplink_method();
    let carries_body = matches!(cfg.uplink_placement(), PLACEMENT_BODY | PLACEMENT_AUTO);
    let head = if carries_body {
        h1_head(
            cfg,
            &method,
            &t,
            &[
                ("Content-Type", "application/octet-stream"),
                ("Content-Length", &body.len().to_string()),
            ],
        )
    } else {
        h1_head(cfg, &method, &t, &[("Content-Length", "0")])
    };
    tcp.write_all(head.as_bytes()).await?;
    if carries_body {
        tcp.write_all(body).await?;
    }
    tcp.flush().await?;
    let status = read_line(&mut tcp).await?;
    if !status.contains(" 200 ") {
        return Err(io::Error::other(format!("xhttp: packet status {status}")));
    }
    loop {
        match read_line(&mut tcp).await {
            Ok(l) if l.is_empty() => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(())
}

/// `stream-up`：上行是一个分块体的 POST，下行是一个 GET，
/// 两者都靠路径里的会话 id 关联。
pub async fn connect_stream_up<S, D>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
    server: &str,
    down: Option<D>,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let t = cfg.build_target(Some(session), None);
    let (_rd, mut wr) = tokio::io::split(stream);
    let head = h1_head(
        cfg,
        "POST",
        &t,
        &[
            ("Content-Type", "application/octet-stream"),
            ("Transfer-Encoding", "chunked"),
        ],
    );
    wr.write_all(head.as_bytes()).await?;
    wr.flush().await?;

    // 响应头要等第一个 body 块到达后才刷出。
    // `scMaxBufferedPosts` 限制了调用方与套接字之间
    // 可以堆积的块数：每接收一块消耗一个许可，
    // 每写出一块归还一个。
    let flow = BufferedPosts::new(cfg.buffered_posts());
    let flow_w = flow.clone();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if write_chunk(&mut wr, &chunk).await.is_err() {
                return;
            }
            flow_w.release();
        }
        let _ = finish_body(&mut wr).await;
    });

    // Downlink goes on a second connection. 官方 `downloadSettings` 存在时，下载方向
    // 的 path/host/`xPadding*` 取下载配置（`streamSettings.DownloadSettings`），
    // 上行 POST 仍用主配置；地址仍是同一个 outbound 的 server。
    let dl = cfg.download.as_deref().unwrap_or(cfg);
    let get_head = h1_head(dl, "GET", &dl.build_target(Some(session), None), &[]);
    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    // 下行连接：调用方给了「同配置安全层」的现成流（TLS/REALITY 下的 stream-up 必须
    // 重新握手一条，不能像明文那样直接裸 TCP 连 server），否则按裸 TCP 拨。
    let reader = match down {
        Some(mut d) => {
            d.write_all(get_head.as_bytes()).await?;
            d.flush().await?;
            spawn_get_reader(d, down_tx).await
        }
        None => {
            let down_peer = dl.peer.as_deref().unwrap_or(server);
            let mut down_stream = tokio::net::TcpStream::connect(down_peer).await?;
            down_stream.set_nodelay(true).ok();
            down_stream.write_all(get_head.as_bytes()).await?;
            down_stream.flush().await?;
            spawn_get_reader(down_stream, down_tx).await
        }
    };

    Ok(XhttpStream {
        tx: Some(up_tx),
        rx: down_rx,
        pending: None,
        _guard: Some(reader),
        pool_slot: None,
        flow: Some(flow),
    })
}

use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

/// packet-up 分片推送错误，对齐官方 `upload_queue.go` 的 Push 失败语义。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushError {
    /// 同一会话已有 stream-up 长连 reader（`h.reader already exists`）。
    ReaderExists,
    /// 会话已关闭（`packet queue closed`）。
    Closed,
    /// 重组堆超过 `scMaxBufferedPosts`（`packet queue is too large`）。
    QueueTooLarge,
}

/// 重组堆插入结果的纯逻辑错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReorderError {
    TooLarge,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SeqPacket {
    seq: u64,
    payload: Vec<u8>,
}

/// packet-up 序号重组核心（对齐官方 `upload_queue.go:63-143`）。
///
/// - `seq == next_seq`：立即按序投递并自增，随后排空堆中连续分片；
/// - `seq > next_seq`：乱序/缺口，入最小堆等待，堆长超 `max_packets` 报错；
/// - `seq < next_seq`：重复/旧分片，静默丢弃（官方 `upload_queue.go:84-119`）。
pub(crate) struct ReorderBuffer {
    next_seq: u64,
    heap: BinaryHeap<std::cmp::Reverse<SeqPacket>>,
    max_packets: usize,
}

impl ReorderBuffer {
    pub(crate) fn new(max_packets: usize) -> Self {
        ReorderBuffer {
            next_seq: 0,
            heap: BinaryHeap::new(),
            max_packets: max_packets.max(1),
        }
    }

    /// 插入一个分片，返回本次可按序交付的字节块（可能为空）。
    pub(crate) fn insert(
        &mut self,
        seq: u64,
        payload: Vec<u8>,
    ) -> Result<Vec<Vec<u8>>, ReorderError> {
        if seq < self.next_seq {
            // 重复 / 过期 seq：官方在 Read 循环里等价静默跳过。
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        if seq == self.next_seq {
            out.push(payload);
            self.next_seq += 1;
            self.drain(&mut out);
        } else {
            self.heap
                .push(std::cmp::Reverse(SeqPacket { seq, payload }));
            if self.heap.len() > self.max_packets {
                return Err(ReorderError::TooLarge);
            }
        }
        Ok(out)
    }

    fn drain(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some(top) = self.heap.peek() {
            if top.0.seq != self.next_seq {
                break;
            }
            let std::cmp::Reverse(packet) = self.heap.pop().expect("peeked");
            out.push(packet.payload);
            self.next_seq += 1;
        }
    }
}

/// 服务端 Host 校验，对齐官方 `internet.IsValidHTTPHost`（`internet.go:8-16`）：
/// 配置为空时放行；否则小写、去端口后精确相等。
pub(crate) fn validate_host(host_header: &str, cfg_host: &Option<String>) -> bool {
    let Some(cfg) = cfg_host.as_ref().filter(|h| !h.is_empty()) else {
        return true;
    };
    let request = host_header.to_ascii_lowercase();
    let config = cfg.to_ascii_lowercase();
    let request_host = if request.contains(':') {
        request.split(':').next().unwrap_or("")
    } else {
        request.as_str()
    };
    request_host == config
}

/// 服务端 mode 门禁，对齐官方 `hub.go:157-161,202-206,244-248`。
///
/// 返回 `Err((status, 官方文案))`；`Ok(())` 表示放行。
/// - 无 session 且模式非 stream-one/stream-up → 400 `stream-one mode is not allowed`；
/// - 上行无 seq（stream-up）且模式非 auto/stream-up → 400 `stream-up mode is not allowed`；
/// - 上行带 seq（packet-up）且模式非 auto/packet-up → 400 `packet-up mode is not allowed`。
pub(crate) fn validate_mode_gate(
    cfg: &XhttpConfig,
    session_id: &str,
    seq: Option<&str>,
    method: &str,
) -> Result<(), (u16, &'static str)> {
    let mode = cfg.mode.as_str();
    let mode_allows =
        |allowed: &[&str]| mode.is_empty() || mode == "auto" || allowed.contains(&mode);

    // hub.go:157：无 session 的 stream-one 形态，只允许 stream-one/stream-up/auto/空。
    if session_id.is_empty() && !mode_allows(&["stream-one", "stream-up"]) {
        return Err((400, "stream-one mode is not allowed"));
    }

    // hub.go:191-196：GET 带 seq 也算上行；其余非 GET（POST）默认上行。
    let is_uplink = if method == "GET" { seq.is_some() } else { true };

    if is_uplink && !session_id.is_empty() {
        if seq.is_none() {
            // hub.go:202-206：stream-up 长连 POST。
            if !mode_allows(&["stream-up"]) {
                return Err((400, "stream-up mode is not allowed"));
            }
        } else if !mode_allows(&["packet-up"]) {
            // hub.go:244-248：packet-up 分片 POST。
            return Err((400, "packet-up mode is not allowed"));
        }
    }
    Ok(())
}

/// stream-up POST 响应体保活填充的启动门，对齐官方 `hub.go:222-234`：
/// 带 legacy Referer 兼容标记，或 obfs padding 被接受（`XPaddingObfsMode && padding!=""`，
/// 见 hub.go:159），且 `scStreamUpServerSecs` 归一化后为正（rxray 默认 20-80s）。
pub(crate) fn stream_up_keepalive_enabled(
    cfg: &XhttpConfig,
    referer_present: bool,
    padding_valid: bool,
) -> bool {
    let obfs_accepted = cfg.x_padding_obfs && padding_valid;
    (referer_present || obfs_accepted) && cfg.stream_up_keepalive_interval().as_secs() > 0
}

/// 一个 xhttp 会话：packet-up 重组堆 + 有序输出有界通道，stream-up 长连 reader
/// 单 CAS，以及预连接 30s TTL / GET 打开后的生命周期。
pub(crate) struct XhttpSession {
    reorder: AsyncMutex<ReorderBuffer>,
    /// 有序上行输出（packet-up 重组后 / stream-up 原始块），容量 = scMaxBufferedPosts。
    bounded_tx: AsyncMutex<Option<tokio::sync::mpsc::Sender<Vec<u8>>>>,
    bounded_rx: AsyncMutex<Option<tokio::sync::mpsc::Receiver<Vec<u8>>>>,
    /// stream-up 长连 POST 的单 reader CAS（对齐 upload_queue.go:41-43）。
    stream_reader: AtomicBool,
    /// GET 下行打开后通知 TTL reaper 退出（对齐 `isFullyConnected`）。
    fully_connected: tokio::sync::Notify,
    down_opened: AtomicBool,
    closed: AtomicBool,
}

impl XhttpSession {
    fn new(max_packets: usize) -> Arc<Self> {
        let cap = max_packets.max(1);
        let (bounded_tx, bounded_rx) = tokio::sync::mpsc::channel(cap);
        Arc::new(XhttpSession {
            reorder: AsyncMutex::new(ReorderBuffer::new(cap)),
            bounded_tx: AsyncMutex::new(Some(bounded_tx)),
            bounded_rx: AsyncMutex::new(Some(bounded_rx)),
            stream_reader: AtomicBool::new(false),
            fully_connected: tokio::sync::Notify::new(),
            down_opened: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        })
    }

    async fn take_bounded_rx(&self) -> Option<tokio::sync::mpsc::Receiver<Vec<u8>>> {
        self.bounded_rx.lock().await.take()
    }

    /// 占用 stream-up 长连 reader；已有 reader 时返回 `false`（官方 409
    /// `h.reader already exists`，upload_queue.go:41-43）。
    fn acquire_stream_reader(&self) -> bool {
        self.stream_reader
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// 长连 POST 结束后释放 CAS，允许同会话后续重试。
    fn release_stream_reader(&self) {
        self.stream_reader.store(false, Ordering::SeqCst);
    }

    fn mark_connected(&self) {
        self.down_opened.store(true, Ordering::SeqCst);
        self.fully_connected.notify_one();
    }

    fn down_opened(&self) -> bool {
        self.down_opened.load(Ordering::SeqCst)
    }

    /// 关闭会话：丢弃 sender 以关闭接收端，并唤醒阻塞在背压发送上的 POST。
    async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.bounded_tx.lock().await.take();
    }

    async fn sender(&self) -> Option<tokio::sync::mpsc::Sender<Vec<u8>>> {
        self.bounded_tx.lock().await.clone()
    }

    /// packet-up 分片入队：先做 seq 重组，连续块按序写入有界通道（背压）。
    async fn push_packet(&self, seq: u64, payload: Vec<u8>) -> Result<(), PushError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(PushError::Closed);
        }
        let tx = self.sender().await.ok_or(PushError::Closed)?;
        let mut reorder = self.reorder.lock().await;
        let chunks = reorder
            .insert(seq, payload)
            .map_err(|_| PushError::QueueTooLarge)?;
        for chunk in chunks {
            if tx.send(chunk).await.is_err() {
                return Err(PushError::Closed);
            }
        }
        Ok(())
    }

    /// stream-up 长连 POST 的原始块顺序入队（CAS reader 在 stream-up 批次补）。
    async fn push_stream_chunk(&self, data: Vec<u8>) -> Result<(), PushError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(PushError::Closed);
        }
        let tx = self.sender().await.ok_or(PushError::Closed)?;
        tx.send(data).await.map_err(|_| PushError::Closed)
    }
}

/// XHTTP `packet-up` / `stream-up` 在 HTTP/1.1 上的服务端中枢。
/// 每个请求各走各的 TCP 连接，靠路径里的
/// 会话 id 把上行 POST 与下行 GET 粘在一起。
/// 与 `ws::trusted_xff_addr` 同口径，输入是已小写化的 header map。
pub(crate) fn xff_from_header_map(
    headers: &HashMap<String, String>,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> std::net::SocketAddr {
    let Some(value) = headers.get("x-forwarded-for").filter(|v| !v.is_empty()) else {
        return remote;
    };
    let trusted_hit = trusted
        .iter()
        .any(|t| headers.contains_key(&t.to_ascii_lowercase()));
    apply_xff_lines(Some(value), trusted_hit, trusted, remote)
}

pub struct XhttpHub {
    cfg: XhttpConfig,
    sessions: Arc<AsyncMutex<HashMap<String, Arc<XhttpSession>>>>,
}

impl XhttpHub {
    pub fn new(cfg: XhttpConfig) -> Self {
        XhttpHub {
            cfg,
            sessions: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    pub fn cfg(&self) -> &XhttpConfig {
        &self.cfg
    }

    /// 对齐官方 `hub.go:57-95`：fast path 读表，slow path 加锁双检；
    /// 新建会话启动 30s 预连接 TTL reaper，GET 打开后由 `open_down` 取消回收。
    async fn upsert_session(&self, id: &str) -> Arc<XhttpSession> {
        {
            let map = self.sessions.lock().await;
            if let Some(s) = map.get(id) {
                return s.clone();
            }
        }
        let mut map = self.sessions.lock().await;
        if let Some(s) = map.get(id) {
            return s.clone();
        }
        let sess = XhttpSession::new(self.cfg.buffered_posts());
        map.insert(id.to_string(), sess.clone());
        let sessions = self.sessions.clone();
        let sid = id.to_string();
        let sess_reap = sess.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if !sess_reap.down_opened() {
                sessions.lock().await.remove(&sid);
                sess_reap.close().await;
            }
        });
        sess
    }

    /// GET 下行结束（或 TTL 回收）时删除会话，对齐官方 `hub.go:357` 的 defer delete。
    pub async fn remove_session(&self, id: &str) {
        if let Some(sess) = self.sessions.lock().await.remove(id) {
            sess.close().await;
        }
    }

    /// packet-up 分片：seq 重组 + 窗口背压。
    pub async fn push_packet(&self, id: &str, seq: u64, payload: Vec<u8>) -> Result<(), PushError> {
        self.upsert_session(id)
            .await
            .push_packet(seq, payload)
            .await
    }

    /// stream-up 长连块顺序入队（h2/h3 过渡与 stream-up 批次共用）。
    pub async fn push_stream_chunk(&self, id: &str, data: Vec<u8>) -> Result<(), PushError> {
        self.upsert_session(id).await.push_stream_chunk(data).await
    }

    /// 兼容 h2/h3 适配层的旧入口：按到达顺序入队（无 seq 重组）。
    pub async fn push(&self, id: &str, data: Vec<u8>) -> bool {
        self.push_stream_chunk(id, data).await.is_ok()
    }

    /// stream-up 长连 POST 占用单 reader（h2/h3 适配层共用，对齐 upload_queue.go CAS）。
    pub async fn acquire_stream_reader(&self, id: &str) -> bool {
        self.upsert_session(id).await.acquire_stream_reader()
    }

    /// stream-up 长连 POST 结束后释放 reader CAS。
    pub async fn release_stream_reader(&self, id: &str) {
        if let Some(sess) = self.sessions.lock().await.get(id) {
            sess.release_stream_reader();
        }
    }

    /// stream-up 长连 POST 结束：关闭上行有界通道，让 GET 下行读到 EOF
    /// （对齐 h1 `sess.close()`，hub.go:235-240）；保留会话条目，由 GET 泵结束时
    /// `open_down` 的转发任务统一 `remove_session`。
    pub async fn close_uplink(&self, id: &str) {
        if let Some(sess) = self.sessions.lock().await.get(id) {
            sess.close().await;
        }
    }

    /// 下行 GET 打开：取走有序上行接收端，并启动泵把有界通道转发给 `XhttpStream`；
    /// `XhttpStream` 接收端 drop（代理结束）时删除会话。
    pub async fn open_down(&self, id: &str) -> Option<UnboundedReceiver<Vec<u8>>> {
        let sess = self.upsert_session(id).await;
        let bounded_rx = sess.take_bounded_rx().await?;
        let (out_tx, out_rx) = unbounded_channel::<Vec<u8>>();
        let sessions = self.sessions.clone();
        let sid = id.to_string();
        let sess_close = sess.clone();
        tokio::spawn(async move {
            let mut rx = bounded_rx;
            loop {
                tokio::select! {
                    chunk = rx.recv() => match chunk {
                        Some(chunk) => {
                            if out_tx.send(chunk).is_err() {
                                break;
                            }
                        }
                        // 上行 close_uplink 丢弃 sender：关闭 out_tx 让 GET 读到 EOF。
                        None => break,
                    },
                    _ = out_tx.closed() => break,
                }
            }
            sessions.lock().await.remove(&sid);
            sess_close.close().await;
        });
        sess.mark_connected();
        Some(out_rx)
    }

    /// 处理一个 HTTP/1.1 请求。当请求是下行 GET 时返回双工流；
    /// 上行 POST 就地处理完毕。
    /// `trusted`/`remote`/`peer_slot`：`sockopt.trustedXForwardedFor` 的来源改写
    /// （官方 splithttp/hub.go 对每个请求都做一次 `ApplyTrustedXForwardedFor`）。
    /// 改写结果写进 `peer_slot`，调用方在拿到 stream 后用它去打日志与接 proxy。
    pub async fn handle<S>(
        &self,
        stream: S,
        trusted: &[String],
        remote: std::net::SocketAddr,
        peer_slot: &std::sync::Arc<std::sync::Mutex<std::net::SocketAddr>>,
    ) -> io::Result<Option<XhttpStream>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let budget = self.cfg.header_budget();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let request_line = read_line(&mut rd).await?;
        let mut used = request_line.len() + 2;
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let line = read_line(&mut rd).await?;
            used += line.len() + 2;
            if used > budget {
                wr.write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
                wr.flush().await?;
                if std::env::var_os("RXRAY_DBG").is_some() {
                    eprintln!("XDBG srv reject: {used} > serverMaxHeaderBytes {budget}");
                }
                return Ok(None);
            }
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        if std::env::var_os("RXRAY_DBG").is_some() {
            eprintln!("XDBG srv {method} {target} hdrs={headers:?}");
        }
        *peer_slot.lock_ok() = xff_from_header_map(&headers, trusted, remote);

        // 填充校验，加会话 / 序号提取（`xPadding*` 配置）。
        // 官方服务端：GET 属于下载方向，用 `downloadSettings` 那份 xhttp 配置解析
        // （path 前缀/session placement 可能都与主配置不同）；POST 仍用主配置。
        let meta_cfg: &XhttpConfig = if method == "GET" {
            self.cfg.download.as_deref().unwrap_or(&self.cfg)
        } else {
            &self.cfg
        };
        // 官方 `hub.go:98-108`：先校验 Host（失败 404），再校验 path 前缀（失败 404）。
        // rxray 历史上 path 失败只返回 io::Error；这里补齐 HTTP 404 响应体，
        // 同时保留 Err 让调用方落 transport 日志。
        let host_header = headers.get("host").map(String::as_str).unwrap_or("");
        if !validate_host(host_header, &self.cfg.host) {
            wr.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await?;
            wr.flush().await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to validate host, request:{host_header}, config:{:?}",
                    self.cfg.host
                ),
            ));
        }
        {
            let got = target.split('?').next().unwrap_or("");
            let want = normalize_path(&meta_cfg.path);
            if !got.starts_with(&want) {
                wr.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                wr.flush().await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to validate path, request:{got}, config:{want}"),
                ));
            }
        }
        let (session_id, seq, padding) = match meta_cfg.extract_meta(&headers, &target) {
            Some(v) => v,
            None => {
                // 官方 `hub.go:148-152`：padding 非法（或 meta 缺失）回 400。
                wr.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                wr.flush().await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    meta_cfg.padding_error_line(&headers, &target),
                ));
            }
        };
        let path_only = target.split('?').next().unwrap_or("/");

        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        if dbg {
            eprintln!("XDBG server {method} {path_only} seq={seq:?}");
        }

        // 官方 `hub.go:157-161,202-206,244-248` 的 mode 门禁：错配形态直接 400。
        if let Err((status, msg)) =
            validate_mode_gate(&self.cfg, &session_id, seq.as_deref(), &method)
        {
            let reason = if status == 400 {
                "Bad Request"
            } else {
                "Error"
            };
            let _ = wr
                .write_all(
                    format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                )
                .await;
            let _ = wr.flush().await;
            if dbg {
                eprintln!("XDBG srv mode gate reject: {msg}");
            }
            return Ok(None);
        }

        if seq.is_some() && (method == "POST" || method == "GET") {
            // packet-up：载荷走 body，或走 header/cookie。
            let limit = self.cfg.max_post_limit();
            let body = if matches!(self.cfg.uplink_placement(), "body" | "auto") {
                let mut body = Vec::new();
                if let Some(len) = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                {
                    if len > limit {
                        wr.write_all(
                            b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await?;
                        wr.flush().await?;
                        return Ok(None);
                    }
                    body.resize(len, 0);
                    if len > 0 {
                        rd.read_exact(&mut body).await?;
                    }
                } else {
                    while let Some(chunk) = read_chunk(&mut rd).await? {
                        if body.len() + chunk.len() > limit {
                            wr.write_all(
                                b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await?;
                            wr.flush().await?;
                            return Ok(None);
                        }
                        body.extend_from_slice(&chunk);
                    }
                }
                Some(body)
            } else {
                None
            };
            let payload = match self.cfg.extract_payload(&headers, body) {
                Some(p) => p,
                None => {
                    wr.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await?;
                    wr.flush().await?;
                    return Ok(None);
                }
            };
            // hub.go:323-327：合并 header/cookie/body 后再查一次尺寸。
            if payload.len() > limit {
                wr.write_all(b"HTTP/1.1 413 Request Entity Too Large\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                wr.flush().await?;
                return Ok(None);
            }
            // hub.go:329-334：seq 必须是十进制 uint64，解析失败回 500。
            let seq_num: u64 = match seq.as_deref().unwrap_or("").parse() {
                Ok(v) => v,
                Err(_) => {
                    wr.write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await?;
                    wr.flush().await?;
                    return Ok(None);
                }
            };
            // hub.go:336-344：Push 失败（队列关闭 / 重组超窗）回 500。
            if let Err(e) = self.push_packet(&session_id, seq_num, payload).await {
                if dbg {
                    eprintln!("XDBG srv packet push failed: {e:?}");
                }
                wr.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                wr.flush().await?;
                return Ok(None);
            }
            wr.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n",
            )
            .await?;
            wr.flush().await?;
            return Ok(None);
        }

        if method == "POST" {
            // stream-up：请求体本身就是上行长连（seq 为空）。
            let sess = self.upsert_session(&session_id).await;
            // 单长连 CAS：同一会话只允许一条 stream-up POST，重复 POST 对齐官方 409
            // （upload_queue.go:41-43 "h.reader already exists" → hub.go:215-218）。
            if !sess.acquire_stream_reader() {
                wr.write_all(
                    b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n",
                )
                .await?;
                wr.flush().await?;
                if dbg {
                    eprintln!("XDBG srv stream-up reader already exists -> 409");
                }
                return Ok(None);
            }
            // 保活门：Referer 非空，或 obfs padding 命中，且 scStreamUpServerSecs 为正。
            let referer_present = headers
                .get("referer")
                .map(|v| !v.is_empty())
                .unwrap_or(false);
            let keepalive =
                stream_up_keepalive_enabled(&self.cfg, referer_present, !padding.is_empty());
            let ka_cfg = self.cfg.clone();
            // 官方 Push 成功后才 WriteHeader(200)（hub.go:219-221）。
            wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n\r\n").await?;
            wr.flush().await?;
            let sess_task = sess.clone();
            tokio::spawn(async move {
                // 持有响应写端，保持 POST 响应体长连直到上行读取结束（官方 stream-up
                // 客户端 uploadOnly 丢弃响应体，但服务端响应不能提前关闭）。
                let mut ka_dur = if keepalive {
                    Some(ka_cfg.stream_up_keepalive_interval())
                } else {
                    None
                };
                loop {
                    // 保活定时器每轮重建，间隔按官方 rand([From,To]) 随机。
                    let ka_wait = ka_dur; // Option<Duration> 为 Copy，避免与分支内赋值冲突
                    let ka_sleep = async move {
                        match ka_wait {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    };
                    tokio::pin!(ka_sleep);
                    tokio::select! {
                        next = read_chunk(&mut rd) => {
                            match next {
                                Ok(Some(data)) => {
                                    if sess_task.push_stream_chunk(data).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(_) => break,
                            }
                        }
                        _ = &mut ka_sleep => {
                            // 周期写 X 填充到 POST 响应体；客户端 uploadOnly 丢弃，不污染隧道。
                            let chunk = ka_cfg.padding_value().into_bytes();
                            if write_chunk(&mut wr, &chunk).await.is_err() {
                                break;
                            }
                            ka_dur = Some(ka_cfg.stream_up_keepalive_interval());
                        }
                    }
                }
                let _ = finish_body(&mut wr).await;
                // 上行长连结束：释放 CAS 并关闭上行通道，让 GET 下行读到 EOF（对齐
                // hub.go:235-240 的 httpSC.Close 与 upload_queue.go:55-61）。
                sess_task.release_stream_reader();
                sess_task.close().await;
            });
            return Ok(None);
        }

        if method == "GET" {
            let up_rx = match self.open_down(&session_id).await {
                Some(rx) => rx,
                None => {
                    wr.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
                        .await?;
                    wr.flush().await?;
                    return Ok(None);
                }
            };
            let ct = if meta_cfg.no_sse_header {
                String::new()
            } else {
                "Content-Type: text/event-stream\r\n".to_string()
            };
            // 官方 `hub.go:110-128` 对非 obfs 响应固定写一次性 `X-Padding` 头。
            let pad = self.cfg.padding_value();
            wr.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\n{ct}X-Padding: {pad}\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
            wr.flush().await?;
            let (down_tx, mut down_rx) = unbounded_channel::<Vec<u8>>();
            let writer = tokio::spawn(async move {
                while let Some(chunk) = down_rx.recv().await {
                    if write_chunk(&mut wr, &chunk).await.is_err() {
                        break;
                    }
                }
                let _ = finish_body(&mut wr).await;
            });
            return Ok(Some(XhttpStream {
                tx: Some(down_tx),
                rx: up_rx,
                pending: None,
                _guard: Some(writer),
                pool_slot: None,
                flow: None,
            }));
        }

        wr.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        wr.flush().await?;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn path_normalisation_matches_xray() {
        let c = XhttpConfig {
            path: String::new(),
            ..Default::default()
        };
        assert_eq!(c.normalized_path(), "/");
        let c = XhttpConfig {
            path: "x/".into(),
            ..Default::default()
        };
        assert_eq!(c.normalized_path(), "/x/");
        let c = XhttpConfig {
            path: "/x?ed=2048".into(),
            ..Default::default()
        };
        assert_eq!(c.normalized_path(), "/x/");
    }

    /// 批次 430：响应侧 CORS / X-Padding / 预检头，与官方 `WriteResponseHeader` 同口径。
    #[test]
    fn batch430_response_headers_follow_write_response_header() {
        let c = XhttpConfig {
            path: "/x".into(),
            mode: "stream-one".into(),
            ..Default::default()
        };
        let mut h = HashMap::new();
        let plain = c.response_headers(&h, "GET");
        assert!(plain
            .iter()
            .any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "*"));
        assert!(plain
            .iter()
            .any(|(k, v)| k == "X-Padding" && !v.is_empty() && v.chars().all(|c| c == 'X')));
        assert!(!plain
            .iter()
            .any(|(k, _)| k == "Access-Control-Allow-Credentials"));
        h.insert("origin".into(), "https://a.example".into());
        let echo = c.response_headers(&h, "GET");
        assert!(echo
            .iter()
            .any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "https://a.example"));
        h.insert("access-control-request-method".into(), "POST".into());
        let pre = c.response_headers(&h, "OPTIONS");
        assert!(pre
            .iter()
            .any(|(k, v)| k == "Access-Control-Allow-Methods" && v == "POST"));
        assert!(pre
            .iter()
            .any(|(k, v)| k == "Access-Control-Allow-Headers" && v == "*"));

        let cookie_cfg = XhttpConfig {
            path: "/x".into(),
            session_placement: PLACEMENT_COOKIE.into(),
            ..Default::default()
        };
        let cookie = cookie_cfg.response_headers(&HashMap::new(), "GET");
        assert!(cookie
            .iter()
            .any(|(k, v)| k == "Access-Control-Allow-Credentials" && v == "true"));
    }

    #[test]
    fn session_adds_a_path_segment() {
        let c = XhttpConfig {
            path: "/x".into(),
            ..Default::default()
        };
        assert_eq!(format!("{}{}", c.normalized_path(), "abc"), "/x/abc");
    }

    #[test]
    fn uplink_data_placement_round_trip() {
        for placement in ["header", "cookie"] {
            let cfg = XhttpConfig {
                path: "/x".into(),
                host: Some("h".into()),
                mode: "packet-up".into(),
                session_placement: "header".into(),
                session_key: "X-Session".into(),
                seq_placement: "header".into(),
                seq_key: "X-Seq".into(),
                x_padding_from: 100,
                x_padding_to: 200,
                x_padding_obfs: true,
                x_padding_placement: "header".into(),
                x_padding_header: "X-Pad".into(),
                x_padding_method: "tokenish".into(),
                uplink_placement: placement.into(),
                uplink_method: "GET".into(),
                uplink_chunk_from: 64,
                uplink_chunk_to: 100,
                ..Default::default()
            };
            let payload: Vec<u8> = (0..40u8).map(|b| b * 3).collect();
            let t = cfg.build_packet_target(Some("sess"), Some("7"), &payload);
            assert_eq!(cfg.uplink_method(), "GET");
            let mut headers = HashMap::new();
            for (k, v) in &t.headers {
                headers.insert(k.to_ascii_lowercase(), v.clone());
            }
            if let Some(c) = t.cookie_header() {
                headers.insert("cookie".to_string(), c);
            }
            let got = cfg.extract_payload(&headers, None).unwrap();
            assert_eq!(got, payload, "placement {placement}");
            let meta = cfg.extract_meta(&headers, "/x").unwrap();
            assert_eq!(meta.0, "sess");
            assert_eq!(meta.1.as_deref(), Some("7"));
            // 非末尾块填满配置的范围，尾部块可以不足
            let mut chunks: Vec<&(String, String)> = t
                .headers
                .iter()
                .chain(t.cookies.iter())
                .filter(|(k, _)| k.starts_with("X-Data") || k.starts_with("x_data"))
                .collect();
            chunks.sort();
            let last = chunks.len().saturating_sub(1);
            for (i, (k, v)) in chunks.iter().enumerate() {
                assert!(v.len() <= 100, "chunk {k} len {}", v.len());
                if i != last {
                    assert!(v.len() >= 64, "chunk {k} len {}", v.len());
                }
            }
        }
    }

    #[test]
    fn placements_round_trip() {
        for placement in ["query", "header", "cookie"] {
            let cfg = XhttpConfig {
                path: "/x".into(),
                host: Some("h".into()),
                session_placement: placement.into(),
                session_key: String::new(),
                seq_placement: placement.into(),
                seq_key: String::new(),
                x_padding_obfs: true,
                x_padding_placement: placement.into(),
                x_padding_from: 100,
                x_padding_to: 200,
                x_padding_method: "repeat-x".into(),
                ..Default::default()
            };
            let t = cfg.build_target(Some("sess"), Some("7"));
            assert_eq!(t.path, "/x/");
            let mut headers = std::collections::HashMap::new();
            for (k, v) in &t.headers {
                headers.insert(k.to_ascii_lowercase(), v.clone());
            }
            if let Some(c) = t.cookie_header() {
                headers.insert("cookie".to_string(), c);
            }
            let target = format!(
                "{}{}",
                t.path,
                if t.query.is_empty() {
                    String::new()
                } else {
                    format!("?{}", t.query_string())
                }
            );
            let (sess, seq, _pad) = cfg
                .extract_meta(&headers, &target)
                .unwrap_or_else(|| panic!("meta {placement} target={target} headers={headers:?}"));
            assert_eq!(sess, "sess");
            assert_eq!(seq.as_deref(), Some("7"));
        }
        let cfg = XhttpConfig {
            path: "/x".into(),
            host: Some("h".into()),
            x_padding_obfs: true,
            x_padding_placement: "header".into(),
            x_padding_header: "X-Pad".into(),
            x_padding_from: 100,
            x_padding_to: 300,
            x_padding_method: "tokenish".into(),
            ..Default::default()
        };
        let t = cfg.build_target(Some("s"), Some("1"));
        let pad = t
            .headers
            .iter()
            .find(|(k, _)| k == "X-Pad")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(cfg.padding_valid(&pad));
    }

    #[tokio::test]
    async fn local_round_trip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = accept(sock).await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            let back = format!("echo:{}", String::from_utf8_lossy(&buf[..n]));
            s.write_all(back.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });
        let cfg = XhttpConfig {
            path: "/x".into(),
            host: Some("localhost".into()),
            ..Default::default()
        };
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = connect(sock, &cfg, "abc").await.unwrap();
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo:hello");
    }

    /// 浏览器拨号器的 `packet-up` 必须和 TCP 版一样带 `scMaxBufferedPosts`：
    /// 上行块占满后 `poll_write` 要挂起，不能无限往通道里塞。
    #[tokio::test]
    async fn browser_packet_up_write_is_backpressured() {
        let (up_tx, _up_rx) = unbounded_channel::<Vec<u8>>();
        // `_up_rx` 故意不消费：模拟浏览器一侧慢/挂住。
        let (_down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        let mut s = uplink_stream(up_tx, down_rx, BufferedPosts::new(2));
        s.write_all(b"a").await.unwrap();
        s.write_all(b"b").await.unwrap();
        // 第 3 片必须挂起（2 个槽位已被前两片占住）。
        let r = tokio::time::timeout(std::time::Duration::from_millis(80), s.write_all(b"c")).await;
        assert!(r.is_err(), "第 3 片应被背压挂起，而不是继续堆进通道");
    }

    #[test]
    fn buffered_posts_caps_queue() {
        let f = BufferedPosts::new(2);
        assert!(f.try_acquire());
        assert!(f.try_acquire());
        assert!(!f.try_acquire(), "third chunk must wait");
        f.release();
        assert!(f.try_acquire(), "slot is reusable after the writer drains");
    }

    #[test]
    fn hub_xff_matches_ws_semantics() {
        let remote: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let mut h: HashMap<String, String> = HashMap::new();
        h.insert("x-forwarded-for".into(), "203.0.113.9, 10.0.0.1".into());
        let trusted = vec!["X-Forwarded-For".to_string()];
        let got = xff_from_header_map(&h, &trusted, remote);
        assert_eq!(got.ip().to_string(), "203.0.113.9");
        assert_eq!(got.port(), 0);
        assert_eq!(xff_from_header_map(&h, &[], remote), remote);
        assert_eq!(
            xff_from_header_map(&h, &["X-Real-IP".to_string()], remote),
            remote
        );
        assert_eq!(
            xff_from_header_map(&HashMap::new(), &trusted, remote),
            remote
        );
    }

    #[tokio::test]
    async fn server_max_header_bytes_rejects_oversized_head() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            server_max_header_bytes: 64,
            ..Default::default()
        };
        let (a, mut cli) = tokio::io::duplex(4096);
        let hub = std::sync::Arc::new(XhttpHub::new(cfg));
        tokio::spawn(async move {
            let slot = std::sync::Arc::new(std::sync::Mutex::new(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                0,
            ))));
            let _ = hub
                .handle(
                    a,
                    &[],
                    std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
                    &slot,
                )
                .await;
        });
        let big = format!("X-Big: {}\r\n", "a".repeat(200));
        let req =
            format!("POST /x/abc HTTP/1.1\r\nHost: h\r\n{big}Transfer-Encoding: chunked\r\n\r\n");
        cli.write_all(req.as_bytes()).await.unwrap();
        cli.flush().await.unwrap();
        let mut out = [0u8; 256];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), cli.read(&mut out))
            .await
            .unwrap()
            .unwrap();
        let s = String::from_utf8_lossy(&out[..n]);
        assert!(s.starts_with("HTTP/1.1 431"), "expected 431, got {s}");
    }

    #[tokio::test]
    async fn accept_cfg_rejects_oversized_head() {
        let cfg = XhttpConfig {
            server_max_header_bytes: 64,
            ..Default::default()
        };
        let (a, mut cli) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { accept_cfg(a, &cfg).await });
        let big = format!("X-Big: {}\r\n", "a".repeat(200));
        let req = format!(
            "POST /x/?x_padding={} HTTP/1.1\r\nHost: h\r\n{big}Transfer-Encoding: chunked\r\n\r\n",
            "x".repeat(200)
        );
        cli.write_all(req.as_bytes()).await.unwrap();
        cli.flush().await.unwrap();
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            res.is_err(),
            "accept_cfg must fail past serverMaxHeaderBytes"
        );
    }

    #[tokio::test]
    async fn stream_up_idle_closes_uplink() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            stream_up_secs_from: 1,
            stream_up_secs_to: 1,
            ..Default::default()
        };
        let (a, mut cli) = tokio::io::duplex(16384);
        let task = tokio::spawn(async move { accept_cfg(a, &cfg).await.unwrap() });
        // 官方的 stream-up 请求必须带 x_padding（默认范围 100..1000），否则服务端 400。
        let pad = "x".repeat(200);
        let head = format!(
            "POST /x/?x_padding={pad} HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        cli.write_all(head.as_bytes()).await.unwrap();
        cli.flush().await.unwrap();
        let mut s = task.await.unwrap();
        cli.write_all(b"3\r\nabc\r\n").await.unwrap();
        cli.flush().await.unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(std::time::Duration::from_secs(1), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"abc");
        // 不再有更多块：`scStreamUpServerSecs` 的 1 秒窗口必须结束上行。
        tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
        let n2 = tokio::time::timeout(std::time::Duration::from_secs(1), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n2, 0, "uplink should be closed by scStreamUpServerSecs");
    }

    /// `packet-up` 每片上行都必须是一条**新**连接（TLS/REALITY 下还要重新握手安全层），
    /// 所以这里用一个计数 dialer 验证 `scMaxBufferedPosts` 循环确实逐片拨号。
    #[tokio::test]
    async fn packet_up_dials_a_fresh_connection_per_chunk() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let a2 = accepts.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = match l.accept().await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                a2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    loop {
                        let mut b = [0u8; 1024];
                        let n = match s.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        seen.extend_from_slice(&b[..n]);
                        if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = s.flush().await;
                    loop {
                        let mut b = [0u8; 256];
                        if matches!(s.read(&mut b).await, Ok(0) | Err(_)) {
                            return;
                        }
                    }
                });
            }
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let d2 = dials.clone();
        let dial = move || -> std::pin::Pin<
            Box<dyn std::future::Future<Output = io::Result<tokio::net::TcpStream>> + Send>,
        > {
            let d2 = d2.clone();
            Box::pin(async move {
                d2.fetch_add(1, Ordering::SeqCst);
                tokio::net::TcpStream::connect(addr).await
            })
        };

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "packet-up".into(),
            ..Default::default()
        };
        let mut xs = connect_packet_up_with(stream, &cfg, "sess305", dial)
            .await
            .unwrap();
        for i in 0..3u8 {
            xs.write_all(&[i]).await.unwrap();
            xs.flush().await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(
            dials.load(Ordering::SeqCst),
            3,
            "每片上行都要重新拨一条连接"
        );
        assert!(
            accepts.load(Ordering::SeqCst) >= 3,
            "mock 服务端应收到 3 条连接"
        );
    }

    // ===== packet-up 重组核心（对齐 upload_queue.go）=====

    #[test]
    fn reorder_in_order_delivers_immediately() {
        let mut rb = ReorderBuffer::new(30);
        assert_eq!(rb.insert(0, b"a".to_vec()).unwrap(), vec![b"a".to_vec()]);
        assert_eq!(rb.insert(1, b"b".to_vec()).unwrap(), vec![b"b".to_vec()]);
        assert_eq!(rb.insert(2, b"c".to_vec()).unwrap(), vec![b"c".to_vec()]);
    }

    #[test]
    fn reorder_out_of_order_is_reordered_on_gap_fill() {
        let mut rb = ReorderBuffer::new(30);
        // seq=1 先到：缺口，暂存堆，不交付。
        assert!(rb.insert(1, b"b".to_vec()).unwrap().is_empty());
        // seq=0 到达：交付 0，并排空堆里连续的 1。
        let out = rb.insert(0, b"a".to_vec()).unwrap();
        assert_eq!(out, vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[test]
    fn reorder_duplicate_and_old_seq_are_dropped() {
        let mut rb = ReorderBuffer::new(30);
        assert_eq!(rb.insert(0, b"a".to_vec()).unwrap(), vec![b"a".to_vec()]);
        // 重复 seq=0：静默丢弃，不重复投递。
        assert!(rb.insert(0, b"a2".to_vec()).unwrap().is_empty());
        // 已越过的旧 seq=0 同样丢弃。
        assert!(rb.insert(0, b"a3".to_vec()).unwrap().is_empty());
        // 后续 seq=1 正常。
        assert_eq!(rb.insert(1, b"b".to_vec()).unwrap(), vec![b"b".to_vec()]);
    }

    #[test]
    fn reorder_gap_then_fill_delivers_contiguous_run() {
        let mut rb = ReorderBuffer::new(30);
        assert!(rb.insert(2, b"c".to_vec()).unwrap().is_empty());
        assert!(rb.insert(3, b"d".to_vec()).unwrap().is_empty());
        // 只补 seq=0：交付 0，seq=1 仍缺，堆里 2/3 不能跳号交付。
        let out = rb.insert(0, b"a".to_vec()).unwrap();
        assert_eq!(out, vec![b"a".to_vec()]);
        // 补 seq=1：连续排空 1/2/3。
        let out = rb.insert(1, b"b".to_vec()).unwrap();
        assert_eq!(out, vec![b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]);
    }

    #[test]
    fn reorder_over_window_errors() {
        let mut rb = ReorderBuffer::new(2);
        assert!(rb.insert(1, b"b".to_vec()).is_ok());
        assert!(rb.insert(2, b"c".to_vec()).is_ok());
        // 堆长超过 max_packets=2：报 QueueTooLarge（对齐 upload_queue.go:105-110）。
        assert_eq!(
            rb.insert(3, b"d".to_vec()).unwrap_err(),
            ReorderError::TooLarge
        );
    }

    // ===== mode 门禁（对齐 hub.go:157/202/244）=====

    fn gate_cfg(mode: &str) -> XhttpConfig {
        XhttpConfig {
            mode: mode.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn mode_gate_packet_up_server_accepts_packet_and_rejects_stream() {
        let cfg = gate_cfg("packet-up");
        // 带 seq 的 packet-up 上行放行。
        assert!(validate_mode_gate(&cfg, "sid", Some("0"), "POST").is_ok());
        // 无 seq 的 stream-up 上行被拒。
        let err = validate_mode_gate(&cfg, "sid", None, "POST").unwrap_err();
        assert_eq!(err.0, 400);
        assert_eq!(err.1, "stream-up mode is not allowed");
        // 无 session 的 stream-one 形态被拒（hub.go:157）。
        let err = validate_mode_gate(&cfg, "", None, "POST").unwrap_err();
        assert_eq!(err.1, "stream-one mode is not allowed");
    }

    #[test]
    fn mode_gate_stream_one_server_rejects_multi_modes() {
        let cfg = gate_cfg("stream-one");
        let err = validate_mode_gate(&cfg, "sid", Some("0"), "POST").unwrap_err();
        assert_eq!(err.0, 400);
        assert_eq!(err.1, "packet-up mode is not allowed");
        let err = validate_mode_gate(&cfg, "sid", None, "POST").unwrap_err();
        assert_eq!(err.1, "stream-up mode is not allowed");
        // stream-one 自身（无 session、无 seq）放行。
        assert!(validate_mode_gate(&cfg, "", None, "POST").is_ok());
    }

    #[test]
    fn mode_gate_auto_accepts_both_uplink_kinds() {
        let cfg = gate_cfg("auto");
        assert!(validate_mode_gate(&cfg, "sid", Some("7"), "POST").is_ok());
        assert!(validate_mode_gate(&cfg, "sid", None, "POST").is_ok());
        assert!(validate_mode_gate(&cfg, "", None, "GET").is_ok());
    }

    #[test]
    fn mode_gate_stream_up_server_rejects_packet() {
        let cfg = gate_cfg("stream-up");
        let err = validate_mode_gate(&cfg, "sid", Some("0"), "POST").unwrap_err();
        assert_eq!(err.1, "packet-up mode is not allowed");
        assert!(validate_mode_gate(&cfg, "sid", None, "POST").is_ok());
    }

    // ===== host 校验（对齐 internet.IsValidHTTPHost）=====

    #[test]
    fn host_validation_matches_official() {
        assert!(validate_host("example.com", &Some("example.com".into())));
        assert!(validate_host("EXAMPLE.COM", &Some("example.com".into())));
        assert!(validate_host(
            "example.com:443",
            &Some("example.com".into())
        ));
        assert!(!validate_host("evil.com", &Some("example.com".into())));
        // 配置为空：放行（官方调用方先判 len(h.host)>0）。
        assert!(validate_host("anything", &None));
        assert!(validate_host("", &Some(String::new())));
    }

    // ===== hub 级：push_packet 重组 + open_down 泵按序交付 =====

    #[tokio::test]
    async fn hub_packet_reassembly_pump_delivers_in_seq_order() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "packet-up".into(),
            max_buffered_posts: 30,
            ..Default::default()
        };
        let hub = std::sync::Arc::new(XhttpHub::new(cfg));
        // seq=1 先到（缺口），seq=0 后到，应在 open_down 后按 0,1 交付。
        hub.push_packet("s1", 1, b"b".to_vec()).await.unwrap();
        hub.push_packet("s1", 0, b"a".to_vec()).await.unwrap();
        let mut rx = hub.open_down("s1").await.expect("down receiver");
        let mut got = Vec::new();
        while got.len() < 2 {
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                Ok(Some(chunk)) => got.extend_from_slice(&chunk),
                _ => break,
            }
        }
        assert_eq!(got, b"ab");
    }

    #[tokio::test]
    async fn hub_packet_duplicate_seq_not_redelivered() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "packet-up".into(),
            max_buffered_posts: 30,
            ..Default::default()
        };
        let hub = std::sync::Arc::new(XhttpHub::new(cfg));
        hub.push_packet("s2", 0, b"a".to_vec()).await.unwrap();
        // 重复 seq=0：幂等丢弃，不报错也不重复入队。
        hub.push_packet("s2", 0, b"a2".to_vec()).await.unwrap();
        let mut rx = hub.open_down("s2").await.unwrap();
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(chunk, b"a");
    }

    #[tokio::test]
    async fn hub_packet_over_window_returns_error() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "packet-up".into(),
            max_buffered_posts: 2,
            ..Default::default()
        };
        let hub = XhttpHub::new(cfg);
        hub.push_packet("s3", 1, b"b".to_vec()).await.unwrap();
        hub.push_packet("s3", 2, b"c".to_vec()).await.unwrap();
        let err = hub.push_packet("s3", 3, b"d".to_vec()).await.unwrap_err();
        assert_eq!(err, PushError::QueueTooLarge);
    }

    #[tokio::test]
    async fn stream_up_cas_single_reader() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "stream-up".into(),
            ..Default::default()
        };
        let hub = XhttpHub::new(cfg);
        let sess = hub.upsert_session("cas").await;
        assert!(
            sess.acquire_stream_reader(),
            "首条 stream-up POST 应占用 reader"
        );
        assert!(
            !sess.acquire_stream_reader(),
            "重复 stream-up POST 必须被单 reader CAS 拒绝（官方 409）"
        );
        sess.release_stream_reader();
        assert!(sess.acquire_stream_reader(), "长连结束释放后允许新的 POST");
        sess.release_stream_reader();
    }

    #[tokio::test]
    async fn hub_close_uplink_eofs_downstream_and_keeps_cas_release() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "stream-up".into(),
            ..Default::default()
        };
        let hub = XhttpHub::new(cfg);
        // 先打开下行（GET），拿到有序接收端。
        let mut down = hub.open_down("sess").await.expect("open_down");
        hub.push_stream_chunk("sess", b"abc".to_vec())
            .await
            .expect("push chunk");
        let chunk = tokio::time::timeout(Duration::from_secs(2), down.recv())
            .await
            .expect("recv timeout")
            .expect("down rx closed");
        assert_eq!(chunk, b"abc");
        // 占用 CAS 后关闭上行：GET 下行应读到 EOF；CAS 释放后可重新占用。
        assert!(hub.acquire_stream_reader("sess").await);
        hub.close_uplink("sess").await;
        let eof = tokio::time::timeout(Duration::from_secs(2), down.recv()).await;
        assert!(
            matches!(eof, Ok(None)),
            "close_uplink 后 GET 下行应 EOF，实际 {eof:?}"
        );
        hub.release_stream_reader("sess").await;
        assert!(
            hub.acquire_stream_reader("sess").await,
            "CAS 释放后应可重新占用"
        );
    }

    #[test]
    fn stream_up_keepalive_gate_truth_table() {
        let mut cfg = XhttpConfig {
            path: "/x".into(),
            mode: "stream-up".into(),
            ..Default::default()
        };
        // 默认非 obfs、无 Referer：官方默认客户端不发 Referer，不启动保活。
        assert!(!stream_up_keepalive_enabled(&cfg, false, true));
        // legacy Referer 兼容标记命中即启动。
        assert!(stream_up_keepalive_enabled(&cfg, true, true));
        // obfs 模式 + 合法 padding 启动。
        cfg.x_padding_obfs = true;
        assert!(stream_up_keepalive_enabled(&cfg, false, true));
        // obfs 但 padding 为空不启动（hub.go:159）。
        assert!(!stream_up_keepalive_enabled(&cfg, false, false));
        // 非 obfs 时即使带 padding 也只靠 Referer 启动。
        cfg.x_padding_obfs = false;
        assert!(!stream_up_keepalive_enabled(&cfg, false, true));
        assert!(stream_up_keepalive_enabled(&cfg, true, false));
    }

    #[test]
    fn stream_up_keepalive_interval_in_range() {
        let cfg = XhttpConfig {
            stream_up_secs_from: 1,
            stream_up_secs_to: 3,
            ..Default::default()
        };
        for _ in 0..50 {
            let secs = cfg.stream_up_keepalive_interval().as_secs();
            assert!((1..=3).contains(&secs), "间隔应落在 [1,3]，实际 {secs}");
        }
    }

    #[tokio::test]
    async fn hub_stream_up_chunk_flows_to_down() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "stream-up".into(),
            max_buffered_posts: 8,
            ..Default::default()
        };
        let hub = XhttpHub::new(cfg);
        hub.push_stream_chunk("s", b"abc".to_vec()).await.unwrap();
        hub.push_stream_chunk("s", b"def".to_vec()).await.unwrap();
        let mut rx = hub.open_down("s").await.expect("down receiver");
        let mut got = Vec::new();
        while got.len() < 6 {
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                Ok(Some(chunk)) => got.extend_from_slice(&chunk),
                _ => break,
            }
        }
        assert_eq!(got, b"abcdef");
    }

    #[tokio::test]
    async fn hub_stream_up_duplicate_post_conflict() {
        let cfg = XhttpConfig {
            path: "/x".into(),
            mode: "stream-up".into(),
            ..Default::default()
        };
        let hub = std::sync::Arc::new(XhttpHub::new(cfg));
        let slot = std::sync::Arc::new(std::sync::Mutex::new(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))));
        let remote = std::net::SocketAddr::from(([127, 0, 0, 1], 0));

        // 第一条 stream-up POST 长连：保持请求体不结束，CAS 被占用。
        let (a1, mut c1) = tokio::io::duplex(4096);
        let h1 = hub.clone();
        let s1 = slot.clone();
        let t1 = tokio::spawn(async move {
            let _ = h1.handle(a1, &[], remote, &s1).await;
        });
        let pad = "x".repeat(200);
        let head1 = format!(
            "POST /x/sid-dup?x_padding={pad} HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        c1.write_all(head1.as_bytes()).await.unwrap();
        c1.flush().await.unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), c1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
            "首条 POST 应 200，实际 {}",
            String::from_utf8_lossy(&buf[..n])
        );

        // 第二条同会话 POST：CAS 冲突 → 409。
        let (a2, mut c2) = tokio::io::duplex(4096);
        let h2 = hub.clone();
        let s2 = slot.clone();
        let t2 = tokio::spawn(async move {
            let _ = h2.handle(a2, &[], remote, &s2).await;
        });
        let head2 = format!(
            "POST /x/sid-dup?x_padding={pad} HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        c2.write_all(head2.as_bytes()).await.unwrap();
        c2.flush().await.unwrap();
        let n2 = tokio::time::timeout(std::time::Duration::from_secs(2), c2.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 409"),
            "重复 stream-up POST 应 409，实际 {}",
            String::from_utf8_lossy(&buf[..n2])
        );

        drop(c1);
        drop(c2);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t1).await;
        let _ = t2.await;
    }

    #[test]
    fn urlencode_percent_encodes_every_non_unreserved_byte() {
        // 白名单字符原样保留。
        assert_eq!(urlencode("A-z_0.9~-"), "A-z_0.9~-");
        // 空格、/、?、=、& 均被编码（与 query_string 的键值编码一致）。
        assert_eq!(urlencode("/a b?x=1&y=2"), "%2Fa%20b%3Fx%3D1%26y%3D2");
        // 中文按 UTF-8 字节逐字节编码。
        assert_eq!(urlencode("中"), "%E4%B8%AD");
    }

    #[test]
    fn norm_meta_placement_defaults_empty_to_path() {
        assert_eq!(norm_meta_placement(""), PLACEMENT_PATH);
        assert_eq!(norm_meta_placement("query"), "query");
        assert_eq!(norm_meta_placement("header"), "header");
    }

    #[test]
    fn split_cookie_header_extracts_cookies_and_keeps_others() {
        let headers = vec![
            ("Content-Type".to_string(), "text/plain".to_string()),
            ("Cookie".to_string(), "a=1; b=2 ; badpair; c=3".to_string()),
            ("X-Other".to_string(), "v".to_string()),
        ];
        let (rest, cookies) = split_cookie_header(headers);
        // 非 cookie 头原样保留（大小写不敏感匹配 cookie 键）。
        assert_eq!(
            rest,
            vec![
                ("Content-Type".to_string(), "text/plain".to_string()),
                ("X-Other".to_string(), "v".to_string()),
            ]
        );
        // 空白被裁剪，无等号的 pair 被跳过。
        assert_eq!(
            cookies,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string()),
                ("c".to_string(), "3".to_string()),
            ]
        );
        // 空 cookie 头不产生 cookie；cookie 头本身被整体移除（不进入 rest）。
        let (rest, cookies) = split_cookie_header(vec![("cookie".to_string(), "".to_string())]);
        assert!(cookies.is_empty());
        assert!(rest.is_empty());
    }

    #[test]
    fn browser_uri_uses_cfg_host_and_strips_default_ports() {
        let target = HttpTarget {
            path: "/p".to_string(),
            query: vec![("k".to_string(), "v".to_string())],
            ..Default::default()
        };
        // 无 cfg.host：用 server 主机；http 默认 80、https 默认 443 省略端口。
        let cfg = XhttpConfig::default();
        assert_eq!(
            browser_uri(&cfg, &target, "1.2.3.4:80", false),
            "http://1.2.3.4/p?k=v"
        );
        assert_eq!(
            browser_uri(&cfg, &target, "1.2.3.4:443", true),
            "https://1.2.3.4/p?k=v"
        );
        // 非默认端口保留。
        assert_eq!(
            browser_uri(&cfg, &target, "1.2.3.4:8080", false),
            "http://1.2.3.4:8080/p?k=v"
        );
        assert_eq!(
            browser_uri(&cfg, &target, "1.2.3.4:8443", true),
            "https://1.2.3.4:8443/p?k=v"
        );
        // 无端口 server 不拼端口。
        assert_eq!(
            browser_uri(&cfg, &target, "1.2.3.4", false),
            "http://1.2.3.4/p?k=v"
        );
        // cfg.host 非空时覆盖目标主机，但端口仍取自 server。
        let cfg = XhttpConfig {
            host: Some("cdn.example.com".to_string()),
            ..Default::default()
        };
        assert_eq!(
            browser_uri(&cfg, &target, "1.2.3.4:8080", false),
            "http://cdn.example.com:8080/p?k=v"
        );
        // 无 query 时不输出 '?'。
        let noq = HttpTarget {
            path: "/p".to_string(),
            ..Default::default()
        };
        assert_eq!(
            browser_uri(&cfg, &noq, "1.2.3.4:80", false),
            "http://cdn.example.com/p"
        );
    }

    #[test]
    fn head_block_assembles_status_headers_and_tail() {
        let headers = vec![
            ("Content-Length".to_string(), "2".to_string()),
            ("X-A".to_string(), "1".to_string()),
        ];
        let out = head_block("200 OK", &headers, "Connection: close\r\n");
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: 1\r\nConnection: close\r\n\r\n"
        );
        // 空头块也能拼装。
        assert_eq!(
            head_block("404 Not Found", &[], ""),
            "HTTP/1.1 404 Not Found\r\n\r\n"
        );
    }
}

#[cfg(test)]
mod xhttp_config_getters_gap_tests {
    use super::*;

    fn cfg() -> XhttpConfig {
        XhttpConfig::default()
    }

    #[test]
    fn max_post_limit_defaults_and_clamps_lower_bound() {
        let mut c = cfg();
        assert_eq!(c.max_post_limit(), 1_000_000); // to<=0 走默认 1MB
        c.max_post_to = 100_000;
        assert_eq!(c.max_post_limit(), 100_000);
        c.max_post_to = 30; // 低于 64 下限
        assert_eq!(c.max_post_limit(), 64);
        c.max_post_to = -5; // 负数同样走默认
        assert_eq!(c.max_post_limit(), 1_000_000);
        c.max_post_to = 64;
        assert_eq!(c.max_post_limit(), 64);
    }

    #[test]
    fn header_budget_defaults_to_4096_and_passes_through() {
        let mut c = cfg();
        assert_eq!(c.header_budget(), 4096);
        c.server_max_header_bytes = 8192;
        assert_eq!(c.header_budget(), 8192);
        c.server_max_header_bytes = 1; // 无下限钳制，原样返回
        assert_eq!(c.header_budget(), 1);
    }

    #[test]
    fn grpc_content_type_follows_no_grpc_header() {
        let mut c = cfg();
        assert!(c.grpc_content_type()); // 默认写 grpc 头
        c.no_grpc_header = true;
        assert!(!c.grpc_content_type());
    }

    #[test]
    fn max_post_bytes_default_and_random_range_clamped() {
        // 默认 from==to=1_000_000，span=1，结果确定。
        assert_eq!(cfg().max_post_bytes(), 1_000_000);

        let mut c = cfg();
        c.max_post_from = 100;
        c.max_post_to = 200;
        for _ in 0..200 {
            let v = c.max_post_bytes();
            assert!((100..200).contains(&v), "{}", v);
        }

        // 配置上界过小：随机值被 clamp 到 64 下限。
        let mut small = cfg();
        small.max_post_to = 10;
        for _ in 0..50 {
            assert_eq!(small.max_post_bytes(), 64);
        }

        // 超大上界被 clamp 到 8MiB。
        let mut big = cfg();
        big.max_post_from = 8_000_000;
        big.max_post_to = 9_000_000;
        for _ in 0..100 {
            let v = big.max_post_bytes();
            assert!((64..=8 * 1024 * 1024).contains(&v), "{}", v);
        }
    }

    #[test]
    fn min_interval_ms_default_and_random_range() {
        // 默认 from==to=30，确定。
        assert_eq!(cfg().min_interval_ms(), 30);

        let mut c = cfg();
        c.min_interval_from = 10;
        c.min_interval_to = 50;
        for _ in 0..200 {
            let v = c.min_interval_ms();
            assert!((10..50).contains(&v), "{}", v);
        }

        let mut low = cfg();
        low.min_interval_to = 5;
        for _ in 0..50 {
            let v = low.min_interval_ms();
            assert!(v < 5, "{}", v);
        }
    }
}
