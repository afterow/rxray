//! XHTTP transport (`network: "xhttp"`, xray-core `transport/internet/splithttp`).
//!
//! Step 1 of the port: `stream-up` mode over HTTP/1.1. One `POST {path}{session}`
//! whose chunked request body carries the uplink; the chunked response body
//! carries the downlink. xray validates `x_padding` on every request (default
//! range 100..1000, `repeat-x`), so the client appends it to the query string.
//! The value is deliberately *not* sent through `Referer`: when a Referer is
//! present the server also streams `X` keep-alive padding into the response
//! body, which would corrupt the downlink.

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
    /// `mode` from `xhttpSettings`; `stream-one` keeps the session out of the path
    /// and uses the single POST response body as the downlink.
    pub mode: String,
    /// `httpVersion` from `xhttpSettings` ("2" / "3"); empty means HTTP/1.1.
    pub http_version: String,
    /// Where the session / sequence id rides (`sessionPlacement` etc.).
    pub session_placement: String,
    pub session_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    /// `xPaddingBytes` normalized to 100..1000 when unset.
    pub x_padding_from: i32,
    pub x_padding_to: i32,
    pub x_padding_placement: String,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_method: String,
    pub x_padding_obfs: bool,
    /// `uplinkDataPlacement` (body/header/cookie/auto) and its key.
    pub uplink_placement: String,
    pub uplink_key: String,
    /// `uplinkHTTPMethod` (default POST); GET only allowed in packet-up.
    pub uplink_method: String,
    /// `uplinkChunkSize` range for header/cookie payload chunking.
    pub uplink_chunk_from: i32,
    pub uplink_chunk_to: i32,
    /// custom request headers (`headers`)
    pub extra_headers: Vec<(String, String)>,
    /// `noGRPCHeader`: skip `Content-Type: application/grpc` on stream bodies
    pub no_grpc_header: bool,
    /// `noSSEHeader`: server side, skip `Content-Type: text/event-stream`
    pub no_sse_header: bool,
    /// `scMaxEachPostBytes` normalized to 1000000 when unset
    pub max_post_from: i32,
    pub max_post_to: i32,
    /// `scMinPostsIntervalMs` normalized to 30 ms when unset
    pub min_interval_from: i32,
    pub min_interval_to: i32,
    /// `serverMaxHeaderBytes`: cap on the request line + header block a server
    /// accepts. 0 means the official default (4096).
    pub server_max_header_bytes: usize,
    /// `scMaxBufferedPosts`: how many uplinks the client may queue ahead of the
    /// socket before `poll_write` applies back-pressure. 0 means 30.
    pub max_buffered_posts: usize,
    /// `scStreamUpServerSecs`: server-side uplink idle window (seconds). 0/0
    /// means the official default range 20-80; the lower bound is enforced.
    pub stream_up_secs_from: i32,
    pub stream_up_secs_to: i32,
    /// `downloadSettings` 派生出的下载方向配置（官方 `transportConfiguration.DownloadSettings`）。
    /// 只有其中的 `xhttpSettings` 生效：下载方向（GET）用它的 path/host/`xPadding*`，
    /// 上行（POST）仍用本配置。`stream-one` 不允许携带它（批次 270 已对齐报错）。
    pub download: Option<Box<XhttpConfig>>,
    /// 下载方向自己的对端地址（`downloadSettings.address:port`）；None 表示沿用主 server。
    pub peer: Option<String>,
}

/// A concrete xhttp request target: path plus the query/header/cookie carry-ons
/// that xray may use for `session`, `seq` and `x_padding`.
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
    /// `scMaxEachPostBytes` clamped to a sane range (xray default 1 MB).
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

    /// `serverMaxHeaderBytes`: request line + header block budget, default 4096.
    pub fn header_budget(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            4096
        } else {
            self.server_max_header_bytes
        }
    }

    /// `scMaxBufferedPosts`: uplink chunks queued ahead of the socket, default 30.
    pub fn buffered_posts(&self) -> usize {
        if self.max_buffered_posts == 0 {
            30
        } else {
            self.max_buffered_posts
        }
    }

    /// `scStreamUpServerSecs`: idle window for the server-side uplink, default 20-80.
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

    /// Build the request target the way official `FillStreamRequest` /
    /// `FillPacketRequest` + `ApplyMetaToRequest` do.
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

    /// `GetRequestHeaderWithPayload` / `GetRequestCookiesWithPayload`: base64url
    /// the payload and split it into `key-0`, `key-1`... headers or `key_0`
    /// cookies, each chunk sized from `uplinkChunkSize`.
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

    /// Build a packet-up target: like `build_target` but with the uplink payload
    /// carried in headers/cookies when `uplinkDataPlacement` says so.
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

    /// Server side: decode the uplink payload from headers/cookies/body per
    /// `uplinkDataPlacement`. `body` is `None` when the request had no body.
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

    /// xray normalises the path to start and end with `/`.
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
    /// Build an absolute https URI plus the header list for a request.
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

    /// packet-up request line: `(method, uri, headers)` with the payload placed
    /// in headers/cookies when configured, else sent in the body by the caller.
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
        // cookie → header → query。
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

    /// Server side of `ExtractMetaFromRequest` + `ExtractXPaddingFromRequest`.
    /// Returns `(session, seq, padding)` or `None` when padding is invalid.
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

        let padding = if !self.x_padding_obfs {
            if let Some(referer) = headers.get("referer").filter(|r| !r.is_empty()) {
                referer.split_once('?').and_then(|(_, q)| {
                    q.split('&')
                        .filter_map(|kv| kv.split_once('='))
                        .find(|(kk, _)| *kk == "x_padding")
                        .map(|(_, v)| v.to_string())
                })
            } else {
                qget("x_padding")
            }
        } else {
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
            cget(&key)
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
        }?;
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

/// Reads one chunk of a chunked body. Returns `None` on the terminating zero chunk.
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

/// Duplex over one xhttp request: `tx` feeds the request body, `rx` yields response body.
pub struct XhttpStream {
    tx: Option<UnboundedSender<Vec<u8>>>,
    rx: UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    /// Server side: keeps the writer task alive while the stream runs.
    _guard: Option<tokio::task::JoinHandle<()>>,
    /// Client side xmux: counts this tunnel as active on the shared h2 session.
    pool_slot: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    /// Client side `scMaxBufferedPosts`: one slot per uplink chunk that may be
    /// queued ahead of the socket. `poll_write` claims a slot, the writer task
    /// releases it once the chunk hits the wire.
    flow: Option<std::sync::Arc<BufferedPosts>>,
}

/// Slots for `scMaxBufferedPosts`; a plain counter rather than a semaphore so
/// `poll_write` can claim one synchronously and park the task when full.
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

    /// Claim one slot without blocking; false means the buffer is full.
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

    /// Give the slot back after the chunk reached the socket.
    fn release(&self) {
        use std::sync::atomic::Ordering::AcqRel;
        self.queued.fetch_sub(1, AcqRel);
        if let Some(w) = self.waker.lock().unwrap().take() {
            w.wake();
        }
    }

    fn park(&self, cx: &mut Context<'_>) {
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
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

    /// Attribute this tunnel to a shared xmux connection slot.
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
        // `scMaxBufferedPosts`: back-pressure before the chunk enters the queue.
        if let Some(flow) = my.flow.clone() {
            if !flow.try_acquire() {
                flow.park(cx);
                // Re-check after parking so a slot released in between is not lost.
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
    // 官方 26.11.9 的 xhttp 请求头是一套浏览器指纹（与 ws 同源），批次 266 抓包；
    // 顺序遵循 Go `Request.Write`：Host、User-Agent、Transfer-Encoding 在前，
    // 其余按字典序，`Accept-Encoding` / `Connection` 收尾。
    let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36";
    head.push_str(&format!("Host: {host}\r\nUser-Agent: {ua}\r\n"));
    let mut sorted: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut transfer: Option<String> = None;
    for (k, v) in crate::ws::browser_fingerprint_headers("cors", "") {
        if k.starts_with("Sec-WebSocket") {
            continue;
        }
        sorted.insert(k.to_string(), v);
    }
    sorted.insert("Priority".into(), "u=1, i".into());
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
    for (k, v) in &cfg.extra_headers {
        sorted.insert(k.clone(), v.clone());
    }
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

    // The server only flushes its 200 (and any downlink) once the uplink body
    // starts flowing, so the request body writer must run before we wait for
    // the response head.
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

    // The response head only arrives once uplink data starts flowing (the server
    // flushes its 200 together with the first downlink bytes), so it is parsed
    // lazily in the reader task instead of blocking here.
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

/// Server side of `stream-one`: reads one chunked POST and streams both ways.
/// `cfg` supplies `serverMaxHeaderBytes` and `scStreamUpServerSecs`.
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
/// Warning `received "X-Forwarded-For" from <peer> but "sockopt.trustedXForwardedFor" is not configured; ...`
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
    // `invalid padding (<placement>) length:<n>` + 400。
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
    // `scStreamUpServerSecs`: drop the uplink once it goes idle that long.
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

/// `packet-up`: uplink is one POST per chunk (fresh connection each time),
/// downlink is a single long-lived GET.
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
    // `scMaxBufferedPosts` applies here too: one slot per queued chunk.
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

/// `stream-up`: uplink is one POST with a chunked body, downlink is one GET,
/// both keyed by the session id in the path.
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

    // Response head is only flushed once the first body chunk arrives.
    // `scMaxBufferedPosts` bounds how many chunks may sit between the caller and
    // the socket: each accepted chunk burns one permit, each written chunk
    // returns it.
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

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;

struct Session {
    up_tx: UnboundedSender<Vec<u8>>,
    up_rx: AsyncMutex<Option<UnboundedReceiver<Vec<u8>>>>,
}

impl Session {
    fn new() -> Self {
        let (up_tx, up_rx) = unbounded_channel::<Vec<u8>>();
        Session {
            up_tx,
            up_rx: AsyncMutex::new(Some(up_rx)),
        }
    }

    async fn take_rx(&self) -> Option<UnboundedReceiver<Vec<u8>>> {
        self.up_rx.lock().await.take()
    }
}

/// Server-side hub for XHTTP `packet-up` / `stream-up` over HTTP/1.1.
/// Each request arrives on its own TCP connection, so the session id in the
/// path is what glues the uplink POST(s) and the downlink GET together.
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
    sessions: AsyncMutex<HashMap<String, Arc<Session>>>,
}

impl XhttpHub {
    pub fn new(cfg: XhttpConfig) -> Self {
        XhttpHub {
            cfg,
            sessions: AsyncMutex::new(HashMap::new()),
        }
    }

    pub fn cfg(&self) -> &XhttpConfig {
        &self.cfg
    }

    async fn session(&self, id: &str) -> Arc<Session> {
        let mut map = self.sessions.lock().await;
        map.entry(id.to_string())
            .or_insert_with(|| Arc::new(Session::new()))
            .clone()
    }

    /// Push one uplink chunk into a session (packet-up / stream-up / h2 / h3).
    pub async fn push(&self, id: &str, data: Vec<u8>) -> bool {
        self.session(id).await.up_tx.send(data).is_ok()
    }

    /// Take the uplink receiver for a session when its downlink opens.
    pub async fn open_down(&self, id: &str) -> Option<UnboundedReceiver<Vec<u8>>> {
        self.session(id).await.take_rx().await
    }

    /// Handle one HTTP/1.1 request. Returns the duplex stream when the request
    /// was the downlink GET; uplink posts are fully handled in place.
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
        *peer_slot.lock().unwrap() = xff_from_header_map(&headers, trusted, remote);

        // Padding validation + session/seq extraction (`xPadding*` config).
        // 官方服务端：GET 属于下载方向，用 `downloadSettings` 那份 xhttp 配置解析
        // （path 前缀/session placement 可能都与主配置不同）；POST 仍用主配置。
        let meta_cfg: &XhttpConfig = if method == "GET" {
            self.cfg.download.as_deref().unwrap_or(&self.cfg)
        } else {
            &self.cfg
        };
        let (session_id, seq, _padding) = match meta_cfg.extract_meta(&headers, &target) {
            Some(v) => v,
            None => {
                wr.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                wr.flush().await?;
                return Ok(None);
            }
        };
        let path_only = target.split('?').next().unwrap_or("/");

        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        if dbg {
            eprintln!("XDBG server {method} {path_only} seq={seq:?}");
        }
        let sess = self.session(&session_id).await;

        if seq.is_some() && (method == "POST" || method == "GET") {
            // packet-up: payload rides in the body, or in headers/cookies.
            let body = if matches!(self.cfg.uplink_placement(), "body" | "auto") {
                let mut body = Vec::new();
                if let Some(len) = headers
                    .get("content-length")
                    .and_then(|v| v.parse::<usize>().ok())
                {
                    body.resize(len, 0);
                    if len > 0 {
                        rd.read_exact(&mut body).await?;
                    }
                } else {
                    while let Some(chunk) = read_chunk(&mut rd).await? {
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
            if sess.up_tx.send(payload).is_err() {
                wr.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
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
            // stream-up: the request body itself is the uplink.
            wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n").await?;
            wr.flush().await?;
            let up_tx = sess.up_tx.clone();
            // `scStreamUpServerSecs`: close the uplink after that much silence.
            let idle = self.cfg.stream_up_idle();
            tokio::spawn(async move {
                loop {
                    let next = match tokio::time::timeout(idle, read_chunk(&mut rd)).await {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    match next {
                        Ok(Some(data)) => {
                            if up_tx.send(data).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
            });
            return Ok(None);
        }

        if method == "GET" {
            let up_rx = match sess.take_rx().await {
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
            wr.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\n{ct}Cache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n\r\n"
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
            // non-final chunks fill the configured range, the tail may be short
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
        // No further chunks: the 1s `scStreamUpServerSecs` window must end the uplink.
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
}
