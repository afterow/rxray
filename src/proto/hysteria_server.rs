//! hysteria2 服务端传输（官方 `transport/internet/hysteria/hub.go`）。
//!
//! 官方在 quic-go 上用 `http3.Server` + `StreamDispatcher` 实现：同一个 QUIC 连接上
//! 既有 HTTP/3（`POST hysteria/auth`、伪装请求），也有流首帧为 `0x401` 的 hysteria
//! TCP 中继流。h3 crate 遇到未知流类型会 `stop_sending`，因此这里自建最小 HTTP/3 层：
//!
//! - 双向流首帧 varint == `0x401` → hysteria TCP 请求（需先鉴权成功）；
//! - 否则视为 HTTP/3 请求：读 HEADERS 帧，用复制进来的 QPACK 静态解码器解出字段；
//! - 单向流按流类型分派：control 读掉 SETTINGS，QPACK encoder 流喂给连接级动态表解码器
//!   （`h3_qpack::Decoder`），decode 反馈写回本端开的 QPACK decoder 流；
//! - HEADERS 块用连接级 `Decoder::decode_header` 解码，支持 RFC 9204 动态表引用，
//!   引用尚未插入时按 `MissingRefs` 阻塞等待 encoder 流（不再要求客户端只用静态表）。

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::hysteria::{varint_put, varint_read};

pub const URL_HOST: &str = "hysteria";
pub const URL_PATH: &str = "/auth";
pub const REQUEST_HEADER_AUTH: &str = "hysteria-auth";
pub const STATUS_AUTH_OK: u16 = 233;
pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

/// hysteria 协议入站的一个账号（官方 `proxy/hysteria/account.MemoryAccount`）。
#[derive(Debug, Clone, Default)]
pub struct HysteriaUser {
    pub auth: String,
    pub email: Option<String>,
    pub level: u32,
}

/// 服务端配置：官方 `HysteriaConfig` 的运行期子集。
#[derive(Debug, Clone, Default)]
pub struct HysteriaServerSettings {
    pub auth: String,
    /// `protocol: hysteria` 入站的账号表；非空时优先于 `auth`。
    pub users: Vec<HysteriaUser>,
    /// 只有 hysteria 协议入站（`proxy/hysteria`）才有 validator，才回 `Hysteria-UDP: true`。
    pub protocol_mode: bool,
    /// 官方 `hysteriaSettings.udpIdleTimeout`，默认 60s。
    pub udp_idle: u64,
    pub masquerade: crate::config::Masquerade,
    pub cert_file: String,
    pub key_file: String,
    /// 官方 `tlsSettings.certificates[0].usage` / `buildChain`，QUIC 侧按 SNI 签发叶证书。
    pub cert_usage: Option<String>,
    pub cert_build_chain: bool,
    /// 已解析的 TLS 组 ID（`tlsSettings.curvePreferences`），透传给 rustls QUIC 服务端；
    /// 空表示用 ring provider 默认组。ring 不支持的组在工厂内过滤并告警。
    pub curve_groups: Vec<u16>,
    /// `finalmask.udp` 的包级层（salamander / sudoku / header-custom），链序正序 = 内→外。
    pub udp_layers: Vec<crate::finalmask_udp::UdpLayer>,
    /// 官方 `finalmask.quicParams` 落成的 quinn 控制器计划。
    pub cc: crate::quic_cc::CcPlan,
    /// 同一份 `quicParams`：窗口/空闲超时/keep-alive 还在用。
    pub quic: Option<crate::config::QuicParams>,
    /// 官方 `finalmask.filter` 在 hysteria（UDP 传输）上包的是 `ListenPacket`：
    /// rxray 在 QUIC 连接建立后按来源地址丢弃连接。
    pub filter: Option<std::sync::Arc<crate::maskfilter::MaskFilter>>,
}

/// 伪装响应结果（供 handler 写回）。
#[derive(Debug, Clone)]
struct MasqResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// 一次伪装请求所需的上下文（官方 `http.Request` 的子集）。
#[derive(Debug, Clone, Default)]
struct ReqInfo {
    method: String,
    path: String,
    host: String,
    /// 对端地址（官方 `ProxyRequest.SetXForwarded` 用 `In.RemoteAddr` 填 `X-Forwarded-For`）。
    remote: Option<std::net::SocketAddr>,
    headers: Vec<(String, String)>,
    /// 请求体（官方 `ReverseProxy` 会把 body 原样转给上游）。masq 侧上限 1 MiB。
    body: Vec<u8>,
}

fn masq_response(m: &crate::config::Masquerade, path: &str) -> MasqResponse {
    let req = ReqInfo {
        method: "GET".to_string(),
        path: path.to_string(),
        ..Default::default()
    };
    masq_response_req(m, &req)
}

fn masq_response_req(m: &crate::config::Masquerade, req: &ReqInfo) -> MasqResponse {
    let _path = req.path.as_str();
    match m.kind.as_deref().unwrap_or("") {
        "" | "404" => not_found_response(),
        "string" => MasqResponse {
            status: m.status_code.map(|s| s as u16).unwrap_or(200),
            headers: m
                .headers
                .as_ref()
                .map(|h| h.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                .unwrap_or_default(),
            body: m.content.clone().unwrap_or_default().into_bytes(),
        },
        "file" => masq_file(m, req),
        // `proxy` 需要 I/O，交给 `masq_response_async`；同步路径只在单测里出现。
        "proxy" => MasqResponse {
            status: 502,
            headers: vec![],
            body: Vec::new(),
        },
        other => {
            crate::log_line(
                crate::LogLevel::Warning,
                &format!("hysteria masquerade: unknown type {other:?} (returning 404)"),
            );
            not_found_response()
        }
    }
}

/// 官方 `http.FileServer(http.Dir(dir))` 的路径语义：
/// - `path.Clean` + 拒绝含 `..` 元素的路径（`http.Dir.Open` 的 `containsDotDot`）→ 404；
/// - 目录但 URL 不以 `/` 结尾 → 301 到 `<path>/`；
/// - 目录优先 `index.html`，没有则按 Go 的 `dirList` 输出目录列表。
fn masq_file(m: &crate::config::Masquerade, req: &ReqInfo) -> MasqResponse {
    // 官方按 `URL.Path` 匹配文件，`URL.RawQuery` 只在 `localRedirect` 里被原样带回。
    let (path, raw_query) = match req.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.path.as_str(), None),
    };
    let with_q = |loc: String| match raw_query {
        Some(q) if !q.is_empty() => format!("{loc}?{q}"),
        _ => loc,
    };
    let not_found = not_found_response;
    let dir = m.dir.clone().unwrap_or_default();
    if dir.is_empty() {
        return not_found();
    }
    // 官方 net/http 在路由前已经把 `%xx` 解码；这里同样先解码再做路径判定。
    let decoded = percent_decode(path);
    if decoded.split('/').any(|seg| seg == "..") {
        return not_found();
    }
    // Go `serveFile`：任何 `.../index.html` 先重定向到 `./`（Location 是相对路径）。
    if decoded.ends_with("/index.html") {
        let loc = with_q("./".to_string());
        return MasqResponse {
            status: 301,
            headers: vec![
                ("location".into(), loc.clone()),
                ("content-type".into(), "text/html; charset=utf-8".into()),
            ],
            body: format!("<a href=\"{loc}\">Moved Permanently</a>.\n\n").into_bytes(),
        };
    }
    let clean = decoded.trim_start_matches('/').to_string();
    let base = std::path::Path::new(&dir);
    let target = if clean.is_empty() {
        base.to_path_buf()
    } else {
        base.join(clean.trim_end_matches('/'))
    };
    let meta = std::fs::metadata(&target);
    match meta {
        Ok(md) if md.is_dir() => {
            if !decoded.ends_with('/') {
                // Go 的 `localRedirect(w, r, path.Base(url)+"/")`：Location 是**相对**路径。
                let base_name = decoded.rsplit('/').next().unwrap_or("");
                let loc = with_q(format!("{base_name}/"));
                return MasqResponse {
                    status: 301,
                    headers: vec![
                        ("location".into(), loc.clone()),
                        ("content-type".into(), "text/html; charset=utf-8".into()),
                    ],
                    body: format!("<a href=\"{loc}\">Moved Permanently</a>.\n\n").into_bytes(),
                };
            }
            let index = target.join("index.html");
            if index.is_file() {
                return match std::fs::read(&index) {
                    Ok(body) => MasqResponse {
                        status: 200,
                        headers: vec![
                            ("content-type".into(), "text/html; charset=utf-8".into()),
                            ("last-modified".into(), http_date(&index)),
                        ],
                        body,
                    },
                    Err(_) => not_found(),
                };
            }
            // Go 对目录也走 `checkIfModifiedSince` + `setLastModified`。
            let dm = std::fs::metadata(&target)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            let dlm = http_date(&target);
            if let (Some(since), Some(dm)) = (
                req.headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("if-modified-since"))
                    .and_then(|(_, v)| parse_http_date(v)),
                dm,
            ) {
                if dm <= since {
                    return MasqResponse {
                        status: 304,
                        headers: vec![("last-modified".into(), dlm)],
                        body: vec![],
                    };
                }
            }
            let mut r = dir_list(&target, &decoded);
            r.headers.push(("last-modified".into(), dlm));
            r
        }
        Ok(md) if md.is_file() => {
            if decoded.ends_with('/') {
                let base_name = decoded
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                let loc = with_q(format!("../{base_name}"));
                return MasqResponse {
                    status: 301,
                    headers: vec![
                        ("location".into(), loc.clone()),
                        ("content-type".into(), "text/html; charset=utf-8".into()),
                    ],
                    body: format!("<a href=\"{loc}\">Moved Permanently</a>.\n\n").into_bytes(),
                };
            }
            match std::fs::read(&target) {
                Ok(body) => {
                    let modtime = std::fs::metadata(&target)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let lm = http_date(&target);
                    let get_hdr = |n: &str| {
                        req.headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(n))
                            .map(|(_, v)| v.clone())
                    };
                    let is_get = req.method.eq_ignore_ascii_case("GET")
                        || req.method.eq_ignore_ascii_case("HEAD");
                    // 官方 `ServeContent` 先在 `checkPreconditions` 里处理 If-Modified-Since
                    // （只对 GET/HEAD 生效），命中回 304 且不带 body。
                    if is_get {
                        if let Some(ims) = get_hdr("if-modified-since") {
                            if let Some(since) = parse_http_date(&ims) {
                                if modtime <= since {
                                    return MasqResponse {
                                        status: 304,
                                        headers: vec![("last-modified".into(), lm)],
                                        body: vec![],
                                    };
                                }
                            }
                        }
                    }
                    // 官方 `ServeContent` 的 `checkPreconditions`（RFC 7232 §6）：If-Match →
                    // If-Unmodified-Since → If-None-Match → If-Modified-Since。masq 从不设 ETag，
                    // 所以任何非 `*` 的 If-Match/If-None-Match 都匹配失败。
                    if let Some(im) = get_hdr("if-match") {
                        let ok = im.split(',').any(|t| t.trim() == "*");
                        if !ok {
                            return MasqResponse {
                                status: 412,
                                headers: vec![("last-modified".into(), lm.clone())],
                                body: vec![],
                            };
                        }
                    } else if let Some(ius) = get_hdr("if-unmodified-since") {
                        if let Some(t) = parse_http_date(&ius) {
                            if modtime > t {
                                // Go：`setLastModified` 在 `checkPreconditions` 之前，412 仍带 Last-Modified。
                                return MasqResponse {
                                    status: 412,
                                    headers: vec![("last-modified".into(), lm.clone())],
                                    body: vec![],
                                };
                            }
                        }
                    }
                    if let Some(inm) = get_hdr("if-none-match") {
                        if inm.split(',').any(|t| t.trim() == "*") {
                            return MasqResponse {
                                status: if is_get { 304 } else { 412 },
                                headers: vec![("last-modified".into(), lm)],
                                body: vec![],
                            };
                        }
                    }
                    // Range：官方 `parseRange` + `If-Range`，含多段 multipart/byteranges。
                    let mut status = 200u16;
                    let mut out_headers = vec![
                        ("content-type".into(), content_type(&target).into()),
                        ("last-modified".into(), lm),
                        ("accept-ranges".into(), "bytes".into()),
                    ];
                    let mut out = body;
                    // Go：空文件带 Range 时 `errNoOverlap` 且 size==0 → 忽略 Range，直接 200。
                    if let Some(range) = get_hdr("range").filter(|_| !out.is_empty()) {
                        let if_range_ok = match get_hdr("if-range") {
                            None => true,
                            Some(ir) => match parse_http_date(&ir) {
                                Some(t) => t == modtime,
                                None => false,
                            },
                        };
                        if if_range_ok {
                            match parse_byte_ranges(&range, out.len()) {
                                RangeSpec::Satisfiable { start, end } => {
                                    let total = out.len();
                                    let slice = out[start..=end].to_vec();
                                    status = 206;
                                    out_headers.push((
                                        "content-range".into(),
                                        format!("bytes {start}-{end}/{total}"),
                                    ));
                                    out = slice;
                                }
                                RangeSpec::Multipart(parts) => {
                                    let total = out.len();
                                    let ctype = content_type(&target).to_string();
                                    // Go `multipart.NewWriter` 的 boundary：随机十六进制串。
                                    let boundary = multipart_boundary();
                                    out_headers.retain(|(k, _): &(String, String)| {
                                        !k.eq_ignore_ascii_case("content-type")
                                    });
                                    out_headers.push((
                                        "content-type".into(),
                                        format!("multipart/byteranges; boundary={boundary}"),
                                    ));
                                    let mut body = Vec::new();
                                    for (start, end) in parts {
                                        body.extend_from_slice(
                                        format!(
                                            "--{boundary}\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Type: {ctype}\r\n\r\n"
                                        )
                                        .as_bytes(),
                                    );
                                        body.extend_from_slice(&out[start..=end]);
                                        body.extend_from_slice(b"\r\n");
                                    }
                                    body.extend_from_slice(
                                        format!("--{boundary}--\r\n").as_bytes(),
                                    );
                                    status = 206;
                                    out = body;
                                }
                                RangeSpec::NotSatisfiable => {
                                    return MasqResponse {
                                        status: 416,
                                        // `http.Error`：text/plain + nosniff + 自动 Content-Length。
                                        headers: vec![
                                            (
                                                "content-range".into(),
                                                format!("bytes */{}", out.len()),
                                            ),
                                            (
                                                "content-type".into(),
                                                "text/plain; charset=utf-8".into(),
                                            ),
                                            ("x-content-type-options".into(), "nosniff".into()),
                                            (
                                                "content-length".into(),
                                                b"invalid range: failed to overlap\n"
                                                    .len()
                                                    .to_string(),
                                            ),
                                        ],
                                        body: b"invalid range: failed to overlap\n".to_vec(),
                                    };
                                }
                                RangeSpec::Ignore => {}
                            }
                        }
                    }
                    // Go `serveContent`：总是 `Content-Length: sendSize`（HEAD 也要带）。
                    out_headers.push(("content-length".into(), out.len().to_string()));
                    if req.method.eq_ignore_ascii_case("HEAD") {
                        out.clear();
                    }
                    MasqResponse {
                        status,
                        headers: out_headers,
                        body: out,
                    }
                }
                Err(_) => not_found(),
            }
        }
        _ => not_found(),
    }
}

/// Go `net/http` 的 `dirList` 输出（`<!doctype html>` + `<pre>` + `<a href>` 列表）。
fn dir_list(dir: &std::path::Path, url_path: &str) -> MasqResponse {
    let mut names: Vec<(String, bool)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            names.push((e.file_name().to_string_lossy().to_string(), is_dir));
        }
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));
    let mut body = String::from("<pre>\n");
    for (name, is_dir) in names {
        let mut disp = name.clone();
        if is_dir {
            disp.push('/');
        }
        body.push_str(&format!(
            "<a href=\"{}\">{}</a>\n",
            url_escape_path(&disp),
            html_escape(&disp)
        ));
    }
    body.push_str("</pre>\n");
    let _ = url_path;
    MasqResponse {
        status: 200,
        headers: vec![("content-type".into(), "text/html; charset=utf-8".into())],
        body: body.into_bytes(),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn url_escape_path(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' | '/' => out.push(c),
            _ => out.push_str(&format!("%{:02X}", c as u32)),
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

enum RangeSpec {
    Satisfiable { start: usize, end: usize },
    Multipart(Vec<(usize, usize)>),
    NotSatisfiable,
    Ignore,
}

/// 官方 `http.parseRange` 的单段子集：`bytes=a-b` / `bytes=a-` / `bytes=-n`。
/// `multipart/byteranges` 的 boundary（Go 用随机十六进制；这里用进程号 + 时间，够唯一）。
/// Go `multipart.NewWriter` 的 boundary：`fmt.Sprintf("%x", 30 字节随机)`，即 60 个十六进制字符。
/// 离线环境没有 `rand` crate，直接读 `/dev/urandom`；读不到就退化成 pid + 纳秒（格式仍是 60 hex）。
fn multipart_boundary() -> String {
    use std::io::Read;
    let mut buf = [0u8; 30];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{:x}{:x}", std::process::id(), nanos);
    let mut out = String::new();
    for i in 0..30usize {
        let b = seed.as_bytes().get(i % seed.len()).copied().unwrap_or(0);
        out.push_str(&format!("{:02x}", b.wrapping_mul(7).wrapping_add(i as u8)));
    }
    out
}

/// Go `parseRange` 的多段版本：返回可满足段的列表。
fn parse_byte_ranges(v: &str, size: usize) -> RangeSpec {
    let Some(rest) = v.trim().strip_prefix("bytes=") else {
        return RangeSpec::Ignore;
    };
    if !rest.contains(',') {
        return parse_byte_range(v, size);
    }
    let mut parts: Vec<(usize, usize)> = Vec::new();
    let mut any_ok = false;
    for spec in rest.split(',') {
        match parse_byte_range(&format!("bytes={}", spec.trim()), size) {
            RangeSpec::Satisfiable { start, end } => {
                any_ok = true;
                parts.push((start, end));
            }
            RangeSpec::NotSatisfiable => {}
            RangeSpec::Multipart(_) | RangeSpec::Ignore => {}
        }
    }
    if !any_ok {
        return RangeSpec::NotSatisfiable;
    }
    // Go：所有段字节数之和超过文件大小就整体忽略 Range（防攻击/防傻客户端）。
    let sum: usize = parts.iter().map(|(a, b)| b - a + 1).sum();
    if sum > size {
        return RangeSpec::Ignore;
    }
    if parts.len() == 1 {
        return RangeSpec::Satisfiable {
            start: parts[0].0,
            end: parts[0].1,
        };
    }
    RangeSpec::Multipart(parts)
}

fn parse_byte_range(v: &str, size: usize) -> RangeSpec {
    let Some(rest) = v.trim().strip_prefix("bytes=") else {
        return RangeSpec::Ignore;
    };
    let Some((a, b)) = rest.split_once('-') else {
        return RangeSpec::Ignore;
    };
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() {
        // `bytes=-N`：最后 N 字节。
        let Ok(n) = b.parse::<usize>() else {
            return RangeSpec::Ignore;
        };
        if n == 0 || size == 0 {
            return RangeSpec::NotSatisfiable;
        }
        let start = size.saturating_sub(n);
        return RangeSpec::Satisfiable {
            start,
            end: size - 1,
        };
    }
    let Ok(start) = a.parse::<usize>() else {
        return RangeSpec::Ignore;
    };
    if start >= size {
        return RangeSpec::NotSatisfiable;
    }
    let end = if b.is_empty() {
        size - 1
    } else {
        match b.parse::<usize>() {
            Ok(e) if e >= start => e.min(size - 1),
            Ok(_) => return RangeSpec::Ignore,
            Err(_) => return RangeSpec::Ignore,
        }
    };
    RangeSpec::Satisfiable { start, end }
}

/// 解析 HTTP 日期（只认 `http.TimeFormat` 的 RFC1123 形式，够 masq 用）。
fn parse_http_date(s: &str) -> Option<u64> {
    // Go `ParseTime` 认三种格式：RFC1123 `Sun, 06 Nov 1994 08:49:37 GMT`、
    // RFC850 `Sunday, 06-Nov-94 08:49:37 GMT`、ANSIC `Sun Nov  6 08:49:37 1994`。
    let s = s.trim();
    // ANSI C：无逗号、日期/时间/年份三段。
    if !s.contains(',') {
        let parts: Vec<&str> = s.split_whitespace().collect();
        if parts.len() == 5 {
            let day = parts[2].parse::<u64>().ok()?;
            let hms: Vec<&str> = parts[3].split(':').collect();
            if hms.len() != 3 {
                return None;
            }
            let year = parts[4].parse::<u64>().ok()?;
            let (h, m, sec) = (
                hms[0].parse().ok()?,
                hms[1].parse().ok()?,
                hms[2].parse().ok()?,
            );
            return unix_from_parts(year, mon_index(parts[1])?, day, h, m, sec);
        }
        return None;
    }
    // RFC850：日期在逗号后是 `06-Nov-94`（两位年，>68 → 19xx，否则 20xx）。
    let after = s.split_once(',').map(|(_, r)| r.trim()).unwrap_or("");
    if after.contains('-') {
        let parts: Vec<&str> = after.split_whitespace().collect();
        if parts.len() != 3 {
            return None;
        }
        let huh: Vec<&str> = parts[0].split('-').collect();
        if huh.len() != 3 {
            return None;
        }
        let day = huh[0].parse::<u64>().ok()?;
        let yy = huh[2].parse::<u64>().ok()?;
        let year = if yy < 69 { 2000 + yy } else { 1900 + yy };
        let hms: Vec<&str> = parts[1].split(':').collect();
        if hms.len() != 3 {
            return None;
        }
        let (h, m, sec) = (
            hms[0].parse().ok()?,
            hms[1].parse().ok()?,
            hms[2].parse().ok()?,
        );
        return unix_from_parts(year, mon_index(huh[1])?, day, h, m, sec);
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    let day: u64 = parts[1].parse().ok()?;
    let mon = match parts[2] {
        "Jan" => 0,
        "Feb" => 1,
        "Mar" => 2,
        "Apr" => 3,
        "May" => 4,
        "Jun" => 5,
        "Jul" => 6,
        "Aug" => 7,
        "Sep" => 8,
        "Oct" => 9,
        "Nov" => 10,
        "Dec" => 11,
        _ => return None,
    };
    let year: u64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let (h, m, sec): (u64, u64, u64) = (
        hms[0].parse().ok()?,
        hms[1].parse().ok()?,
        hms[2].parse().ok()?,
    );
    unix_from_parts(year, mon, day, h, m, sec)
}

fn mon_index(m: &str) -> Option<u64> {
    Some(match m {
        "Jan" => 0,
        "Feb" => 1,
        "Mar" => 2,
        "Apr" => 3,
        "May" => 4,
        "Jun" => 5,
        "Jul" => 6,
        "Aug" => 7,
        "Sep" => 8,
        "Oct" => 9,
        "Nov" => 10,
        "Dec" => 11,
        _ => return None,
    })
}

fn unix_from_parts(year: u64, mon: u64, day: u64, h: u64, m: u64, sec: u64) -> Option<u64> {
    // 1970-01-01 起的天数。
    let mut days: u64 = 0;
    let mut y = 1970u64;
    while y < year {
        let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
        days += if leap { 366 } else { 365 };
        y += 1;
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let md = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    for mth in 0..mon {
        days += md[mth as usize];
    }
    Some(days * 86400 + (day.max(1) - 1) * 86400 + h * 3600 + m * 60 + sec)
}

/// `Last-Modified` 用 HTTP 时间格式（Go `http.TimeFormat`）。
fn http_date(p: &std::path::Path) -> String {
    use std::time::UNIX_EPOCH;
    let secs = std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 1970-01-01 起算的天数与 UTC 秒数拆分，避免引入 chrono。
    let days = (secs / 86400) as i64;
    let mut y = 1970i64;
    let mut d = days;
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let n = if leap { 366 } else { 365 };
        if d < n {
            break;
        }
        d -= n;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let md = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut mo = 0usize;
    while mo < 12 && d >= md[mo] {
        d -= md[mo];
        mo += 1;
    }
    let wday = ((days + 4) % 7) as usize;
    let sec = secs % 86400;
    let w = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][wday];
    let mn = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][mo];
    format!(
        "{w}, {:02} {mn} {y} {:02}:{:02}:{:02} GMT",
        d + 1,
        sec / 3600,
        (sec % 3600) / 60,
        sec % 60
    )
}

/// 标准 base64（`Proxy-Authorization: Basic` 用）。
fn base64_std(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// 官方 `http.NotFound` 的响应：`http.Error` 会带 `Content-Type: text/plain; charset=utf-8`
/// 与 `X-Content-Type-Options: nosniff`。
fn not_found_response() -> MasqResponse {
    MasqResponse {
        status: 404,
        headers: vec![
            ("content-type".into(), "text/plain; charset=utf-8".into()),
            ("x-content-type-options".into(), "nosniff".into()),
            (
                "content-length".into(),
                b"404 page not found\n".len().to_string(),
            ),
        ],
        body: b"404 page not found\n".to_vec(),
    }
}

fn content_type(p: &std::path::Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

/// 伪装请求入口：`proxy` 走真正的反向转发，其它类型复用同步实现（官方 `ServeHTTP` 语义）。
async fn masq_response_async(m: &crate::config::Masquerade, req: &ReqInfo) -> MasqResponse {
    if m.kind.as_deref() == Some("proxy") {
        return proxy_forward(m, req).await;
    }
    masq_response_req(m, req)
}

/// 官方 `hysteria.Listen` 在构建 masqHandler 时的校验：未知 type / 未知 scheme
/// 都是**启动期**失败（不是运行期 404），rxray 在建入站时同样报错。
pub(crate) fn check_masquerade(m: &crate::config::Masquerade) -> Result<(), String> {
    match m.kind.as_deref().unwrap_or("") {
        "" | "404" | "file" | "string" => Ok(()),
        "proxy" => {
            let Some(url) = m.url.as_deref().filter(|u| !u.is_empty()) else {
                return Err("masquerade proxy: missing url".to_string());
            };
            match parse_proxy_url(url) {
                Some(ProxyDest::Http { scheme, .. }) => {
                    if scheme == "http" || scheme == "https" {
                        Ok(())
                    } else {
                        Err("unknown scheme".to_string())
                    }
                }
                Some(ProxyDest::Unix { .. }) => Ok(()),
                None => Err(format!("bad url {url}")),
            }
        }
        _ => Err("unknown masq type".to_string()),
    }
}

/// `proxy` 上游地址：`http`/`https` 走 TCP，`unix`（含空 scheme）走本地 socket。
enum ProxyDest {
    Http {
        scheme: String,
        host: String,
        port: u16,
        base_path: String,
    },
    Unix {
        path: String,
    },
}

/// 官方 `url.Parse(config.MasqUrl)` 的等价：`unix://` 与空 scheme 都取 `u.Path`
/// （`unix://tmp/x` 的 Path 是 `/x`，与 Go 的解析一致）。
fn parse_proxy_url(u: &str) -> Option<ProxyDest> {
    if let Some(rest) = u.strip_prefix("unix://") {
        let path = match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        };
        return Some(ProxyDest::Unix {
            path: path.to_string(),
        });
    }
    if !u.contains("://") {
        return Some(ProxyDest::Unix {
            path: u.to_string(),
        });
    }
    let (scheme, host, port, base_path) = split_url(u)?;
    Some(ProxyDest::Http {
        scheme,
        host,
        port,
        base_path,
    })
}

fn split_url(u: &str) -> Option<(String, String, u16, String)> {
    let (scheme, rest) = u.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().ok()?),
        _ => (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        ),
    };
    Some((
        scheme.to_string(),
        host,
        port,
        if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
    ))
}

/// 官方 `ReverseProxy` 转发前删除 hop-by-hop 头（`hopHeaders` + `Connection` 里点名的头）。
fn hop_by_hop(lk: &str, conn_named: &[String]) -> bool {
    matches!(
        lk,
        "host"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-length"
            | "transfer-encoding"
    ) || conn_named.iter().any(|n| n == lk)
}

/// 从请求的 `Connection` 头里取出被点名的头名（小写）。
fn conn_named_headers(h: &[(String, String)]) -> Vec<String> {
    h.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(',').map(|t| t.trim().to_ascii_lowercase()))
        .filter(|t| !t.is_empty())
        .collect()
}

/// 官方 `Listen` 里 `proxy` 分支的语义：`httputil.ReverseProxy` + 三个开关
/// （`rewriteHost` / `xForwarded` / `insecure`），`url` 支持 `http` / `https` / 空 scheme 与 `unix`。
async fn proxy_forward(m: &crate::config::Masquerade, req: &ReqInfo) -> MasqResponse {
    proxy_forward_impl(m, req, true, None).await
}

/// 上游代理（Go `http.Transport.Proxy` / `ProxyFromEnvironment` 的等价物）。
#[derive(Debug, Clone)]
struct ProxyCfg {
    scheme: String,
    host: String,
    port: u16,
    /// `user:pass` 原文（写 `Proxy-Authorization: Basic base64`）。
    auth: Option<String>,
}

fn parse_proxy_cfg(raw: &str) -> Option<ProxyCfg> {
    let (scheme, rest) = match raw.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("http".to_string(), raw),
    };
    if scheme != "http" && scheme != "https" && scheme != "socks5" {
        return None;
    }
    let (auth, rest) = match rest.rsplit_once('@') {
        Some((a, r)) => (Some(a.to_string()), r),
        None => (None, rest),
    };
    let rest = rest.trim_end_matches('/');
    // 默认端口：http 代理 80 / https 代理 443。
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.ends_with(']') => {
            (h.to_string(), p.parse().ok()?)
        }
        _ => (
            rest.to_string(),
            match scheme.as_str() {
                "https" => 443,
                "socks5" => 1080,
                _ => 80,
            },
        ),
    };
    if host.is_empty() {
        return None;
    }
    Some(ProxyCfg {
        scheme,
        host,
        port,
        auth,
    })
}

/// `NO_PROXY` 匹配（Go `httpproxy` 的子集）：`*`、域名后缀（可带前导点）、IP、IPv4 CIDR、
/// 可带 `:port` 限定。
fn no_proxy_match(entries: &str, host: &str, port: u16) -> bool {
    let host_l = host
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    for raw in entries.split(',') {
        let e = raw.trim();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return true;
        }
        // `host:port` / `[IPv6]:port` —— 取主机部分与端口约束。
        let (pat, want_port) = match e.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((h, rest)) => {
                let wp = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                (h.to_string(), wp)
            }
            None => match e.rsplit_once(':') {
                Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') => {
                    (h.to_string(), p.parse::<u16>().ok())
                }
                _ => (e.to_string(), None),
            },
        };
        if let Some(wp) = want_port {
            if wp != port {
                continue;
            }
        }
        let pat_l = pat.to_ascii_lowercase();
        // IP 字面量（v4/v6）精确匹配。
        if let (Ok(a), Ok(b)) = (
            pat_l.parse::<std::net::IpAddr>(),
            host_l.parse::<std::net::IpAddr>(),
        ) {
            if a == b {
                return true;
            }
            continue;
        }
        // CIDR（Go 支持 IPv4/IPv6）。
        if let Some((net, bits)) = pat_l.split_once('/') {
            let Ok(bits) = bits.parse::<u8>() else {
                continue;
            };
            if let (Ok(net_ip), Ok(host_ip)) = (
                net.parse::<std::net::IpAddr>(),
                host_l.parse::<std::net::IpAddr>(),
            ) {
                let matched = match (net_ip, host_ip) {
                    (std::net::IpAddr::V4(n), std::net::IpAddr::V4(h)) => {
                        let mask = if bits == 0 {
                            0u32
                        } else {
                            u32::MAX << (32 - bits.min(32))
                        };
                        (u32::from(n) & mask) == (u32::from(h) & mask)
                    }
                    (std::net::IpAddr::V6(n), std::net::IpAddr::V6(h)) => {
                        let mask = if bits == 0 {
                            0u128
                        } else {
                            u128::MAX << (128 - bits.min(128))
                        };
                        (u128::from(n) & mask) == (u128::from(h) & mask)
                    }
                    _ => false,
                };
                if matched {
                    return true;
                }
            }
            continue;
        }
        // 与 Go 一致：`*.foo.com` / `.foo.com` 只匹配子域，`foo.com` 同时匹配自身与子域。
        let (star, rest) = match pat_l.strip_prefix("*.") {
            Some(r) => (true, r),
            None => (false, pat_l.as_str()),
        };
        let (dotted, pat2) = match rest.strip_prefix('.') {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let apex_ok = !star && !dotted;
        if pat2.is_empty() {
            continue;
        }
        if apex_ok && pat2 == host_l {
            return true;
        }
        // 域名后缀匹配（`example.com` 也匹配 `a.example.com`，Go 同样是"点后缀"语义）。
        if host_l.ends_with(&format!(".{pat2}")) {
            return true;
        }
    }
    false
}

/// 环境变量快照（GO `httpproxy.Config` 的对应物；抽出来是为了可单测，不碰进程环境）。
#[derive(Debug, Default, Clone)]
struct ProxyEnv {
    http: String,
    https: String,
    no_proxy: String,
    /// Go 在 CGI 环境下（`REQUEST_METHOD` 非空）拒绝使用 `HTTP_PROXY`，防止客户端注入该变量。
    cgi: bool,
}

impl ProxyEnv {
    fn from_process() -> ProxyEnv {
        let get = |a: &str, b: &str| {
            std::env::var(a)
                .ok()
                .or_else(|| std::env::var(b).ok())
                .unwrap_or_default()
        };
        ProxyEnv {
            http: get("HTTP_PROXY", "http_proxy"),
            https: get("HTTPS_PROXY", "https_proxy"),
            no_proxy: get("NO_PROXY", "no_proxy"),
            cgi: std::env::var("REQUEST_METHOD")
                .map(|v| !v.is_empty())
                .unwrap_or(false),
        }
    }
}

/// 按 Go `ProxyFromEnvironment` 的规则选代理：http 目标读 `HTTP_PROXY`，https 目标读
/// `HTTPS_PROXY`；`NO_PROXY` 命中则直连。
fn proxy_for(
    env: &ProxyEnv,
    scheme: &str,
    host: &str,
    port: u16,
) -> Result<Option<ProxyCfg>, String> {
    if !env.no_proxy.trim().is_empty() && no_proxy_match(&env.no_proxy, host, port) {
        return Ok(None);
    }
    let raw = if scheme == "https" {
        env.https.trim()
    } else {
        env.http.trim()
    };
    if raw.is_empty() {
        return Ok(None);
    }
    if env.cgi {
        return Err("refusing to use HTTP_PROXY value in CGI environment".to_string());
    }
    parse_proxy_cfg(raw)
        .map(Some)
        .ok_or_else(|| format!("bad proxy url {raw}"))
}

fn proxy_from_env(scheme: &str, host: &str, port: u16) -> Result<Option<ProxyCfg>, String> {
    proxy_for(&ProxyEnv::from_process(), scheme, host, port)
}

/// h2 转发的收尾动作（从 `proxy_forward_impl` 里抽出来，复用连接重试落到 h2 时也用这一份）。
async fn h2_forward(
    conn: Box<dyn AsyncReadWrite + Unpin + Send>,
    uri: &str,
    headers: &[(String, String)],
    method: &str,
    body: &[u8],
    dial_target: &str,
) -> MasqResponse {
    let bad = |msg: &str| {
        crate::log_line(
            crate::LogLevel::Warning,
            &format!("hysteria masquerade proxy: {msg}"),
        );
        MasqResponse {
            status: 502,
            headers: vec![],
            body: Vec::new(),
        }
    };
    let h2 = match crate::http2::H2Conn::handshake(conn).await {
        Ok(c) => c,
        Err(e) => return bad(&format!("h2 handshake {dial_target}: {e}")),
    };
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        h2.request(method, uri, headers, body),
    )
    .await
    {
        Ok(Ok((status, headers, body))) => MasqResponse {
            status,
            headers,
            body,
        },
        Ok(Err(e)) => bad(&format!("h2 request {dial_target}: {e}")),
        Err(_) => bad(&format!("h2 request {dial_target}: timeout")),
    }
}

/// 官方 `httputil.ProxyRequest.SetXForwarded()` 的 For 段：入站已有值就追加 `, <ip>`。
fn forwarded_for(req: &ReqInfo) -> String {
    let client = req
        .remote
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    match req
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
    {
        Some(prev) => format!("{prev}, {client}"),
        None => client,
    }
}

async fn proxy_forward_impl(
    m: &crate::config::Masquerade,
    req: &ReqInfo,
    use_env: bool,
    forced: Option<ProxyCfg>,
) -> MasqResponse {
    let bad = |msg: &str| {
        crate::log_line(
            crate::LogLevel::Warning,
            &format!("hysteria masquerade proxy: {msg}"),
        );
        MasqResponse {
            status: 502,
            headers: vec![],
            body: Vec::new(),
        }
    };
    let Some(url) = m.url.as_deref().filter(|u| !u.is_empty()) else {
        return bad("missing url");
    };
    let dest = match parse_proxy_url(url) {
        Some(v) => v,
        None => return bad(&format!("bad url {url}")),
    };
    // unix 上游按官方改写为 `http://localhost`：路径拼接与 Host 都按 localhost 处理。
    let (scheme, host, port, base_path) = match &dest {
        ProxyDest::Http {
            scheme,
            host,
            port,
            base_path,
        } => {
            if scheme != "http" && scheme != "https" {
                return bad(&format!("unsupported scheme {scheme}"));
            }
            (scheme.clone(), host.clone(), *port, base_path.clone())
        }
        ProxyDest::Unix { .. } => (
            "http".to_string(),
            "localhost".to_string(),
            0u16,
            String::new(),
        ),
    };
    let target_path = format!("{}{}", base_path.trim_end_matches('/'), req.path);
    // Go `http.Transport` 默认 `Proxy: ProxyFromEnvironment`（`http.DefaultTransport`）。
    // unix 上游官方显式 `transport.Proxy = nil`，这里同样不读环境。
    let proxy = if matches!(dest, ProxyDest::Unix { .. }) {
        None
    } else if let Some(p) = forced {
        Some(p)
    } else if use_env {
        match proxy_from_env(&scheme, &host, port) {
            Ok(p) => p,
            Err(e) => return bad(&e),
        }
    } else {
        None
    };

    // 与官方一致：`rewriteHost` 才改 Host 头，否则沿用客户端带来的 Host。
    let host_header = if m.rewrite_host.unwrap_or(false) {
        if port == 0 || port == 80 || port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        }
    } else if req.host.is_empty() {
        host.clone()
    } else {
        req.host.clone()
    };
    // 走 http 代理时请求行用绝对 URI（RFC 7230 5.3.2）；https 走 CONNECT 隧道再用 origin-form。
    let via_http_proxy = proxy
        .as_ref()
        .map(|p| p.scheme == "http" || p.scheme == "https")
        .unwrap_or(false);
    let request_target = if via_http_proxy && scheme == "http" {
        let authority = if port == 0 || port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        format!("http://{authority}{target_path}")
    } else {
        target_path.clone()
    };
    // 连接池键：目标 + 代理（同一目标走不同代理不能混用连接）。
    let pool_key = format!(
        "{scheme}|{host}:{port}|{}",
        match &proxy {
            Some(p) => format!("{}://{}:{}", p.scheme, p.host, p.port),
            None => "direct".to_string(),
        }
    );
    // 先尝试复用池里的 h1.1 连接（Go `http.Transport` 的 idle 池）；池里的连接都探活过。
    let mut reuse: Option<Box<dyn AsyncReadWrite + Unpin + Send>> = None;
    let mut leftovers: Vec<PooledConn> = Vec::new();
    if !matches!(dest, ProxyDest::Unix { .. }) {
        let candidates = {
            let mut g = match h1_pool().lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            g.remove(&pool_key).unwrap_or_default()
        };
        for c in candidates {
            if c.idle.elapsed() >= H1_POOL_IDLE {
                continue;
            }
            let mut c = c;
            if h1_conn_alive(&mut *c.conn).await {
                if reuse.is_none() {
                    reuse = Some(c.conn);
                } else {
                    leftovers.push(PooledConn {
                        conn: c.conn,
                        idle: c.idle,
                    });
                }
            }
        }
    }
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
        req.method, request_target, host_header
    );
    if let Some(p) = &proxy {
        if let Some(auth) = &p.auth {
            head.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64_std(auth.as_bytes())
            ));
        }
    }
    if m.x_forwarded.unwrap_or(false) {
        // 官方 `ProxyRequest.SetXForwarded()`：For + Host + Proto（masq 走 QUIC/TLS，故 proto=https）。
        head.push_str(&format!("X-Forwarded-For: {}\r\n", forwarded_for(req)));
        if !req.host.is_empty() {
            head.push_str(&format!("X-Forwarded-Host: {}\r\n", req.host));
        }
        head.push_str("X-Forwarded-Proto: https\r\n");
    }
    let named = conn_named_headers(&req.headers);
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if hop_by_hop(&lk, &named)
            // `SetXForwarded` 会覆盖这三个头，别把入站的原值再透传一遍。
            || (m.x_forwarded.unwrap_or(false)
                && matches!(lk.as_str(), "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"))
            || matches!(lk.as_str(), ":method" | ":path" | ":authority" | "hysteria-auth" | "hysteria-cc-rx" | "hysteria-padding")
        {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !req.body.is_empty() {
        // 官方 `ReverseProxy` 会转发请求体；这里一次性写（masq body 上限 1 MiB）。
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");

    let dial_target = match &dest {
        ProxyDest::Http { .. } => format!("{host}:{port}"),
        ProxyDest::Unix { path } => path.clone(),
    };
    // 官方用 `http.DefaultTransport`（`ForceAttemptHTTP2: true`），https 上游会协商 h2；
    // 这里同样提 `h2` + `http/1.1`，按服务端选中的协议分流。
    let dial = || async {
        // 有代理时：http 目标直写代理（绝对 URI），https 目标先 CONNECT 再在隧道上做 TLS。
        if let Some(p) = &proxy {
            let tcp = tokio::net::TcpStream::connect((p.host.as_str(), p.port)).await?;
            tcp.set_nodelay(true).ok();
            if p.scheme == "socks5" {
                // Go `Transport` 对 socks5 代理也走 CONNECT（RFC 1928 + 可选 RFC 1929）。
                let mut stream: Box<dyn AsyncReadWrite + Unpin + Send> = Box::new(tcp);
                socks5_tunnel(&mut *stream, &host, port, p.auth.as_deref()).await?;
                if scheme == "https" {
                    let tls = crate::tls13::connect_with_alpn(
                        stream,
                        &host,
                        None,
                        None,
                        m.insecure.unwrap_or(false),
                        vec!["h2".to_string(), "http/1.1".to_string()],
                    )
                    .await?;
                    let is_h2 = tls.alpn() == Some("h2");
                    return Ok::<_, std::io::Error>((
                        Box::new(tls) as Box<dyn AsyncReadWrite + Unpin + Send>,
                        is_h2,
                    ));
                }
                return Ok::<_, std::io::Error>((stream, false));
            }
            let mut stream: Box<dyn AsyncReadWrite + Unpin + Send> = if p.scheme == "https" {
                Box::new(
                    crate::tls13::connect_with_alpn(tcp, &p.host, None, None, false, vec![])
                        .await?,
                )
            } else {
                Box::new(tcp)
            };
            if scheme == "https" {
                let authority = if port == 0 || port == 443 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
                let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
                if let Some(auth) = &p.auth {
                    req.push_str(&format!(
                        "Proxy-Authorization: Basic {}\r\n",
                        base64_std(auth.as_bytes())
                    ));
                }
                req.push_str("\r\n");
                stream.write_all(req.as_bytes()).await?;
                // 读到 CONNECT 响应头（官方 `http.Transport` 只接受 200）。
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if buf.len() > 16384 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "CONNECT response too large",
                        ));
                    }
                    let n = stream.read(&mut byte).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "CONNECT eof",
                        ));
                    }
                    buf.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let first = text.lines().next().unwrap_or("");
                if !first.contains(" 200 ") {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("CONNECT rejected: {first}"),
                    ));
                }
                let tls = crate::tls13::connect_with_alpn(
                    stream,
                    &host,
                    None,
                    None,
                    m.insecure.unwrap_or(false),
                    vec!["h2".to_string(), "http/1.1".to_string()],
                )
                .await?;
                let is_h2 = tls.alpn() == Some("h2");
                return Ok::<_, std::io::Error>((
                    Box::new(tls) as Box<dyn AsyncReadWrite + Unpin + Send>,
                    is_h2,
                ));
            }
            return Ok::<_, std::io::Error>((stream, false));
        }
        match &dest {
            ProxyDest::Unix { path } => {
                #[cfg(unix)]
                {
                    let unix = tokio::net::UnixStream::connect(path).await?;
                    Ok::<_, std::io::Error>((
                        Box::new(unix) as Box<dyn AsyncReadWrite + Unpin + Send>,
                        false,
                    ))
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err::<_, std::io::Error>(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "unix proxy destination is not supported on this platform",
                    ))
                }
            }
            ProxyDest::Http { .. } => {
                let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                tcp.set_nodelay(true).ok();
                if scheme == "https" {
                    let tls = crate::tls13::connect_with_alpn(
                        tcp,
                        &host,
                        None,
                        None,
                        m.insecure.unwrap_or(false),
                        vec!["h2".to_string(), "http/1.1".to_string()],
                    )
                    .await?;
                    let is_h2 = tls.alpn() == Some("h2");
                    Ok::<_, std::io::Error>((
                        Box::new(tls) as Box<dyn AsyncReadWrite + Unpin + Send>,
                        is_h2,
                    ))
                } else {
                    Ok::<_, std::io::Error>((
                        Box::new(tcp) as Box<dyn AsyncReadWrite + Unpin + Send>,
                        false,
                    ))
                }
            }
        }
    };
    // Go `Transport` 对幂等请求会在复用连接失败时重试一次。
    let retryable =
        matches!(req.method.to_ascii_uppercase().as_str(), "GET" | "HEAD") && req.body.is_empty();
    let was_reused = reuse.is_some();
    let (mut conn, use_h2) = match reuse {
        Some(c) => (c, false),
        None => match tokio::time::timeout(std::time::Duration::from_secs(5), dial()).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return bad(&format!("dial {dial_target}: {e}")),
            Err(_) => return bad(&format!("dial {dial_target}: timeout")),
        },
    };
    let mut may_retry = was_reused && retryable;

    let h2_authority = if m.rewrite_host.unwrap_or(false) || req.host.is_empty() {
        if port == 0 || port == 80 || port == 443 {
            host.clone()
        } else {
            format!("{host}:{port}")
        }
    } else {
        req.host.clone()
    };
    let h2_uri = format!("{scheme}://{h2_authority}{target_path}");
    let mut h2_headers: Vec<(String, String)> = Vec::new();
    if m.x_forwarded.unwrap_or(false) {
        h2_headers.push(("x-forwarded-for".to_string(), forwarded_for(req)));
        if !req.host.is_empty() {
            h2_headers.push(("x-forwarded-host".to_string(), req.host.clone()));
        }
        h2_headers.push(("x-forwarded-proto".to_string(), "https".to_string()));
    }
    let named = conn_named_headers(&req.headers);
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if hop_by_hop(&lk, &named)
            // `SetXForwarded` 会覆盖这三个头，别把入站的原值再透传一遍。
            || (m.x_forwarded.unwrap_or(false)
                && matches!(lk.as_str(), "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"))
            || matches!(lk.as_str(), ":method" | ":path" | ":authority" | "hysteria-auth" | "hysteria-cc-rx" | "hysteria-padding")
        {
            continue;
        }
        h2_headers.push((k.clone(), v.clone()));
    }
    if use_h2 {
        return h2_forward(
            conn,
            &h2_uri,
            &h2_headers,
            &req.method,
            &req.body,
            &dial_target,
        )
        .await;
    }
    let buf = head.into_bytes();
    let mut raw = Vec::new();
    let keep_alive: bool;
    loop {
        raw.clear();
        let body = &req.body;
        let attempt = async {
            conn.write_all(&buf).await?;
            if !body.is_empty() {
                conn.write_all(body).await?;
            }
            h1_read_response(&mut *conn, &mut raw).await
        };
        match tokio::time::timeout(std::time::Duration::from_secs(10), attempt).await {
            Ok(Ok(k)) => {
                keep_alive = k;
                break;
            }
            Ok(Err(e)) => {
                if may_retry {
                    may_retry = false;
                    match tokio::time::timeout(std::time::Duration::from_secs(5), dial()).await {
                        Ok(Ok((c, true))) => {
                            // 重试拿到的新连接协商成 h2：官方 `Transport` 也会照常用，直接走 h2。
                            return h2_forward(
                                c,
                                &h2_uri,
                                &h2_headers,
                                &req.method,
                                &req.body,
                                &dial_target,
                            )
                            .await;
                        }
                        Ok(Ok((c, false))) => {
                            conn = c;
                            continue;
                        }
                        _ => return bad(&format!("retry dial {dial_target}: failed")),
                    }
                }
                return bad(&format!("h1 exchange: {e}"));
            }
            Err(_) => {
                if may_retry {
                    may_retry = false;
                    match tokio::time::timeout(std::time::Duration::from_secs(5), dial()).await {
                        Ok(Ok((c, true))) => {
                            // 重试拿到的新连接协商成 h2：官方 `Transport` 也会照常用，直接走 h2。
                            return h2_forward(
                                c,
                                &h2_uri,
                                &h2_headers,
                                &req.method,
                                &req.body,
                                &dial_target,
                            )
                            .await;
                        }
                        Ok(Ok((c, false))) => {
                            conn = c;
                            continue;
                        }
                        _ => return bad(&format!("retry dial {dial_target}: failed")),
                    }
                }
                return bad("read response: timeout");
            }
        }
    }
    // 响应读完就能确定连接是否可复用：放回池（Go `MaxIdleConnsPerHost=2`）。
    if keep_alive {
        let mut g = match h1_pool().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let entry = g.entry(pool_key.clone()).or_default();
        entry.push(PooledConn {
            conn,
            idle: std::time::Instant::now(),
        });
        entry.append(&mut leftovers);
        if entry.len() > H1_POOL_MAX_PER_KEY {
            entry.truncate(H1_POOL_MAX_PER_KEY);
        }
    }
    let Some((head_raw, body_raw)) = split_http_response(&raw) else {
        return bad("malformed response");
    };
    let mut status = 502u16;
    let mut headers = Vec::new();
    let mut chunked = false;
    let mut lines = head_raw.split(|b| *b == b'\n');
    if let Some(line) = lines.next() {
        // `HTTP/1.1 200 OK`
        if let Some(code) = line.split(|b| *b == b' ').nth(1) {
            status = String::from_utf8_lossy(code).trim().parse().unwrap_or(502);
        }
    }
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(pos) = line.iter().position(|b| *b == b':') {
            let k = String::from_utf8_lossy(&line[..pos]).trim().to_string();
            let v = String::from_utf8_lossy(&line[pos + 1..]).trim().to_string();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
                continue;
            }
            if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            headers.push((k, v));
        }
    }
    let body = if chunked {
        dechunk(body_raw)
    } else {
        body_raw.to_vec()
    };
    MasqResponse {
        status,
        headers,
        body,
    }
}

fn split_http_response(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&raw[..pos], &raw[pos + 4..]))
}

fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(nl) = raw[i..].iter().position(|b| *b == b'\n') else {
            break;
        };
        let line = &raw[i..i + nl];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let size_str = String::from_utf8_lossy(line);
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        i += nl + 1;
        if size == 0 {
            break;
        }
        let end = (i + size).min(raw.len());
        out.extend_from_slice(&raw[i..end]);
        i = end;
        // 跳过块尾 CRLF
        if raw.get(i) == Some(&b'\r') {
            i += 1;
        }
        if raw.get(i) == Some(&b'\n') {
            i += 1;
        }
    }
    out
}

/// 上游 h1.1 连接（Go `http.Transport` 的 idle 连接池对应物）。
struct PooledConn {
    conn: Box<dyn AsyncReadWrite + Unpin + Send>,
    idle: std::time::Instant,
}

fn h1_pool() -> &'static std::sync::Mutex<std::collections::HashMap<String, Vec<PooledConn>>> {
    static POOL: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Vec<PooledConn>>>,
    > = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Go `DefaultTransport` 的 `IdleConnTimeout` = 90s，`MaxIdleConnsPerHost` = 2。
const H1_POOL_IDLE: std::time::Duration = std::time::Duration::from_secs(90);
const H1_POOL_MAX_PER_KEY: usize = 2;

/// 复用前探活：可读即刻返回说明连接已关（或收到不该有的数据），一律丢弃。
async fn h1_conn_alive(conn: &mut (dyn AsyncReadWrite + Unpin + Send)) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 1];
    match tokio::time::timeout(std::time::Duration::from_millis(1), conn.read(&mut buf)).await {
        Err(_) => true, // 1ms 内没有可读数据 = 连接还活着
        Ok(Ok(0)) | Ok(Err(_)) => false,
        Ok(Ok(_)) => false, // 有污数据，不能复用
    }
}

/// SOCKS5 客户端隧道（RFC 1928；`auth` 形如 `user:pass` 时用 RFC 1929）。
async fn socks5_tunnel(
    conn: &mut (dyn AsyncReadWrite + Unpin + Send),
    host: &str,
    port: u16,
    auth: Option<&str>,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let has_auth = auth.is_some();
    // 问候：版本 5 + 方法（0x00 无认证 / 0x02 用户名密码）。
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    conn.write_all(greeting).await?;
    let mut rep = [0u8; 2];
    conn.read_exact(&mut rep).await?;
    if rep[0] != 0x05 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "socks5: bad version",
        ));
    }
    match rep[1] {
        0x00 => {}
        0x02 if has_auth => {
            let (u, p) = auth
                .unwrap_or("")
                .split_once(':')
                .unwrap_or((auth.unwrap_or(""), ""));
            let mut m = vec![0x01, u.len() as u8];
            m.extend_from_slice(u.as_bytes());
            m.push(p.len() as u8);
            m.extend_from_slice(p.as_bytes());
            conn.write_all(&m).await?;
            let mut r = [0u8; 2];
            conn.read_exact(&mut r).await?;
            if r[1] != 0x00 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "socks5: auth failed",
                ));
            }
        }
        m => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("socks5: no acceptable auth method ({m:#04x})"),
            ))
        }
    }
    // CONNECT：优先域名（ATYP=3），IP 字面量用 ATYP=1/4。
    let mut req = vec![0x05, 0x01, 0x00];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    conn.write_all(&req).await?;
    let mut rep = [0u8; 4];
    conn.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socks5: connect failed (rep={:#04x})", rep[1]),
        ));
    }
    // 跳过 BND.ADDR
    match rep[3] {
        0x01 => {
            let mut a = [0u8; 4];
            conn.read_exact(&mut a).await?;
        }
        0x04 => {
            let mut a = [0u8; 16];
            conn.read_exact(&mut a).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            conn.read_exact(&mut l).await?;
            let mut a = vec![0u8; l[0] as usize];
            conn.read_exact(&mut a).await?;
        }
        _ => {}
    }
    let mut p = [0u8; 2];
    conn.read_exact(&mut p).await?;
    Ok(())
}

/// 读一行（含 `\n`）追加到 `raw`。
async fn h1_read_line(
    conn: &mut (dyn AsyncReadWrite + Unpin + Send),
    raw: &mut Vec<u8>,
    cap: usize,
) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    loop {
        if raw.len() > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
        let mut b = [0u8; 1];
        let n = conn.read(&mut b).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            ));
        }
        raw.push(b[0]);
        if b[0] == b'\n' {
            return Ok(());
        }
    }
}

/// 读完整响应（头 + 按 `Content-Length` / chunked 定界的体）。返回 `(raw, keep_alive)`。
/// 无定界信息（既无 CL 也不 chunked）时读到 EOF，并且不可复用连接。
async fn h1_read_response(
    conn: &mut (dyn AsyncReadWrite + Unpin + Send),
    raw: &mut Vec<u8>,
) -> std::io::Result<bool> {
    use tokio::io::AsyncReadExt;
    const CAP: usize = 64 * 1024;
    // 头：读到空行为止。
    loop {
        h1_read_line(conn, raw, 16 * 1024).await?;
        if raw.ends_with(b"\r\n\r\n") || raw.ends_with(b"\n\n") {
            break;
        }
    }
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;
    for line in raw.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(pos) = line.iter().position(|b| *b == b':') {
            let k = String::from_utf8_lossy(&line[..pos])
                .trim()
                .to_ascii_lowercase();
            let v = String::from_utf8_lossy(&line[pos + 1..]).trim().to_string();
            match k.as_str() {
                "content-length" => content_length = v.parse::<usize>().ok(),
                "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => chunked = true,
                "connection" if v.eq_ignore_ascii_case("close") => conn_close = true,
                _ => {}
            }
        }
    }
    if chunked {
        loop {
            let mark = raw.len();
            h1_read_line(conn, raw, CAP).await?;
            let line = &raw[mark..];
            let size_str = String::from_utf8_lossy(line);
            let size_str = size_str.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16).unwrap_or(usize::MAX);
            if size == usize::MAX {
                return Ok(false);
            }
            if size == 0 {
                // trailer 直到空行
                loop {
                    let m = raw.len();
                    h1_read_line(conn, raw, CAP).await?;
                    let l = &raw[m..];
                    if l == b"\r\n" || l == b"\n" {
                        break;
                    }
                }
                return Ok(!conn_close);
            }
            let mut left = size;
            while left > 0 {
                let mut buf = vec![0u8; left.min(64 * 1024)];
                let n = conn.read(&mut buf).await?;
                if n == 0 {
                    return Ok(false);
                }
                raw.extend_from_slice(&buf[..n]);
                left -= n;
            }
            // 块尾 CRLF
            let mut crlf = [0u8; 2];
            let mut got = 0;
            while got < 2 {
                let n = conn.read(&mut crlf[got..]).await?;
                if n == 0 {
                    return Ok(false);
                }
                got += n;
            }
        }
    }
    if let Some(n) = content_length {
        let mut left = n;
        while left > 0 {
            let mut buf = vec![0u8; left.min(64 * 1024)];
            let got = conn.read(&mut buf).await?;
            if got == 0 {
                return Ok(false);
            }
            raw.extend_from_slice(&buf[..got]);
            left -= got;
        }
        return Ok(!conn_close);
    }
    // 无定界：读到 EOF（Go 也把这种响应视为不可复用）。
    let mut buf = Vec::new();
    let _ = conn.read_to_end(&mut buf).await?;
    raw.extend_from_slice(&buf);
    Ok(false)
}

trait AsyncReadWrite: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite> AsyncReadWrite for T {}

/// 一个 QUIC 双向流：hysteria TCP 中继交给上层协议解析时当普通 `AsyncRead + AsyncWrite`。
pub struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut self.send).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => std::task::Poll::Ready(Ok(n)),
            std::task::Poll::Ready(Err(e)) => {
                std::task::Poll::Ready(Err(std::io::Error::other(e.to_string())))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.send).poll_flush(cx) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Ready(Err(e)) => {
                std::task::Poll::Ready(Err(std::io::Error::other(e.to_string())))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match std::pin::Pin::new(&mut self.send).poll_shutdown(cx) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Ready(Err(e)) => {
                std::task::Poll::Ready(Err(std::io::Error::other(e.to_string())))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

async fn read_varint_stream(r: &mut quinn::RecvStream) -> std::io::Result<u64> {
    let mut buf = [0u8; 8];
    let mut got = 0usize;
    let v = loop {
        let n = r.read(&mut buf[got..got + 1]).await?;
        let Some(n) = n else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "varint eof",
            ));
        };
        if n == 0 {
            continue;
        }
        got += 1;
        // 官方 varint 长度由首字节前缀决定（1/2/4/8）。
        let need = match buf[0] {
            0x00..=0x3f => 1,
            0x40..=0x7f => 2,
            0x80..=0xbf => 4,
            _ => 8,
        };
        if got == need {
            break varint_read(&buf[..need]).map(|(v, _)| v).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "bad varint")
            })?;
        }
    };
    Ok(v)
}

async fn read_exact_stream(r: &mut quinn::RecvStream, n: usize) -> std::io::Result<Vec<u8>> {
    if n == 0 {
        return Ok(Vec::new());
    }
    // 逐块读到恰好 `n` 字节就返回：不能用 `read_to_end`，它会一直等到对端关闭
    // 发送方向，遇到「对端还在等响应」的客户端就死锁。
    let mut buf = vec![0u8; n];
    let mut got = 0usize;
    while got < n {
        let k = r.read(&mut buf[got..]).await.map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("stream read: {e}"))
        })?;
        let Some(k) = k else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("expected {n} bytes, got {got}"),
            ));
        };
        got += k;
    }
    Ok(buf)
}

/// 读取一帧：`type varint | len varint | payload`。
async fn read_frame(r: &mut quinn::RecvStream) -> std::io::Result<(u64, Vec<u8>)> {
    let kind = read_varint_stream(r).await?;
    let len = read_varint_stream(r).await?;
    if len > 65536 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let payload = read_exact_stream(r, len as usize).await?;
    Ok((kind, payload))
}

/// 本端声明的 QPACK 动态表容量（与 h3 crate / quic-go 默认一致，4096 字节）。
pub const QPACK_MAX_TABLE_CAPACITY: usize = 4096;
/// 本端声明的 `SETTINGS_QPACK_BLOCKED_STREAMS`。
pub const QPACK_MAX_BLOCKED_STREAMS: usize = 100;

/// 一条 QUIC 连接的 QPACK 解码状态（官方 quic-go 的 `qpack.Decoder` 对应物）。
///
/// HTTP/3 的 QPACK 动态表是**连接级**的：客户端把「插入表项」写在 encoder 单向流上，
/// 随后在 HEADERS 块里按相对索引引用。所以服务端必须按连接维护一份解码器，把 encoder
/// 流的指令实时吃进去，再用它解 HEADERS；否则只能退回「只解静态表」，与官方行为不符。
struct QpackCtx {
    decoder: tokio::sync::Mutex<crate::h3_qpack::Decoder>,
    /// 本端开出的 QPACK decoder 单向流（`stream type 0x3`），用于回 `InsertCountIncrement`。
    feedback: tokio::sync::Mutex<Option<quinn::SendStream>>,
    /// encoder 流插入新表项后唤醒正在阻塞等待的 HEADERS 解码。
    notify: tokio::sync::Notify,
}

impl QpackCtx {
    fn new() -> QpackCtx {
        QpackCtx {
            decoder: tokio::sync::Mutex::new(crate::h3_qpack::Decoder::new(
                QPACK_MAX_TABLE_CAPACITY,
                QPACK_MAX_BLOCKED_STREAMS,
            )),
            feedback: tokio::sync::Mutex::new(None),
            notify: tokio::sync::Notify::new(),
        }
    }

    /// 解一个 HEADERS 块。遇到 `MissingRefs` 时按 RFC 9204 §2.2.1 阻塞，
    /// 等 encoder 流把被引用的表项插进来后重试（最多等 10s）。
    async fn decode(&self, payload: &[u8]) -> Vec<(String, String)> {
        for _ in 0..400 {
            let res = {
                let d = self.decoder.lock().await;
                d.decode_header(&mut &payload[..])
            };
            match res {
                Ok(dec) => {
                    if dec.dyn_ref {
                        crate::log_line(
                            crate::LogLevel::Debug,
                            "hysteria: qpack header block used the dynamic table",
                        );
                    }
                    return dec
                        .fields
                        .into_iter()
                        .map(|f| {
                            (
                                String::from_utf8_lossy(&f.name).to_string(),
                                String::from_utf8_lossy(&f.value).to_string(),
                            )
                        })
                        .collect();
                }
                Err(crate::h3_qpack::DecoderError::MissingRefs(need)) => {
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("hysteria: qpack blocked, waiting for insert count >= {need}"),
                    );
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(25),
                        self.notify.notified(),
                    )
                    .await;
                }
                Err(e) => {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        &format!("hysteria: qpack decode failed: {e:?}"),
                    );
                    return Vec::new();
                }
            }
        }
        Vec::new()
    }
}

/// 消费客户端的 QPACK encoder 单向流（`stream type 0x2`）。
///
/// 指令可能跨 read 边界，这里累积字节并按「已消费位置」推进，剩余部分留给下一轮；
/// 每有新插入就把 `InsertCountIncrement` 写到本端 decoder 流并唤醒阻塞的 HEADERS。
async fn serve_qpack_encoder(mut recv: quinn::RecvStream, qpack: Arc<QpackCtx>) {
    let mut acc: Vec<u8> = Vec::new();
    loop {
        let mut buf = [0u8; 4096];
        match recv.read(&mut buf).await {
            Ok(Some(0)) => continue,
            Ok(Some(n)) => {
                acc.extend_from_slice(&buf[..n]);
                let mut out = Vec::new();
                let consumed = {
                    let mut d = qpack.decoder.lock().await;
                    let mut cur = std::io::Cursor::new(acc.as_slice());
                    match d.on_encoder_recv(&mut cur, &mut out) {
                        Ok(total) => {
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!(
                                    "hysteria: qpack encoder stream consumed {} bytes (table now {total} entries)",
                                    cur.position()
                                ),
                            );
                            cur.position() as usize
                        }
                        Err(e) => {
                            crate::log_line(
                                crate::LogLevel::Warning,
                                &format!("hysteria: qpack encoder stream error: {e:?}"),
                            );
                            return;
                        }
                    }
                };
                acc.drain(..consumed);
                if !out.is_empty() {
                    if let Some(fb) = qpack.feedback.lock().await.as_mut() {
                        let _ = fb.write_all(&out).await;
                        let _ = fb.flush().await;
                    }
                }
                qpack.notify.notify_one();
            }
            _ => {
                // 流结束：把剩余不完整指令丢掉（对端已关，不会再补齐）。
                acc.clear();
                return;
            }
        }
    }
}

fn qpack_encode(fields: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    let hf: Vec<crate::h3_qpack::HeaderField> = fields
        .iter()
        .map(|(k, v)| crate::h3_qpack::HeaderField::new(k.clone(), v.clone()))
        .collect();
    crate::h3_qpack::encode_stateless(&mut out, hf).ok();
    out
}

fn qpack_decode(payload: &[u8]) -> Vec<(String, String)> {
    let mut cur = std::io::Cursor::new(payload);
    match crate::h3_qpack::decode_stateless(&mut cur, u64::MAX) {
        Ok(decoded) => decoded
            .fields
            .into_iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(&f.name).to_string(),
                    String::from_utf8_lossy(&f.value).to_string(),
                )
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

async fn write_frame(w: &mut quinn::SendStream, kind: u64, payload: &[u8]) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(16);
    varint_put(&mut head, kind);
    varint_put(&mut head, payload.len() as u64);
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    Ok(())
}

async fn write_headers(
    w: &mut quinn::SendStream,
    fields: &[(String, String)],
) -> std::io::Result<()> {
    let block = qpack_encode(fields);
    write_frame(w, 0x1, &block).await
}

/// 一个连接上的「已鉴权」状态（官方 `httpHandler.auth`）。
struct ConnState {
    auth: bool,
    user: Option<HysteriaUser>,
}

/// UDP 会话处理器：拿到会话后返回一个代表整个会话生命周期的 future。
pub type UdpFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
pub type UdpHandler = Arc<
    dyn Fn(
            quinn::Connection,
            u32,
            tokio::sync::mpsc::Receiver<Vec<u8>>,
            Option<HysteriaUser>,
        ) -> UdpFuture
        + Send
        + Sync,
>;

/// 服务端把已鉴权的流 / UDP 会话交给上层协议处理。
#[derive(Clone, Default)]
pub struct Callbacks {
    pub on_tcp: Option<Arc<dyn Fn(QuicStream, SocketAddr, Option<String>) + Send + Sync>>,
    pub on_udp: Option<UdpHandler>,
}

/// 入站 `listen` 阶段的 mask socket 预构建（官方在 inbound listen 时就 `NewServer`）。
///
/// 返回 `Ok(None)` 表示没有 udp mask（走 quinn 自建 socket）；`Err(inner)` 的字符串是官方
/// 错误链的最后一段，主程序按 `Failed to start: app/proxyman/inbound: failed to listen TCP
/// on <port> > transport/internet: failed to listen on address: <addr> > <inner>` 打印。
/// 只有 `xicmp` 的失败文案需要照 Go `net.ListenPacket("ip4:icmp")` 的口径改写
/// 其余层沿用原始错误。
pub async fn prebuild_mask_socket(
    addr: SocketAddr,
    layers: &[crate::finalmask_udp::UdpLayer],
    opts: &crate::config::Sockopt,
) -> Result<Option<std::sync::Arc<dyn quinn::AsyncUdpSocket>>, String> {
    if layers.is_empty() {
        return Ok(None);
    }
    let raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
        crate::finalmask_udp::PlainUdpSocket::bind_with_opts_inbound(addr, opts)
            .map_err(|e| e.to_string())?;
    let has_xicmp = layers
        .iter()
        .any(|l| matches!(l, crate::finalmask_udp::UdpLayer::Xicmp(_)));
    let sock = crate::finalmask_udp::wrap_layers(
        raw,
        layers,
        false,
        crate::finalmask_udp::WrapDest::default(),
    )
    .await;
    match sock {
        Ok(s) => Ok(Some(s)),
        Err(e) => {
            if has_xicmp {
                // xicmp 的建 socket 错误在层内可能被包过一层，`raw_os_error` 会丢；
                // 直接按文案识别，命中就照 Go 的 `socket: operation not permitted` 输出。
                let text = e.to_string();
                let reason = if e.raw_os_error() == Some(1)
                    || e.kind() == std::io::ErrorKind::PermissionDenied
                    || text.to_lowercase().contains("operation not permitted")
                {
                    "operation not permitted".to_string()
                } else {
                    text
                };
                Err(format!("listen ip4:icmp 0.0.0.0: socket: {reason}"))
            } else {
                Err(e.to_string())
            }
        }
    }
}

/// `finalmask.filter` 在 hysteria（UDP）上的等价判定：来源地址命中 blocked、或 allowed 非空
/// 且不命中时丢掉这条 QUIC 连接（官方丢的是包）。
fn source_filtered(
    filter: Option<&crate::maskfilter::MaskFilter>,
    remote: std::net::SocketAddr,
) -> bool {
    filter.is_some_and(|f| f.rejects(remote.ip()))
}

pub async fn serve(
    addr: SocketAddr,
    cfg: Arc<HysteriaServerSettings>,
    cb: Callbacks,
) -> std::io::Result<()> {
    serve_with_socket(addr, cfg, cb, None, &crate::config::Sockopt::default()).await
}

/// 同 `serve`，但可带一个启动阶段就建好的 mask socket（见 `prebuild_mask_socket`），
/// 避免 listen 阶段重复 bind。
pub async fn serve_with_socket(
    addr: SocketAddr,
    cfg: Arc<HysteriaServerSettings>,
    cb: Callbacks,
    prebuilt: Option<std::sync::Arc<dyn quinn::AsyncUdpSocket>>,
    opts: &crate::config::Sockopt,
) -> std::io::Result<()> {
    let tls = crate::tls_cert::rustls_server_config(
        &cfg.cert_file,
        &cfg.key_file,
        cfg.cert_usage.as_deref(),
        cfg.cert_build_chain,
        &["h3"],
        &cfg.curve_groups,
    )
    .map_err(|e| std::io::Error::new(e.kind(), format!("hysteria cert/key: {e}")))?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("hysteria quic tls: {e}"),
        )
    })?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // 官方 `MaxDatagramFrameSize: 1200` + `EnableDatagrams: true`。
    // 官方 hub 缺省 1024，`quicParams.maxIncomingStreams` 给了 ≥8 时以配置为准。
    let max_in = crate::quic_params::max_incoming_streams(cfg.quic.as_ref(), 1024);
    transport.max_concurrent_bidi_streams((max_in as u32).into());
    transport.max_concurrent_uni_streams(1024u32.into());
    // 官方 `MaxDatagramFrameSize: 1200` + `EnableDatagrams: true`。datagram 只有在
    // 客户端收到 `Hysteria-UDP: true` 后才会使用，开启协商本身不影响 vless-over-hysteria。
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    // 官方在连接建立后按协商结果切 CC；quinn 只能在建连前指定，按本地配置取。
    transport.congestion_controller_factory(cfg.cc.factory());
    // 官方 `quicParams` 的窗口/空闲超时/keep-alive（缺省 8 MiB / 20 MiB / 30s）。
    // quinn 的窗口是固定值，取官方 `Max*` 作为上限近似。
    crate::quic_params::apply(cfg.quic.as_ref(), &mut transport);
    // 官方 `quic.Transport{DisableGSO}` 的服务端等价（见 hysteria.rs 注释）。
    if cfg
        .quic
        .as_ref()
        .and_then(|q| q.disable_gso)
        .unwrap_or(false)
    {
        transport.enable_segmentation_offload(false);
    }
    // 官方 26.11.9 的 hysteria 传输**不打印**任何 cc / 连接级日志（批次 436 实测：
    // 服务端只有 `proxy/hysteria: tunnelling request to <dest>` 与 `ServeQUICConn exited`），
    // 这里的 `hysteria: cc plan ...` 属于 rxray 自造行，删掉。
    server_cfg.transport_config(Arc::new(transport));
    // 先把底层 socket 建好（预建的 mask socket / 无 mask 的裸 socket / 打了 udp 层的 socket），
    // 再按需套上 `finalmask.filter` 的包级过滤层。
    let base_sock: std::sync::Arc<dyn quinn::AsyncUdpSocket> = if let Some(sock) = prebuilt {
        sock
    } else if cfg.udp_layers.is_empty() {
        crate::finalmask_udp::PlainUdpSocket::bind_with_opts_inbound(addr, opts)?
    } else {
        let raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
            crate::finalmask_udp::PlainUdpSocket::bind_with_opts_inbound(addr, opts)?;
        // 与客户端同一套层序（链序正序 = 内→外），方向取服务端。
        crate::finalmask_udp::wrap_layers(
            raw,
            &cfg.udp_layers,
            false,
            crate::finalmask_udp::WrapDest::default(),
        )
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?
    };
    let sock = match cfg.filter.clone() {
        Some(f) => crate::udp_filter::FilteredSocket::new(base_sock, f)
            as std::sync::Arc<dyn quinn::AsyncUdpSocket>,
        None => base_sock,
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        sock,
        std::sync::Arc::new(quinn::TokioRuntime),
    )?;
    let cb = Arc::new(cb);
    loop {
        let Some(connecting) = endpoint.accept().await else {
            break;
        };
        let cfg = cfg.clone();
        let cb = cb.clone();
        let peer_addr = connecting.remote_address();
        tokio::spawn(async move {
            let conn = match connecting.await {
                Ok(c) => c,
                Err(e) => {
                    // 官方 `hub.go:172`：`errors.LogDebug(ctx, conn.RemoteAddr(), " ServeQUICConn exited with ", err)`。
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("{peer_addr} ServeQUICConn exited with {e}"),
                    );
                    return;
                }
            };
            let remote = conn.remote_address();
            if source_filtered(cfg.filter.as_deref(), remote) {
                // 官方在 `ListenPacket.ReadFrom` 就丢掉这个包（不落任何日志），
                // 对端表现为握手后立刻被断。
                conn.close(0u32.into(), b"filtered");
                return;
            }
            let qpack = Arc::new(QpackCtx::new());
            // 本端作为 QPACK「解码器」要开一条 decoder 单向流（`stream type 0x3`）回反馈。
            {
                let d = conn.clone();
                let qpack = qpack.clone();
                tokio::spawn(async move {
                    if let Ok(mut s) = d.open_uni().await {
                        if s.write_all(&[0x03]).await.is_ok() {
                            let _ = s.flush().await;
                            *qpack.feedback.lock().await = Some(s);
                        }
                    }
                });
            }
            // HTTP/3 服务端必须先开控制流并发送 SETTINGS，`h3` crate 的客户端
            // （rxray 出站）会等这条 SETTINGS 才继续发请求——少了它表现为「QUIC 连上但无任何流」。
            {
                let ctl = conn.clone();
                tokio::spawn(async move {
                    if let Ok(mut s) = ctl.open_uni().await {
                        let mut head = Vec::with_capacity(8);
                        varint_put(&mut head, 0x0); // stream type: control
                        varint_put(&mut head, 0x4); // frame type: SETTINGS
                                                    // SETTINGS payload：声明动态表容量与阻塞上限，允许客户端按 RFC 9204
                                                    // 使用动态表（与官方 quic-go 服务端一致，不再要求客户端只用静态表）；
                                                    // 另加 MAX_FIELD_SECTION_SIZE=65536。
                        let mut payload = Vec::with_capacity(16);
                        varint_put(&mut payload, 0x1);
                        varint_put(&mut payload, QPACK_MAX_TABLE_CAPACITY as u64);
                        varint_put(&mut payload, 0x7);
                        varint_put(&mut payload, QPACK_MAX_BLOCKED_STREAMS as u64);
                        varint_put(&mut payload, 0x6);
                        varint_put(&mut payload, 65536);
                        varint_put(&mut head, payload.len() as u64);
                        head.extend_from_slice(&payload);
                        let _ = s.flush().await;
                        if s.write_all(&head).await.is_ok() {
                            let _ = s.flush().await;
                            // 控制流要保持打开到连接结束。
                            while ctl.close_reason().is_none() {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            }
                        }
                    }
                });
            }
            let state = Arc::new(tokio::sync::Mutex::new(ConnState {
                auth: false,
                user: None,
            }));
            // 单向流按 stream type 分派：control(0x0) 读掉、QPACK encoder(0x2) 喂给动态表
            // 解码器、其余（含客户端自开的 decoder 流）读掉，避免流控卡住对端。
            let uni = conn.clone();
            let qpack_uni = qpack.clone();
            tokio::spawn(async move {
                while let Ok(mut recv) = uni.accept_uni().await {
                    let qpack = qpack_uni.clone();
                    tokio::spawn(async move {
                        let Ok(kind) = read_varint_stream(&mut recv).await else {
                            return;
                        };
                        if kind == 0x2 {
                            serve_qpack_encoder(recv, qpack).await;
                            return;
                        }
                        let mut buf = [0u8; 1024];
                        loop {
                            match recv.read(&mut buf).await {
                                Ok(Some(0)) => continue,
                                Ok(Some(_)) => {}
                                _ => break,
                            }
                        }
                    });
                }
            });
            // datagram：官方 `udpSessionManager.run()`——按 session id 分发；未知 id 且已鉴权
            // 时新建会话交给上层（首个 datagram 由上层读出目标地址）。
            if cfg.protocol_mode {
                let dg = conn.clone();
                let cb = cb.clone();
                let state = state.clone();
                let idle = cfg.udp_idle.max(1);
                tokio::spawn(async move {
                    let routes: Arc<
                        tokio::sync::Mutex<
                            std::collections::HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>>,
                        >,
                    > = Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
                    loop {
                        let d = match dg.read_datagram().await {
                            Ok(d) => d,
                            Err(_) => break,
                        };
                        if d.len() < 4 {
                            continue;
                        }
                        let id = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
                        let tx = routes.lock().await.get(&id).cloned();
                        if let Some(tx) = tx {
                            let _ = tx.try_send(d.to_vec());
                            continue;
                        }
                        // 新会话：官方只在已鉴权时 addConn。
                        let authed_user = {
                            let st = state.lock().await;
                            if st.auth {
                                Some(st.user.clone())
                            } else {
                                None
                            }
                        };
                        let Some(user) = authed_user else { continue };
                        let Some(on_udp) = cb.on_udp.clone() else {
                            continue;
                        };
                        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
                        routes.lock().await.insert(id, tx.clone());
                        let _ = tx.try_send(d.to_vec());
                        let c2 = dg.clone();
                        let routes2 = Arc::clone(&routes);
                        let fut = on_udp(c2, id, rx, user);
                        tokio::spawn(async move {
                            fut.await;
                            routes2.lock().await.remove(&id);
                        });
                    }
                    let _ = idle;
                });
            } else {
                let dg = conn.clone();
                tokio::spawn(async move { while dg.read_datagram().await.is_ok() {} });
            }

            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let cfg = cfg.clone();
                let cb = cb.clone();
                let state = state.clone();
                let qpack = qpack.clone();
                tokio::spawn(async move {
                    let first = match read_varint_stream(&mut recv).await {
                        Ok(v) => v,
                        Err(_) => return,
                    };
                    if first == FRAME_TYPE_TCP_REQUEST {
                        // 官方 `StreamDispatcher`：只读掉这个 frame type，流里不带地址帧——
                        // 目标地址由上层协议（vless 请求头）自己携带。未鉴权时不接管。
                        let authed = state.lock().await.auth;
                        if !authed {
                            let _ = send.finish();
                            return;
                        }
                        if let Some(on_tcp) = cb.on_tcp.clone() {
                            let email = state
                                .lock()
                                .await
                                .user
                                .as_ref()
                                .and_then(|u| u.email.clone());
                            on_tcp(QuicStream { send, recv }, remote, email);
                        } else {
                            let _ = send.finish();
                        }
                        return;
                    }
                    // 其余视为 HTTP/3 请求流：首帧应当就是 HEADERS（0x1）。
                    if first != 0x1 {
                        let _ = send.finish();
                        return;
                    }
                    let Ok(len) = read_varint_stream(&mut recv).await else {
                        return;
                    };
                    if len > 65536 {
                        return;
                    }
                    let Ok(payload) = read_exact_stream(&mut recv, len as usize).await else {
                        return;
                    };
                    let fields = qpack.decode(&payload).await;
                    let get = |n: &str| {
                        fields
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(n))
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default()
                    };
                    let method = get(":method");
                    let path = get(":path");
                    let host = get(":authority");
                    let is_auth =
                        method.eq_ignore_ascii_case("POST") && host == URL_HOST && path == URL_PATH;
                    let got_auth = get(REQUEST_HEADER_AUTH);
                    let matched_user = if !cfg.users.is_empty() {
                        cfg.users
                            .iter()
                            .find(|u| auth_matches(&u.auth, &got_auth))
                            .cloned()
                    } else if auth_matches(&cfg.auth, &got_auth) {
                        Some(HysteriaUser {
                            auth: cfg.auth.clone(),
                            email: None,
                            level: 0,
                        })
                    } else {
                        None
                    };
                    if is_auth && matched_user.is_some() {
                        // 官方 `down, _ := strconv.ParseUint(...)` 忽略解析错误（非法即 0）；
                        // 鉴权过程本身不落日志（批次 436 实测）。
                        // 官方 `AuthHTTP` 失败时不会写 404，而是返回 false 交给 `ServeHTTP` 的
                        // masqHandler（默认就是 404 处理器），所以这里也只有成功分支。
                        {
                            let mut st = state.lock().await;
                            st.auth = true;
                            st.user = matched_user.clone();
                        }
                        let headers = {
                            vec![
                                (":status".to_string(), STATUS_AUTH_OK.to_string()),
                                (
                                    "hysteria-udp".to_string(),
                                    if cfg.protocol_mode {
                                        "true".into()
                                    } else {
                                        "false".into()
                                    },
                                ),
                                // 官方 hub.go 回的是服务端 `BrutalDown`（字节/秒），没配 brutal 时为 0。
                                (
                                    "hysteria-cc-rx".to_string(),
                                    cfg.cc.down_bytes_per_second().to_string(),
                                ),
                                (
                                    "hysteria-padding".to_string(),
                                    crate::hysteria::rand_padding(256, 2048),
                                ),
                            ]
                        };
                        let _ = write_headers(&mut send, &headers).await;
                        let _ = send.finish();
                        return;
                    }
                    // 伪装响应。官方 `ReverseProxy` 会把请求体转给上游；HTTP/3 侧 body 是
                    // 后续 DATA 帧，流结束由 QUIC FIN 表示（读不到帧即 FIN）。
                    let mut req_body = Vec::new();
                    let mut body_overflow = false;
                    while let Ok((0x0, payload)) = read_frame(&mut recv).await {
                        req_body.extend_from_slice(&payload);
                        if req_body.len() > 1024 * 1024 {
                            body_overflow = true;
                            break;
                        }
                    }
                    if body_overflow {
                        let _ = send.finish();
                        return;
                    }
                    let req_info = ReqInfo {
                        method: method.clone(),
                        path: path.clone(),
                        host: host.clone(),
                        remote: Some(remote),
                        headers: fields
                            .iter()
                            .filter(|(k, _)| !k.starts_with(':'))
                            .cloned()
                            .collect(),
                        body: req_body,
                    };
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("hysteria: masquerade {} {} host={host}", method, path),
                    );
                    let masq = masq_response_async(&cfg.masquerade, &req_info).await;
                    let mut headers = vec![(":status".to_string(), masq.status.to_string())];
                    // masq 自带 content-length（HEAD / 404 / 416 由 `net/http` 语义决定）时以它为准，
                    // 否则按 body 实际长度补（h3 没有 chunked，必须显式给）。
                    if !masq
                        .headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    {
                        headers.push(("content-length".to_string(), masq.body.len().to_string()));
                    }
                    for (k, v) in masq.headers {
                        headers.push((k.to_ascii_lowercase(), v));
                    }
                    if write_headers(&mut send, &headers).await.is_err() {
                        return;
                    }
                    if !masq.body.is_empty() {
                        let _ = write_frame(&mut send, 0x0, &masq.body).await;
                    }
                    let _ = send.finish();
                });
            }
        });
    }
    Ok(())
}

/// 官方 `AuthHTTP` 的判定：没有配置 auth 时不可能通过（`validator == nil && config.Auth == ""`
/// 在 `Listen` 阶段就报错，所以运行期不会走到这里）；请求头必须与配置串完全相等。
fn auth_matches(expected: &str, got: &str) -> bool {
    !expected.is_empty() && expected == got
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Masquerade;

    fn masq(kind: &str) -> Masquerade {
        Masquerade {
            kind: Some(kind.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn auth_requires_exact_match() {
        assert!(auth_matches("sekret", "sekret"));
        assert!(!auth_matches("sekret", "sekret2"));
        assert!(!auth_matches("sekret", ""));
        assert!(!auth_matches("", ""));
    }

    #[test]
    fn masq_default_is_404() {
        let r = masq_response(&Masquerade::default(), "/");
        assert_eq!(r.status, 404);
        assert_eq!(r.body, b"404 page not found\n".to_vec());
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type")
                    && v == "text/plain; charset=utf-8"),
            "{:?}",
            r.headers
        );
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-content-type-options") && v == "nosniff"),
            "{:?}",
            r.headers
        );
        let r = masq_response(&masq("404"), "/x");
        assert_eq!(r.status, 404);
    }

    #[test]
    fn masq_string_uses_headers_and_status() {
        let mut m = masq("string");
        m.content = Some("hi".into());
        m.status_code = Some(201);
        m.headers = Some([("X-A".to_string(), "1".to_string())].into_iter().collect());
        let r = masq_response(&m, "/");
        assert_eq!(r.status, 201);
        assert_eq!(r.body, b"hi".to_vec());
        assert_eq!(r.headers, vec![("X-A".to_string(), "1".to_string())]);
        // statusCode 缺省按 200
        let mut m2 = masq("string");
        m2.content = Some("hi".into());
        assert_eq!(masq_response(&m2, "/").status, 200);
    }

    #[test]
    fn hysteria_source_filter_matches_maskfilter() {
        let f = crate::maskfilter::MaskFilter::from_settings(Some(&serde_json::json!({
            "blockedSourceIPs": ["127.0.0.0/8"],
            "allowedSourceIPs": ["10.0.0.0/8"]
        })))
        .unwrap()
        .unwrap();
        let f = Some(f);
        assert!(source_filtered(
            f.as_ref(),
            "127.0.0.1:5000".parse().unwrap()
        ));
        // allowed 非空且不命中 → 同样丢。
        assert!(source_filtered(
            f.as_ref(),
            "192.168.1.2:5000".parse().unwrap()
        ));
        // 命中 allowed → 放行。
        assert!(!source_filtered(
            f.as_ref(),
            "10.1.2.3:5000".parse().unwrap()
        ));
        assert!(!source_filtered(None, "127.0.0.1:5000".parse().unwrap()));
    }

    #[test]
    fn masq_file_index_redirect_and_date_formats() {
        let dir = std::env::temp_dir().join(format!("rxray-masq-idx-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("index.html"), b"root-index").unwrap();
        std::fs::write(dir.join("sub/index.html"), b"sub-index").unwrap();
        let mut m = masq("file");
        m.dir = Some(dir.to_string_lossy().to_string());

        // `.../index.html` → 301 Location "./"（官方 serveFile 最前面的特判）。
        for path in ["/index.html", "/sub/index.html"] {
            let r = masq_response(&m, path);
            assert_eq!(r.status, 301, "{path}");
            assert!(r
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "./"));
        }
        // `localRedirect` 保留 `?RawQuery`（Go：`if q := req.URL.RawQuery; q != "" { newPath += "?" + q }`）。
        for (path, want) in [
            ("/index.html?a=1", "./?a=1"),
            ("/sub?x=1&y=2", "sub/?x=1&y=2"),
        ] {
            let r = masq_response(&m, path);
            assert_eq!(r.status, 301, "{path}");
            assert!(
                r.headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == want),
                "{path} 的 Location 应为 {want}：{:?}",
                r.headers
            );
        }
        // 带 query 的文件请求按 URL.Path 命中（query 不参与文件匹配）。
        std::fs::write(dir.join("q.txt"), b"qbody").unwrap();
        let r = masq_response(&m, "/q.txt?z=9");
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"qbody");
        // 文件后面多写 `/` → 301 `../base`。
        std::fs::write(dir.join("f.txt"), b"x").unwrap();
        let r = masq_response(&m, "/f.txt/");
        assert_eq!(r.status, 301);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "../f.txt"));
        // 目录仍走 index.html（`/sub/` 不重定向）。
        assert_eq!(masq_response(&m, "/sub/").body, b"sub-index".to_vec());

        // 三种 HTTP 日期都能解析（Go ParseTime）。
        assert!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT").is_some());
        assert_eq!(
            parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            "RFC850 两位年"
        );
        assert_eq!(
            parse_http_date("Sun Nov  6 08:49:37 1994"),
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            "ANSI C"
        );
        // 目录的 If-Modified-Since 命中 → 304（Go 对目录也 checkIfModifiedSince）。
        std::fs::create_dir_all(dir.join("sub2")).unwrap();
        let r2 = masq_response_req(
            &m,
            &ReqInfo {
                remote: None,
                method: "GET".into(),
                path: "/sub2/".into(),
                host: String::new(),
                headers: vec![("If-Modified-Since".into(), http_date(&dir.join("sub2")))],
                body: vec![],
            },
        );
        assert_eq!(r2.status, 304, "目录条件请求");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn masq_file_multi_range_and_preconditions() {
        let dir = std::env::temp_dir().join(format!("rxray-masq-mr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("r.txt"), b"abcdefghij").unwrap();
        let mut m = masq("file");
        m.dir = Some(dir.to_string_lossy().to_string());
        let req = |method: &str, hs: Vec<(&str, &str)>| ReqInfo {
            remote: None,
            method: method.to_string(),
            path: "/r.txt".to_string(),
            host: String::new(),
            headers: hs
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: vec![],
        };

        // 多段 Range → 206 + multipart/byteranges。
        let r = masq_response_req(&m, &req("GET", vec![("Range", "bytes=0-1,5-6")]));
        assert_eq!(r.status, 206);
        let ct = r
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        assert!(ct.starts_with("multipart/byteranges; boundary="), "{ct}");
        // 官方 `multipart.NewWriter` 的 boundary = 30 字节随机值的 60 位十六进制。
        let boundary = ct.rsplit("boundary=").next().unwrap_or("").trim();
        assert_eq!(boundary.len(), 60, "boundary 长度：{boundary}");
        assert!(
            boundary
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "boundary 应为小写十六进制：{boundary}"
        );
        let boundary = ct.split("boundary=").nth(1).unwrap().to_string();
        let body = String::from_utf8_lossy(&r.body).to_string();
        assert!(body.starts_with(&format!("--{boundary}\r\n")), "{body}");
        assert!(body.contains("Content-Range: bytes 0-1/10"), "{body}");
        assert!(body.contains("Content-Range: bytes 5-6/10"), "{body}");
        assert!(body.contains("\r\n\r\nab\r\n"), "第一段内容");
        assert!(body.contains("\r\n\r\nfg\r\n"), "第二段内容");
        assert!(body.ends_with(&format!("--{boundary}--\r\n")), "{body}");

        // 段总长超过文件大小 → 官方忽略 Range 回 200 全文。
        let r = masq_response_req(&m, &req("GET", vec![("Range", "bytes=0-9,0-9")]));
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"abcdefghij".to_vec());

        // If-Match：`*` 通过；具体 ETag 因官方不设 ETag 必失败 → 412。
        assert_eq!(
            masq_response_req(&m, &req("GET", vec![("If-Match", "*")])).status,
            200
        );
        assert_eq!(
            masq_response_req(&m, &req("GET", vec![("If-Match", "\"abc\"")])).status,
            412
        );
        // If-Unmodified-Since：未来通过，1994 年 412。
        assert_eq!(
            masq_response_req(
                &m,
                &req(
                    "GET",
                    vec![("If-Unmodified-Since", "Wed, 21 Oct 2099 07:28:00 GMT")]
                )
            )
            .status,
            200
        );
        assert_eq!(
            masq_response_req(
                &m,
                &req(
                    "GET",
                    vec![("If-Unmodified-Since", "Sun, 06 Nov 1994 08:49:37 GMT")]
                )
            )
            .status,
            412
        );
        // If-None-Match `*`：GET 回 304。
        let r = masq_response_req(&m, &req("GET", vec![("If-None-Match", "*")]));
        assert_eq!(r.status, 304);
        assert!(r.body.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn masq_file_maps_dir_and_index() {
        let dir = std::env::temp_dir().join(format!("rxray-masq-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("index.html"), b"<h1>root</h1>").unwrap();
        std::fs::write(dir.join("a.txt"), b"aaa").unwrap();
        let mut m = masq("file");
        m.dir = Some(dir.to_string_lossy().to_string());
        assert_eq!(masq_response(&m, "/").status, 200);
        assert_eq!(masq_response(&m, "/").body, b"<h1>root</h1>".to_vec());
        assert_eq!(masq_response(&m, "/a.txt").body, b"aaa".to_vec());
        assert_eq!(masq_response(&m, "/missing").status, 404);
        // 目录但 URL 没有结尾 `/`：官方 `localRedirect` 回 301。
        let r = masq_response(&m, "/sub");
        assert_eq!(r.status, 301);
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "sub/"),
            "官方 localRedirect 用 path.Base + \"/\"（相对路径）"
        );
        // 子目录没有 index.html：按 Go `dirList` 输出目录列表。
        std::fs::write(dir.join("sub/b.txt"), b"bbb").unwrap();
        let r = masq_response(&m, "/sub/");
        assert_eq!(r.status, 200);
        let body = String::from_utf8_lossy(&r.body).to_string();
        assert!(body.contains("<a href=\"b.txt\">b.txt</a>"), "{body}");
        assert!(body.starts_with("<pre>\n"), "{body}");
        // 路径穿越（含 `%2e%2e`）：官方 `http.Dir` 的 `containsDotDot` 直接 404。
        assert_eq!(masq_response(&m, "/../Cargo.toml").status, 404);
        assert_eq!(masq_response(&m, "/%2e%2e/Cargo.toml").status, 404);
        // 普通文件的 `Last-Modified` 用 HTTP 时间格式。
        let r = masq_response(&m, "/a.txt");
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("last-modified") && v.ends_with(" GMT")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn masq_file_conditionals_and_range() {
        let dir = std::env::temp_dir().join(format!("rxray-masq-cr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"abcdef").unwrap();
        let mut m = masq("file");
        m.dir = Some(dir.to_string_lossy().to_string());

        let lm = {
            let r = masq_response(&m, "/a.txt");
            r.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("last-modified"))
                .unwrap()
                .1
                .clone()
        };
        // If-Modified-Since == Last-Modified → 304，无 body。
        let req = ReqInfo {
            method: "GET".into(),
            path: "/a.txt".into(),
            headers: vec![("if-modified-since".into(), lm.clone())],
            ..Default::default()
        };
        let r = masq_response_req(&m, &req);
        assert_eq!(r.status, 304);
        assert!(r.body.is_empty());

        // 单段 Range → 206 + Content-Range。
        let req = ReqInfo {
            method: "GET".into(),
            path: "/a.txt".into(),
            headers: vec![("range".into(), "bytes=1-3".into())],
            ..Default::default()
        };
        let r = masq_response_req(&m, &req);
        assert_eq!(r.status, 206);
        assert_eq!(r.body, b"bcd".to_vec());
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-range") && v == "bytes 1-3/6"));

        // 越界 → 416 + `bytes */6`。
        let req = ReqInfo {
            method: "GET".into(),
            path: "/a.txt".into(),
            headers: vec![("range".into(), "bytes=9-".into())],
            ..Default::default()
        };
        let r = masq_response_req(&m, &req);
        assert_eq!(r.status, 416);
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-range") && v == "bytes */6"));

        // HEAD：同状态码但无 body。
        let req = ReqInfo {
            method: "HEAD".into(),
            path: "/a.txt".into(),
            ..Default::default()
        };
        let r = masq_response_req(&m, &req);
        assert_eq!(r.status, 200);
        assert!(r.body.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn masq_proxy_is_explicit_502() {
        let mut m = masq("proxy");
        m.url = Some("http://127.0.0.1:1".into());
        let r = masq_response(&m, "/");
        assert_eq!(r.status, 502);
        // 官方 `ErrorHandler` 只 `WriteHeader(502)`：没有 body，也没有自定义头。
        assert!(r.body.is_empty(), "502 不应带 body：{:?}", r.body);
        assert!(r.headers.is_empty(), "502 不应带头：{:?}", r.headers);
    }

    #[test]
    fn masq_unknown_type_is_404() {
        assert_eq!(masq_response(&masq("nope"), "/").status, 404);
    }

    /// 服务端 QPACK 必须能解动态表：编码器按 RFC 9204 把表项插进 encoder 流后，
    /// HEADERS 块里只剩相对索引，解码器要等 encoder 流喂进来才解得开。
    #[tokio::test]
    async fn qpack_dynamic_table_roundtrip() {
        use crate::h3_qpack::HeaderField;
        let mut enc =
            crate::h3_qpack::Encoder::new(QPACK_MAX_TABLE_CAPACITY, QPACK_MAX_BLOCKED_STREAMS);
        let mut block = Vec::new();
        let mut ebuf = Vec::new();
        let fields = [
            HeaderField::new(":method".to_string(), "POST".to_string()),
            HeaderField::new(":path".to_string(), "/auth".to_string()),
            HeaderField::new("hysteria-auth".to_string(), "sekret".to_string()),
            HeaderField::new("x-dyn-probe".to_string(), "dyn-value-1".to_string()),
        ];
        let required = enc.encode(1, &mut block, &mut ebuf, fields.iter()).unwrap();
        assert!(required > 0, "有状态编码器应当引用动态表");
        assert!(enc.total_inserted() > 0);

        // 还没吃 encoder 流：必须报 MissingRefs（阻塞语义），而不是静默解出空。
        let mut dec =
            crate::h3_qpack::Decoder::new(QPACK_MAX_TABLE_CAPACITY, QPACK_MAX_BLOCKED_STREAMS);
        match dec.decode_header(&mut &block[..]) {
            Err(crate::h3_qpack::DecoderError::MissingRefs(need)) => assert!(need >= required),
            other => panic!(
                "应当阻塞在 MissingRefs，实际 {:?}",
                other.map(|d| d.dyn_ref)
            ),
        }
        // 喂完 encoder 指令后应当解开，并回一条 InsertCountIncrement 反馈。
        let mut feedback = Vec::new();
        dec.on_encoder_recv(&mut &ebuf[..], &mut feedback).unwrap();
        assert!(
            !feedback.is_empty(),
            "有新插入时必须回 InsertCountIncrement"
        );
        let decoded = dec.decode_header(&mut &block[..]).unwrap();
        assert!(decoded.dyn_ref);
        let names: Vec<String> = decoded
            .fields
            .iter()
            .map(|f| String::from_utf8_lossy(&f.name).to_string())
            .collect();
        assert!(names.contains(&"hysteria-auth".to_string()));
        assert!(names.contains(&"x-dyn-probe".to_string()));
    }

    /// 连接级 `QpackCtx`：encoder 流未到时 HEADERS 解码要挂住，插入到达后立刻放行。
    #[tokio::test]
    async fn qpack_ctx_blocks_then_unblocks() {
        let mut enc =
            crate::h3_qpack::Encoder::new(QPACK_MAX_TABLE_CAPACITY, QPACK_MAX_BLOCKED_STREAMS);
        let mut block = Vec::new();
        let mut ebuf = Vec::new();
        let f = crate::h3_qpack::HeaderField::new("x-probe".to_string(), "v1".to_string());
        enc.encode(1, &mut block, &mut ebuf, std::iter::once(&f))
            .unwrap();

        let ctx = Arc::new(QpackCtx::new());
        let c2 = ctx.clone();
        let b2 = block.clone();
        let task = tokio::spawn(async move { c2.decode(&b2).await });
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(
            !task.is_finished(),
            "缺 encoder 流时应当阻塞，不能返回空字段"
        );

        {
            let mut d = ctx.decoder.lock().await;
            let mut out = Vec::new();
            d.on_encoder_recv(&mut &ebuf[..], &mut out).unwrap();
        }
        ctx.notify.notify_one();
        let fields = tokio::time::timeout(std::time::Duration::from_secs(3), task)
            .await
            .expect("notify 后应当立即解开")
            .unwrap();
        assert!(fields.iter().any(|(k, v)| k == "x-probe" && v == "v1"));
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn proxy_req(path: &str) -> ReqInfo {
        ReqInfo {
            remote: None,
            method: "GET".into(),
            path: path.into(),
            host: "front.example".into(),
            headers: vec![],
            body: vec![],
        }
    }

    async fn upstream(resp: &'static str) -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            s.write_all(resp.as_bytes()).await.unwrap();
            s.shutdown().await.ok();
        });
        addr
    }

    #[tokio::test]
    async fn proxy_forward_content_length_body() {
        let addr = upstream(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello-rxray",
        )
        .await;
        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{addr}")),
            rewrite_host: Some(true),
            ..Default::default()
        };
        let r = masq_response_async(&m, &proxy_req("/x")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello-rxray".to_vec());
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "text/plain"));
    }

    #[tokio::test]
    async fn proxy_forward_chunked_body() {
        let addr = upstream("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-rxray\r\n0\r\n\r\n").await;
        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{addr}")),
            ..Default::default()
        };
        let r = masq_response_async(&m, &proxy_req("/y")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello-rxray".to_vec());
    }

    #[tokio::test]
    async fn parse_proxy_url_schemes() {
        match parse_proxy_url("unix:///tmp/up.sock").unwrap() {
            ProxyDest::Unix { path } => assert_eq!(path, "/tmp/up.sock"),
            _ => panic!("unix:/// should be a unix path"),
        }
        // Go 的 `url.Parse("unix://tmp/x")` 得到 Host=tmp、Path=/x，官方只用 Path。
        match parse_proxy_url("unix://tmp/x").unwrap() {
            ProxyDest::Unix { path } => assert_eq!(path, "/x"),
            _ => panic!("unix://tmp/x should be a unix path"),
        }
        // 空 scheme：整串就是 socket 路径。
        match parse_proxy_url("/tmp/up.sock").unwrap() {
            ProxyDest::Unix { path } => assert_eq!(path, "/tmp/up.sock"),
            _ => panic!("empty scheme should be a unix path"),
        }
        match parse_proxy_url("https://example.com:8443/base").unwrap() {
            ProxyDest::Http {
                scheme,
                host,
                port,
                base_path,
            } => {
                assert_eq!(scheme, "https");
                assert_eq!(host, "example.com");
                assert_eq!(port, 8443);
                assert_eq!(base_path, "/base");
            }
            _ => panic!("https should stay tcp"),
        }
    }

    /// unix 上游：请求行按客户端 path（官方把 URL 重写成 `http://localhost`），
    /// Host 头默认沿用客户端（`rewriteHost` 未开）。
    #[cfg(unix)]
    #[tokio::test]
    async fn proxy_forward_unix_upstream() {
        let dir = std::env::temp_dir().join(format!("rxray-masq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("up.sock");
        let _ = std::fs::remove_file(&path);
        let l = tokio::net::UnixListener::bind(&path).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            let (mut s2, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s2.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nunix-body")
                .await
                .unwrap();
        });
        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("unix://{}", path.display())),
            ..Default::default()
        };
        let r = masq_response_async(&m, &proxy_req("/hello")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"unix-body".to_vec());
        let req = rx.recv().await.unwrap();
        assert!(req.starts_with("GET /hello HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Host: front.example"), "{req}");
        let _ = std::fs::remove_file(&path);
    }

    /// POST 请求体：官方 `ReverseProxy` 会把 body 原样转给上游，rxray 现在补 `Content-Length`
    /// 再写 body（masq 侧上限 1 MiB）。
    #[tokio::test]
    async fn proxy_forward_post_body_to_h1_upstream() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            // 读到头部 + 声明的 body 长度为止。
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let _ = tx.send(buf);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nbody-ok")
                .await
                .unwrap();
            s.shutdown().await.ok();
        });

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{addr}")),
            ..Default::default()
        };
        let mut req = proxy_req("/form");
        req.method = "POST".into();
        req.headers = vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        )];
        req.body = b"a=1&b=2".to_vec();
        let r = masq_response_async(&m, &req).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"body-ok".to_vec());

        let seen = rx.recv().await.unwrap();
        let text = String::from_utf8_lossy(&seen).to_string();
        assert!(text.starts_with("POST /form HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("Content-Length: 7\r\n"), "{text}");
        assert!(text.ends_with("a=1&b=2"), "body must be forwarded: {text}");
    }

    /// HTTPS 上游且服务端只给 h2（ALPN 选 `h2`）：走 `http2::H2Conn::request`。
    /// 官方 `http.DefaultTransport` 对 https 上游就是这样协商的。
    #[test]
    fn proxy_env_parsing_and_no_proxy() {
        let p = parse_proxy_cfg("http://u:p@127.0.0.1:3128").unwrap();
        assert_eq!(
            (p.scheme.as_str(), p.host.as_str(), p.port),
            ("http", "127.0.0.1", 3128)
        );
        assert_eq!(p.auth.as_deref(), Some("u:p"));
        let p = parse_proxy_cfg("127.0.0.1").unwrap();
        assert_eq!(p.port, 80);
        let p = parse_proxy_cfg("https://proxy.local/").unwrap();
        assert_eq!(p.port, 443);
        let p = parse_proxy_cfg("socks5://127.0.0.1:1080").unwrap();
        assert_eq!((p.scheme.as_str(), p.port), ("socks5", 1080));
        assert_eq!(parse_proxy_cfg("socks5://127.0.0.1").unwrap().port, 1080);
        assert!(parse_proxy_cfg("").is_none());
        assert!(no_proxy_match("*", "a.com", 80));
        assert!(no_proxy_match("localhost,127.0.0.0/8", "127.0.0.1", 80));
        assert!(no_proxy_match("example.com", "a.example.com", 80));
        assert!(
            !no_proxy_match(".example.com", "example.com", 80),
            "前导点只匹配子域"
        );
        assert!(no_proxy_match(".example.com", "a.example.com", 80));
        assert!(
            !no_proxy_match("*.example.com", "example.com", 80),
            "*. 只匹配子域"
        );
        assert!(no_proxy_match("*.example.com", "a.example.com", 80));
        assert!(!no_proxy_match("example.com", "notexample.com", 80));
        assert!(no_proxy_match("example.com:8080", "example.com", 8080));
        assert!(!no_proxy_match("example.com:8080", "example.com", 80));
        assert!(!no_proxy_match("", "a.com", 80));
        // IPv6 字面量、方括号 + 端口、IPv6 CIDR。
        assert!(no_proxy_match("::1", "::1", 80));
        assert!(no_proxy_match("[::1]:8080", "::1", 8080));
        assert!(!no_proxy_match("[::1]:8080", "::1", 80));
        assert!(no_proxy_match("2001:db8::/32", "2001:db8::1", 443));
        assert!(!no_proxy_match("2001:db8::/32", "2001:db9::1", 443));
        assert!(no_proxy_match("::1/128", "::1", 80));
        assert!(!no_proxy_match("::2/128", "::1", 80));

        // CGI 环境（REQUEST_METHOD 存在）下 Go 拒绝走 HTTP_PROXY；NO_PROXY 命中则照常直连。
        let cgi = ProxyEnv {
            http: "http://127.0.0.1:3128".into(),
            https: "http://127.0.0.1:3128".into(),
            no_proxy: "127.0.0.1".into(),
            cgi: true,
        };
        assert_eq!(
            proxy_for(&cgi, "http", "example.com", 80).unwrap_err(),
            "refusing to use HTTP_PROXY value in CGI environment"
        );
        assert!(proxy_for(&cgi, "http", "127.0.0.1", 80).unwrap().is_none());
    }

    #[tokio::test]
    async fn proxy_forward_http_via_proxy() {
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = up.accept().await;
        });
        let pr = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pr_addr = pr.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut tcp, _) = pr.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                let n = tokio::io::AsyncReadExt::read(&mut tcp, &mut b)
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            assert_eq!(
                first,
                format!("GET http://{up_addr}/p?q=1 HTTP/1.1"),
                "绝对 URI"
            );
            assert!(
                text.to_ascii_lowercase()
                    .contains("proxy-authorization: basic dtpw"),
                "Proxy-Authorization"
            );
            let low = text.to_ascii_lowercase();
            // 官方 `SetXForwarded`：入站已有 X-Forwarded-For 就追加 `, <client ip>`，且覆盖而非重复。
            assert!(
                low.contains("x-forwarded-for: 1.2.3.4, 10.0.0.7"),
                "X-Forwarded-For 追加"
            );
            assert_eq!(
                low.matches("x-forwarded-for:").count(),
                1,
                "X-Forwarded-For 不能重复"
            );
            assert!(
                low.contains("x-forwarded-host: client.example"),
                "X-Forwarded-Host"
            );
            assert_eq!(
                low.matches("x-forwarded-host:").count(),
                1,
                "入站的 X-Forwarded-Host 应被覆盖"
            );
            assert!(
                low.contains("x-forwarded-proto: https"),
                "X-Forwarded-Proto"
            );
            assert!(!low.contains("x-drop:"), "Connection 点名的头必须删掉");
            assert!(
                !low.contains("proxy-connection:"),
                "Proxy-Connection 必须删掉"
            );
            tokio::io::AsyncWriteExt::write_all(
                &mut tcp,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\nproxied!",
            )
            .await
            .unwrap();
        });

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{up_addr}")),
            rewrite_host: Some(true),
            x_forwarded: Some(true),
            ..Default::default()
        };
        let mut r = proxy_req("/p?q=1");
        r.host = "client.example".to_string();
        r.headers
            .push(("Connection".to_string(), "close, X-Drop".to_string()));
        r.headers.push(("X-Drop".to_string(), "1".to_string()));
        r.headers
            .push(("Proxy-Connection".to_string(), "keep-alive".to_string()));
        r.remote = Some("10.0.0.7:1234".parse().unwrap());
        r.headers
            .push(("X-Forwarded-For".to_string(), "1.2.3.4".to_string()));
        r.headers
            .push(("X-Forwarded-Host".to_string(), "evil.example".to_string()));
        let cfg = ProxyCfg {
            scheme: "http".into(),
            host: pr_addr.ip().to_string(),
            port: pr_addr.port(),
            auth: Some("u:p".into()),
        };
        let resp = proxy_forward_impl(&m, &r, false, Some(cfg)).await;
        assert_eq!(resp.status, 200, "proxy should answer 200");
        assert_eq!(resp.body, b"proxied!".to_vec());
        handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_https_connect_tunnel() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let mut conf = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
            )
            .unwrap();
        conf.alpn_protocols = vec![b"h2".to_vec()];
        let srv = Arc::new(conf);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = l.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(srv)
                .accept(tcp)
                .await
                .unwrap();
            let mut conn = h2::server::handshake(tls).await.unwrap();
            if let Some(Ok((req, mut respond))) = conn.accept().await {
                assert_eq!(req.uri().path(), "/t", "隧道内 h2 :path");
                let mut body = req.into_body();
                while body.data().await.is_some() {}
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(bytes::Bytes::from_static(b"tunnel-h2"), true)
                    .unwrap();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while let Some(Ok(_)) = conn.accept().await {}
                })
                .await;
            }
        });

        // 假代理：CONNECT 200 后把字节双向转给真实上游。
        let pr = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pr_addr = pr.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut tcp, _) = pr.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                let n = tokio::io::AsyncReadExt::read(&mut tcp, &mut b)
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            assert_eq!(first, format!("CONNECT {up_addr} HTTP/1.1"), "CONNECT 目标");
            tokio::io::AsyncWriteExt::write_all(
                &mut tcp,
                b"HTTP/1.1 200 Connection established\r\n\r\n",
            )
            .await
            .unwrap();
            let mut up = tokio::net::TcpStream::connect(up_addr).await.unwrap();
            let _ = crate::app::stream::copy_both(&mut tcp, &mut up).await;
        });

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("https://{up_addr}")),
            insecure: Some(true),
            rewrite_host: Some(true),
            ..Default::default()
        };
        let cfg = ProxyCfg {
            scheme: "http".into(),
            host: pr_addr.ip().to_string(),
            port: pr_addr.port(),
            auth: None,
        };
        let resp = proxy_forward_impl(&m, &proxy_req("/t"), false, Some(cfg)).await;
        assert_eq!(resp.status, 200, "隧道内 h2 应回 200");
        assert_eq!(resp.body, b"tunnel-h2".to_vec());
        handle.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_via_socks5_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // 目标地址（只用来拼 url，不会真被连；隧道由假 socks 服务端冒充目标）。
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let socks = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut tcp, _) = socks.accept().await.unwrap();
            // 问候
            let mut g = [0u8; 3];
            tcp.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00], "greeting");
            tcp.write_all(&[0x05, 0x00]).await.unwrap();
            // CONNECT 请求
            let mut h = [0u8; 4];
            tcp.read_exact(&mut h).await.unwrap();
            assert_eq!(&h[..3], &[0x05, 0x01, 0x00], "connect header");
            let mut port = [0u8; 2];
            match h[3] {
                0x01 => {
                    let mut a = [0u8; 4];
                    tcp.read_exact(&mut a).await.unwrap();
                    tcp.read_exact(&mut port).await.unwrap();
                    assert_eq!(std::net::Ipv4Addr::from(a), up_addr.ip());
                }
                0x03 => {
                    let mut l = [0u8; 1];
                    tcp.read_exact(&mut l).await.unwrap();
                    let mut a = vec![0u8; l[0] as usize];
                    tcp.read_exact(&mut a).await.unwrap();
                    tcp.read_exact(&mut port).await.unwrap();
                }
                v => panic!("unexpected atyp {v}"),
            }
            assert_eq!(u16::from_be_bytes(port), up_addr.port());
            tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            // 冒充 HTTP 上游：请求行必须是 origin-form（socks5 是隧道，不是 http 代理）。
            let mut head = Vec::new();
            loop {
                let mut b = [0u8; 1];
                let n = tcp.read(&mut b).await.unwrap();
                assert!(n > 0, "eof");
                head.push(b[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).to_string();
            assert_eq!(text.lines().next().unwrap_or(""), "GET /s HTTP/1.1");
            tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsocks!")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{up_addr}")),
            rewrite_host: Some(true),
            ..Default::default()
        };
        let cfg = ProxyCfg {
            scheme: "socks5".into(),
            host: socks_addr.ip().to_string(),
            port: socks_addr.port(),
            auth: None,
        };
        let r = proxy_forward_impl(&m, &proxy_req("/s"), false, Some(cfg)).await;
        assert_eq!(r.status, 200, "socks5 隧道内应 200");
        assert_eq!(r.body, b"socks!".to_vec());
        handle.abort();
    }

    #[test]
    fn proxy_env_choice_no_proxy_then_proxy() {
        let env = ProxyEnv {
            http: "http://127.0.0.1:3128".into(),
            https: "http://127.0.0.1:3129".into(),
            no_proxy: "127.0.0.0/8,[::1]:8080".into(),
            cgi: false,
        };
        // 命中 NO_PROXY → 直连（None）。
        assert!(proxy_for(&env, "http", "127.0.0.1", 80).unwrap().is_none());
        assert!(proxy_for(&env, "https", "::1", 8080).unwrap().is_none());
        assert!(
            proxy_for(&env, "https", "::2", 8080).unwrap().is_some(),
            "端口不符应走代理"
        );
        // 不命中 → 按 scheme 选代理。
        let p = proxy_for(&env, "http", "example.com", 80).unwrap().unwrap();
        assert_eq!(p.port, 3128);
        let p = proxy_for(&env, "https", "example.com", 443)
            .unwrap()
            .unwrap();
        assert_eq!(p.port, 3129);
        // 环境为空 → 直连。
        assert!(proxy_for(&ProxyEnv::default(), "http", "example.com", 80)
            .unwrap()
            .is_none());
        // 大小写两套变量：ProxyEnv::from_process() 自己兜底，这里只校验 no_proxy 的空白容忍。
        assert!(proxy_for(
            &ProxyEnv {
                http: "".into(),
                https: "".into(),
                no_proxy: "  ".into(),
                cgi: false
            },
            "http",
            "a.com",
            80
        )
        .unwrap()
        .is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_retries_once_on_stale_pooled_conn() {
        use tokio::io::AsyncReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            // 第 1 条连接：读完请求就关（模拟被上游回收的陈旧连接）。
            let (mut stale, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            loop {
                let mut b = [0u8; 1];
                let n = stale.read(&mut b).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.push(b[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            drop(stale);
            // 第 2 条连接：正常应答。
            let (mut ok, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            loop {
                let mut b = [0u8; 1];
                let n = ok.read(&mut b).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.push(b[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            tokio::io::AsyncWriteExt::write_all(
                &mut ok,
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nretry-ok",
            )
            .await
            .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });

        // 预置一条"看似活着"的陈旧连接到池里（服务端还没关，1ms 探活能过）。
        if let Ok(mut g) = h1_pool().lock() {
            g.clear();
        }
        let stale = tokio::net::TcpStream::connect(addr).await.unwrap();
        {
            let mut g = h1_pool().lock().unwrap();
            let key = format!("http|{}:{}|direct", addr.ip(), addr.port());
            g.entry(key).or_default().push(PooledConn {
                conn: Box::new(stale),
                idle: std::time::Instant::now(),
            });
        }

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{addr}")),
            ..Default::default()
        };
        let r = proxy_forward_impl(&m, &proxy_req("/r"), false, None).await;
        assert_eq!(r.status, 200, "复用失败后应重试一次");
        assert_eq!(r.body, b"retry-ok".to_vec());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_h1_keepalive_pool_reuse() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // 假上游：计 accept 次数；每条连接上可连续应答多个请求（Content-Length 定界）。
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let (a, sv) = (accepts.clone(), served.clone());
        tokio::spawn(async move {
            while sv.load(Ordering::SeqCst) < 2 {
                let Ok((mut tcp, _)) = l.accept().await else {
                    return;
                };
                a.fetch_add(1, Ordering::SeqCst);
                let sv = sv.clone();
                tokio::spawn(async move {
                    while sv.load(Ordering::SeqCst) < 2 {
                        let mut head = Vec::new();
                        loop {
                            let mut b = [0u8; 1];
                            let n = tokio::io::AsyncReadExt::read(&mut tcp, &mut b)
                                .await
                                .unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            head.push(b[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        sv.fetch_add(1, Ordering::SeqCst);
                        if tokio::io::AsyncWriteExt::write_all(
                            &mut tcp,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                });
            }
        });
        // 清掉可能残留的池，保证本用例从零开始。
        if let Ok(mut g) = h1_pool().lock() {
            g.clear();
        }

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("http://{addr}")),
            ..Default::default()
        };
        let r1 = proxy_forward_impl(&m, &proxy_req("/a"), false, None).await;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"ok".to_vec());
        let r2 = proxy_forward_impl(&m, &proxy_req("/b"), false, None).await;
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body, b"ok".to_vec());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "两次请求应复用同一条 TCP 连接"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_https_h2_upstream() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let srv = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.cert.der().to_vec())],
                    PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        // 只接受 h2：客户端不提 h2 会握手失败，正好验证 ALPN 分流。
        let mut srv_h2 = (*srv).clone();
        srv_h2.alpn_protocols = vec![b"h2".to_vec()];
        let srv = Arc::new(srv_h2);

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = l.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(srv)
                .accept(tcp)
                .await
                .unwrap();
            let mut conn = h2::server::handshake(tls).await.unwrap();
            if let Some(Ok((req, mut respond))) = conn.accept().await {
                assert_eq!(req.uri().path(), "/x", "h2 :path");
                assert_eq!(req.method(), http::Method::GET);
                let mut body = req.into_body();
                while body.data().await.is_some() {}
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "text/plain")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(bytes::Bytes::from_static(b"h2-body"), true)
                    .unwrap();
                // h2 服务端要一直驱动连接，否则任务结束时连接被 drop，客户端看到 broken pipe。
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while let Some(Ok(_)) = conn.accept().await {}
                })
                .await;
            }
        });

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("https://{addr}")),
            insecure: Some(true),
            rewrite_host: Some(true),
            ..Default::default()
        };
        let r = masq_response_async(&m, &proxy_req("/x")).await;
        assert_eq!(r.status, 200, "h2 upstream should answer 200");
        assert_eq!(r.body, b"h2-body".to_vec());
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "text/plain"));
    }

    /// 复用连接重试后协商成 h2：第 1 条（池里那条）是明文陈旧连接，服务端 TLS 握手失败即关；
    /// 第 2 条重试握手成功并只接受 h2，正好走到 `h2_forward` 这条分支。
    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_retry_lands_on_h2() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let mut srv = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
            )
            .unwrap();
        srv.alpn_protocols = vec![b"h2".to_vec()];
        let srv = Arc::new(srv);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let acc2 = accepts.clone();
        tokio::spawn(async move {
            // 第 1 条：池里的明文连接，TLS 握手必然失败 → 直接丢。
            if let Ok((tcp, _)) = l.accept().await {
                acc2.fetch_add(1, Ordering::SeqCst);
                let _ = tokio_rustls::TlsAcceptor::from(srv.clone())
                    .accept(tcp)
                    .await;
            }
            // 第 2 条：重试后的 TLS 连接，协商 h2 并应答。
            let (tcp, _) = l.accept().await.unwrap();
            acc2.fetch_add(1, Ordering::SeqCst);
            let tls = tokio_rustls::TlsAcceptor::from(srv.clone())
                .accept(tcp)
                .await
                .unwrap();
            let mut conn = h2::server::handshake(tls).await.unwrap();
            if let Some(Ok((req, mut respond))) = conn.accept().await {
                assert_eq!(req.uri().path(), "/r2");
                let mut body = req.into_body();
                while body.data().await.is_some() {}
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(bytes::Bytes::from_static(b"h2-retry"), true)
                    .unwrap();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while let Some(Ok(_)) = conn.accept().await {}
                })
                .await;
            }
        });

        if let Ok(mut g) = h1_pool().lock() {
            g.clear();
        }
        // 池里塞一条"看似活着"的明文连接（服务端还在 accept 队列里，1ms 探活能过）。
        let stale = tokio::net::TcpStream::connect(addr).await.unwrap();
        {
            let mut g = h1_pool().lock().unwrap();
            let key = format!("https|{}:{}|direct", addr.ip(), addr.port());
            g.entry(key).or_default().push(PooledConn {
                conn: Box::new(stale),
                idle: std::time::Instant::now(),
            });
        }

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("https://{addr}")),
            insecure: Some(true),
            rewrite_host: Some(true),
            ..Default::default()
        };
        let r = proxy_forward_impl(&m, &proxy_req("/r2"), false, None).await;
        assert_eq!(r.status, 200, "重试落到 h2 也要正常应答");
        assert_eq!(r.body, b"h2-retry".to_vec());
        assert_eq!(accepts.load(Ordering::SeqCst), 2, "应当只有两条连接");
    }

    /// HTTPS 上游（`insecure: true` 时跳过校验）：官方 `http.Transport` 走 TLS，rxray 用
    /// `tls13::connect_insecure`。这里只验证 TLS 通道 + HTTP/1.1 往返（ALPN / h2 的差异在此不覆盖）。
    #[tokio::test(flavor = "multi_thread")]
    async fn proxy_forward_https_insecure() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let srv = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert.cert.der().to_vec())],
                    PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
                )
                .unwrap(),
        );
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let (tcp, _) = l.accept().unwrap();
            let conn = rustls::ServerConnection::new(srv).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).unwrap();
            assert!(
                String::from_utf8_lossy(&buf[..n]).starts_with("GET /x HTTP/1.1\r\n"),
                "request line: {}",
                String::from_utf8_lossy(&buf[..n])
            );
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nsecure-body")
                .unwrap();
            tls.flush().ok();
        });

        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some(format!("https://{addr}")),
            insecure: Some(true),
            rewrite_host: Some(true),
            ..Default::default()
        };
        let r = masq_response_async(&m, &proxy_req("/x")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"secure-body".to_vec());
    }

    #[tokio::test]
    async fn proxy_unreachable_is_502() {
        let m = crate::config::Masquerade {
            kind: Some("proxy".into()),
            url: Some("http://127.0.0.1:1".into()),
            ..Default::default()
        };
        let r = masq_response_async(&m, &proxy_req("/")).await;
        assert_eq!(r.status, 502);
    }
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use std::io::Write;

    fn free_udp_port() -> u16 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    }

    /// 起一个 hysteria 服务端（给定 masquerade），再用进程内 quinn 客户端发一次 HTTP/3 `GET`。
    /// 返回 `(:status, body)`。
    async fn boot_and_http3_get(masq: crate::config::Masquerade, path: &str) -> (String, Vec<u8>) {
        let (s, _h, b) = boot_and_http3_req(masq, path, Vec::new()).await;
        (s, b)
    }

    /// 同 `boot_and_http3_get`，但可带请求头并返回响应头。
    async fn boot_and_http3_req(
        masq: crate::config::Masquerade,
        path: &str,
        extra_headers: Vec<(String, String)>,
    ) -> (String, Vec<(String, String)>, Vec<u8>) {
        boot_and_http3_req_m(masq, "GET", path, extra_headers).await
    }

    async fn boot_and_http3_req_m(
        masq: crate::config::Masquerade,
        method: &str,
        path: &str,
        extra_headers: Vec<(String, String)>,
    ) -> (String, Vec<(String, String)>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "rxray-hy-{}-{}",
            std::process::id(),
            free_udp_port()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_file = dir.join("c.pem");
        let key_file = dir.join("k.pem");
        std::fs::File::create(&cert_file)
            .unwrap()
            .write_all(cert.cert.pem().as_bytes())
            .unwrap();
        std::fs::File::create(&key_file)
            .unwrap()
            .write_all(cert.key_pair.serialize_pem().as_bytes())
            .unwrap();

        let cfg = Arc::new(HysteriaServerSettings {
            users: Vec::new(),
            protocol_mode: false,
            udp_idle: 60,
            auth: "sekret".into(),
            masquerade: masq,
            cert_file: cert_file.to_string_lossy().to_string(),
            key_file: key_file.to_string_lossy().to_string(),
            cert_usage: None,
            cert_build_chain: false,
            curve_groups: Vec::new(),
            udp_layers: Vec::new(),
            cc: Default::default(),
            quic: None,
            filter: None,
        });
        let addr: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
        let cfg2 = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(addr, cfg2, Callbacks::default()).await {
                eprintln!("test serve error: {e}");
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            std::net::UdpSocket::bind(addr).is_err(),
            "hysteria server did not bind {addr}"
        );

        // allowInsecure 已按官方删除，这里改用 pcs 锁叶证书。
        use sha2::Digest as _;
        let pin: [u8; 32] = sha2::Sha256::digest(cert.cert.der()).into();
        let policy = crate::peer_verify::TlsClientPolicy {
            pcs: vec![pin],
            vcn: Vec::new(),
            server_name: "example.com".to_string(),
            fingerprint: None,
            system_roots: None,
            curve_groups: Vec::new(),
        };
        let tls = crate::hysteria::client_tls("example.com", &policy, &[]).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut tr = quinn::TransportConfig::default();
        tr.datagram_receive_buffer_size(Some(1200 * 16));
        let mut cc = quinn::ClientConfig::new(Arc::new(crypto));
        cc.transport_config(Arc::new(tr));
        ep.set_default_client_config(cc);
        let conn = ep.connect(addr, "example.com").unwrap().await.unwrap();

        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut fields = vec![
            (":method".to_string(), method.to_string()),
            (":path".to_string(), path.to_string()),
            (":authority".to_string(), "9.107.139.186".to_string()),
        ];
        for (k, v) in extra_headers {
            fields.push((k.to_ascii_lowercase(), v));
        }
        let block = qpack_encode(&fields);
        let mut head = Vec::new();
        varint_put(&mut head, 0x1);
        varint_put(&mut head, block.len() as u64);
        head.extend_from_slice(&block);
        send.write_all(&head).await.unwrap();
        send.flush().await.unwrap();
        // 官方客户端在 GET 无 body 时直接 FIN；服务端现在要读到流结束才回 masq 响应。
        send.finish().ok();

        let (kind, payload) = read_frame(&mut recv).await.unwrap();
        assert_eq!(kind, 0x1, "first response frame must be HEADERS");
        let resp = qpack_decode(&payload);
        let status = resp
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        // 读到流结束，累计所有 DATA（206 multipart / 200 / 空 body 都走这条）。
        let mut body = Vec::new();
        while let Ok((kind, payload)) = read_frame(&mut recv).await {
            if kind == 0x0 {
                body.extend_from_slice(&payload);
            }
        }
        conn.close(0u32.into(), b"");
        std::fs::remove_dir_all(&dir).ok();
        (status, resp, body)
    }

    /// `masquerade.type: string`：200 + 固定内容（auth 失败也走 masq 的官方语义）。
    #[tokio::test(flavor = "multi_thread")]
    async fn masq_string_over_http3() {
        let m = crate::config::Masquerade {
            kind: Some("string".into()),
            content: Some("hello-masq".into()),
            ..Default::default()
        };
        let (status, body) = boot_and_http3_get(m, "/").await;
        assert_eq!(status, "200");
        assert_eq!(body, b"hello-masq".to_vec());
    }

    /// `masquerade.type: file` over HTTP/3：多段 Range、If-Match、目录重定向。
    /// `HEAD` / 304 / 416 / 空文件 Range 的响应头与官方 `net/http` 对齐。
    #[tokio::test(flavor = "multi_thread")]
    async fn masq_file_http3_head_and_precondition_headers() {
        let dir = std::env::temp_dir().join(format!("rxray-masqhead-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"abcdefghij").unwrap();
        std::fs::write(dir.join("empty.bin"), b"").unwrap();
        let m = crate::config::Masquerade {
            kind: Some("file".into()),
            dir: Some(dir.to_string_lossy().to_string()),
            ..Default::default()
        };

        // HEAD：带 content-length，body 为空。
        let (status, headers, body) =
            boot_and_http3_req_m(m.clone(), "HEAD", "/a.txt", Vec::new()).await;
        assert_eq!(status, "200");
        assert!(body.is_empty(), "HEAD 不应带 body: {body:?}");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "content-length" && v == "10"),
            "HEAD 必须带 content-length: {:?}",
            headers
        );

        // 412：只带 last-modified（Go `setLastModified` 在前），无 body。
        let (status, headers, body) = boot_and_http3_req_m(
            m.clone(),
            "GET",
            "/a.txt",
            vec![("if-match".into(), "\"x\"".into())],
        )
        .await;
        assert_eq!(status, "412");
        assert!(body.is_empty());
        assert!(
            headers.iter().any(|(k, _)| k == "last-modified"),
            "{:?}",
            headers
        );
        assert!(
            !headers.iter().any(|(k, _)| k == "content-type"),
            "{:?}",
            headers
        );

        // 空文件 + Range：Go 忽略 Range 回 200。
        let (status, headers, body) = boot_and_http3_req_m(
            m.clone(),
            "GET",
            "/empty.bin",
            vec![("range".into(), "bytes=0-".into())],
        )
        .await;
        assert_eq!(status, "200");
        assert!(body.is_empty());
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "content-length" && v == "0"),
            "{:?}",
            headers
        );

        // 416：text/plain + nosniff + content-length。
        let (status, headers, body) =
            boot_and_http3_req(m, "/a.txt", vec![("range".into(), "bytes=20-40".into())]).await;
        assert_eq!(status, "416");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "x-content-type-options" && v == "nosniff"),
            "{:?}",
            headers
        );
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "content-length" && v == "33"),
            "{:?}",
            headers
        );
        assert_eq!(body, b"invalid range: failed to overlap\n");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn masq_file_over_http3_range_and_redirect() {
        let dir = std::env::temp_dir().join(format!("rxray-masqfile2-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"abcdefghij").unwrap();
        let m = crate::config::Masquerade {
            kind: Some("file".into()),
            dir: Some(dir.to_string_lossy().to_string()),
            ..Default::default()
        };

        // 多段 Range → 206 + multipart/byteranges。
        let (status, headers, body) = boot_and_http3_req(
            m.clone(),
            "/a.txt",
            vec![("Range".into(), "bytes=0-1,5-6".into())],
        )
        .await;
        assert_eq!(status, "206");
        let ct = headers
            .iter()
            .find(|(k, _)| k == "content-type")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        assert!(ct.starts_with("multipart/byteranges; boundary="), "{ct}");
        let text = String::from_utf8_lossy(&body).to_string();
        assert!(text.contains("Content-Range: bytes 0-1/10"), "{text}");
        assert!(text.contains("\r\n\r\nab\r\n"), "第一段内容");

        // If-Match 非 `*` → 412（官方不设 ETag）。
        let (status, _h, _b) = boot_and_http3_req(
            m.clone(),
            "/a.txt",
            vec![("If-Match".into(), "\"x\"".into())],
        )
        .await;
        assert_eq!(status, "412");

        // 目录缺尾斜杠 → 301 Location sub/。
        let (status, headers, _b) = boot_and_http3_req(m, "/sub", Vec::new()).await;
        assert_eq!(status, "301");
        assert!(
            headers.iter().any(|(k, v)| k == "location" && v == "sub/"),
            "{headers:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `masquerade.type: file`：命中文件回 200 + 内容；未命中按官方回 404。
    #[tokio::test(flavor = "multi_thread")]
    async fn masq_file_over_http3() {
        let dir = std::env::temp_dir().join(format!("rxray-masqfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), b"<h1>rxray-masq</h1>").unwrap();
        std::fs::write(dir.join("a.txt"), b"plain").unwrap();

        let m = crate::config::Masquerade {
            kind: Some("file".into()),
            dir: Some(dir.to_string_lossy().to_string()),
            ..Default::default()
        };
        let (status, body) = boot_and_http3_get(m.clone(), "/").await;
        assert_eq!(status, "200");
        assert_eq!(body, b"<h1>rxray-masq</h1>".to_vec());

        let (status2, body2) = boot_and_http3_get(m, "/a.txt").await;
        assert_eq!(status2, "200");
        assert_eq!(body2, b"plain".to_vec());

        let miss = crate::config::Masquerade {
            kind: Some("file".into()),
            dir: Some(dir.to_string_lossy().to_string()),
            ..Default::default()
        };
        let (status3, headers3, body3) = boot_and_http3_req(miss, "/nope.txt", Vec::new()).await;
        // 官方 `http.NotFound` 的 404 头：text/plain + nosniff（over H3 也要带）。
        assert!(
            headers3
                .iter()
                .any(|(k, v)| k == "x-content-type-options" && v == "nosniff"),
            "{headers3:?}"
        );
        assert!(
            headers3
                .iter()
                .any(|(k, v)| k == "content-type" && v == "text/plain; charset=utf-8"),
            "{headers3:?}"
        );
        assert_eq!(body3, b"404 page not found\n".to_vec());
        assert_eq!(status3, "404");

        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod util_tests {
    use super::*;

    #[test]
    fn percent_decode_handles_hex_truncation_and_utf8() {
        assert_eq!(percent_decode("%41%20%42"), "A B");
        // 非法 hex 原样保留。
        assert_eq!(percent_decode("%zz"), "%zz");
        // 末尾截断的转义不解码。
        assert_eq!(percent_decode("%4"), "%4");
        // 输出按字节收集后 lossy 转字符串，正确还原 UTF-8。
        assert_eq!(percent_decode("%e4%b8%ad"), "中");
    }

    #[test]
    fn url_escape_path_keeps_unreserved_and_escapes_ascii() {
        assert_eq!(url_escape_path("/a-b_c.d~e/f"), "/a-b_c.d~e/f");
        assert_eq!(url_escape_path("/a b?x=1&y=2"), "/a%20b%3Fx%3D1%26y%3D2");
    }

    #[test]
    fn html_escape_replaces_five_special_chars() {
        assert_eq!(html_escape("a<b>&\"c'"), "a&lt;b&gt;&amp;&#34;c&#39;");
    }

    #[test]
    fn parse_byte_range_covers_single_suffix_and_clamp() {
        assert!(matches!(
            parse_byte_range("bytes=0-9", 100),
            RangeSpec::Satisfiable { start: 0, end: 9 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=5-", 10),
            RangeSpec::Satisfiable { start: 5, end: 9 }
        ));
        assert!(matches!(
            parse_byte_range("bytes=-3", 10),
            RangeSpec::Satisfiable { start: 7, end: 9 }
        ));
        // 结束位置超过文件大小被截断到末尾。
        assert!(matches!(
            parse_byte_range("bytes=0-200", 10),
            RangeSpec::Satisfiable { start: 0, end: 9 }
        ));
        // start 越界、start>end、非法数字、缺前缀、size=0 均拒绝/忽略。
        assert!(matches!(
            parse_byte_range("bytes=10-", 10),
            RangeSpec::NotSatisfiable
        ));
        assert!(matches!(
            parse_byte_range("bytes=5-3", 10),
            RangeSpec::Ignore
        ));
        assert!(matches!(
            parse_byte_range("bytes=abc", 10),
            RangeSpec::Ignore
        ));
        assert!(matches!(parse_byte_range("0-9", 10), RangeSpec::Ignore));
        assert!(matches!(
            parse_byte_range("bytes=0-", 0),
            RangeSpec::NotSatisfiable
        ));
        assert!(matches!(
            parse_byte_range("bytes=-0", 10),
            RangeSpec::NotSatisfiable
        ));
    }

    #[test]
    fn parse_byte_ranges_handles_multi_sum_limit_and_fallback() {
        // 多段正常返回 Multipart。
        assert!(matches!(
            parse_byte_ranges("bytes=0-4,10-14", 100),
            RangeSpec::Multipart(_)
        ));
        // 各段字节数之和超过文件大小（重叠段求和）：整体忽略。
        assert!(matches!(
            parse_byte_ranges("bytes=0-4,3-8", 9),
            RangeSpec::Ignore
        ));
        // 全部不可满足。
        assert!(matches!(
            parse_byte_ranges("bytes=100-200", 10),
            RangeSpec::NotSatisfiable
        ));
        // 一段有效、一段越界：跳过无效段后只剩一段，降级为单段 Satisfiable。
        assert!(matches!(
            parse_byte_ranges("bytes=0-4,100-200", 100),
            RangeSpec::Satisfiable { start: 0, end: 4 }
        ));
        // 无逗号走单段解析。
        assert!(matches!(
            parse_byte_ranges("bytes=0-9", 100),
            RangeSpec::Satisfiable { start: 0, end: 9 }
        ));
    }

    #[test]
    fn content_type_maps_common_extensions() {
        let p = std::path::Path::new("/x/index.html");
        assert_eq!(content_type(p), "text/html; charset=utf-8");
        assert_eq!(
            content_type(std::path::Path::new("/x/a.json")),
            "application/json"
        );
        assert_eq!(
            content_type(std::path::Path::new("/x/a.txt")),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            content_type(std::path::Path::new("/x/a.css")),
            "text/css; charset=utf-8"
        );
        assert_eq!(
            content_type(std::path::Path::new("/x/a.js")),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type(std::path::Path::new("/x/a.png")), "image/png");
        assert_eq!(
            content_type(std::path::Path::new("/x/a.jpeg")),
            "image/jpeg"
        );
        assert_eq!(
            content_type(std::path::Path::new("/x/a.svg")),
            "image/svg+xml"
        );
        assert_eq!(
            content_type(std::path::Path::new("/x/a.unknown")),
            "application/octet-stream"
        );
        assert_eq!(
            content_type(std::path::Path::new("/x/noext")),
            "application/octet-stream"
        );
    }

    #[test]
    fn mon_index_maps_twelve_months_and_rejects_unknown() {
        for (name, idx) in [
            ("Jan", 0u64),
            ("Feb", 1),
            ("Mar", 2),
            ("Apr", 3),
            ("May", 4),
            ("Jun", 5),
            ("Jul", 6),
            ("Aug", 7),
            ("Sep", 8),
            ("Oct", 9),
            ("Nov", 10),
            ("Dec", 11),
        ] {
            assert_eq!(mon_index(name), Some(idx));
        }
        assert_eq!(mon_index("Xyz"), None);
    }

    #[test]
    fn base64_std_uses_standard_alphabet_and_padding() {
        assert_eq!(base64_std(b""), "");
        assert_eq!(base64_std(b"f"), "Zg==");
        assert_eq!(base64_std(b"fo"), "Zm8=");
        assert_eq!(base64_std(b"foo"), "Zm9v");
        assert_eq!(base64_std(b"hello"), "aGVsbG8=");
    }

    #[test]
    fn split_url_parses_scheme_host_port_and_path() {
        assert_eq!(
            split_url("http://example.com:8080/path?q=1"),
            Some((
                "http".to_string(),
                "example.com".to_string(),
                8080,
                "/path?q=1".to_string()
            ))
        );
        // 缺省端口按 scheme 补 80/443。
        assert_eq!(
            split_url("https://example.com/"),
            Some((
                "https".to_string(),
                "example.com".to_string(),
                443,
                "/".to_string()
            ))
        );
        assert_eq!(
            split_url("http://example.com"),
            Some((
                "http".to_string(),
                "example.com".to_string(),
                80,
                "/".to_string()
            ))
        );
        // 无 :// 前缀无法切分。
        assert_eq!(split_url("example.com"), None);
    }

    #[test]
    fn hop_by_hop_matches_builtin_and_connection_named() {
        for name in [
            "connection",
            "content-length",
            "transfer-encoding",
            "te",
            "upgrade",
            "host",
        ] {
            assert!(hop_by_hop(name, &[]), "{name} 应被视为 hop-by-hop");
        }
        assert!(!hop_by_hop("x-custom", &[]));
        // Connection 头点名的自定义头也删除。
        assert!(hop_by_hop("x-custom", &["x-custom".to_string()]));
        assert!(!hop_by_hop("x-other", &["x-custom".to_string()]));
    }

    #[test]
    fn conn_named_headers_splits_trims_and_lowercases() {
        let headers = vec![
            ("Connection".to_string(), "X-Foo, X-Bar".to_string()),
            ("connection".to_string(), " keep-alive ".to_string()),
            ("X-Other".to_string(), "ignored".to_string()),
        ];
        assert_eq!(
            conn_named_headers(&headers),
            vec!["x-foo", "x-bar", "keep-alive"]
        );
        // 空值与空白项被过滤。
        let headers = vec![("Connection".to_string(), "  ,  ".to_string())];
        assert!(conn_named_headers(&headers).is_empty());
    }

    #[test]
    fn split_http_response_separates_head_and_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab";
        let (head, body) = split_http_response(raw).expect("应找到头体分隔");
        assert!(head.starts_with(b"HTTP/1.1 200 OK"));
        assert_eq!(body, b"ab");
        assert!(split_http_response(b"no separator").is_none());
    }

    #[test]
    fn dechunk_decodes_blocks_extensions_and_trailer() {
        assert_eq!(
            dechunk(b"5\r\nHello\r\n6\r\n world\r\n0\r\n\r\n"),
            b"Hello world"
        );
        // 块大小行带扩展（;foo=bar）只取分号前的十六进制。
        assert_eq!(dechunk(b"5;foo=bar\r\nHello\r\n0\r\n\r\n"), b"Hello");
        // 截断的块按剩余字节输出，不越界。
        assert_eq!(dechunk(b"10\r\nabc"), b"abc");
        // 非法大小行直接停止，返回已累积内容。
        assert_eq!(dechunk(b"5\r\nHello\r\nzz\r\n"), b"Hello");
        // 空输入。
        assert!(dechunk(b"").is_empty());
    }
}
