//! 远程配置源（`-c http(s)://…`、`-c /path/socket:/api`、`-c @abstract:/api`）的抓取。
//!
//! 官方 `main/confloader/external/external.go` 用一个默认参数的 `http.Client`
//! （30 s 超时、跟随最多 10 次重定向、`Connection: close`）发 GET；Unix socket
//! 目标把 `DialContext` 换成 `unix` 拨号。这里用阻塞 `std` + `rustls` 复刻同一条
//! 行为，错误文案对齐官方（`main/confloader/external:` 前缀由调用方加）。

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 10;

/// 官方 `isRemoteSource`：`http(s)://`、`@abstract`、`/abs:/api`、`/abs`（socket 文件）。
pub(crate) fn is_remote_source(arg: &str) -> bool {
    if arg.is_empty() {
        return false;
    }
    if arg.starts_with("http+unix://") || arg.starts_with("http://") || arg.starts_with("https://")
    {
        return true;
    }
    if arg.starts_with('@') {
        return true;
    }
    if !arg.starts_with('/') {
        return false;
    }
    if arg.contains(":/") {
        return true;
    }
    #[cfg(unix)]
    let is_socket = {
        use std::os::unix::fs::FileTypeExt;
        std::fs::metadata(arg)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    };
    #[cfg(not(unix))]
    let is_socket = {
        let _ = arg;
        false
    };
    is_socket
}

/// 已弃用的 `http+unix:///path.sock/api` → `/path.sock:/api`（同时打官方弃用提示）。
pub(crate) fn canonical_target(target: &str) -> String {
    let Some(raw) = target.strip_prefix("http+unix://") else {
        return target.to_string();
    };
    crate::log_line(
        crate::LogLevel::Warning,
        "This feature \"http+unix://\" prefix is deprecated, will be removed soon and being migrated to direct Unix socket path (e.g. /path/socket.sock:/api or @abstract:/api). Please update your config(s) according to release note and documentation before removal.",
    );
    match raw.find(".sock/") {
        Some(i) => format!("{}:{}", &raw[..i + 5], &raw[i + 5..]),
        None => raw.to_string(),
    }
}

/// 官方 `utils.SplitHTTPUnixURL`：把目标拆成 `(HTTP URL, socket 路径)`。
fn split_http_unix(target: &str) -> (String, String) {
    if target.is_empty() || (!target.starts_with('/') && !target.starts_with('@')) {
        return (target.to_string(), String::new());
    }
    if let Some(idx) = target.find(":/") {
        return (
            format!("http://localhost{}", &target[idx + 1..]),
            target[..idx].to_string(),
        );
    }
    ("http://localhost/".to_string(), target.to_string())
}

/// 官方 `utils.ResolveSocketPath`：Linux 上 `@@padded` 去掉一个 `@` 再补零到
/// `sockaddr_un.sun_path` 长度，其余原样。
fn resolve_socket_path(path: &str) -> String {
    if !path.starts_with("@@") {
        return path.to_string();
    }
    let mut buf = vec![0u8; 108];
    let bytes = &path.as_bytes()[1..];
    let n = bytes.len().min(buf.len());
    buf[..n].copy_from_slice(&bytes[..n]);
    String::from_utf8_lossy(&buf).into_owned()
}

struct Url {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

impl Url {
    fn parse(raw: &str) -> Result<Self, String> {
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err("missing protocol scheme".to_string());
        };
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported protocol scheme \"{scheme}\""));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (authority, query) = match authority.find('?') {
            Some(i) => (&authority[..i], &authority[i..]),
            None => (authority, ""),
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let end = stripped
                .find(']')
                .ok_or_else(|| "missing ']' in host".to_string())?;
            let host = stripped[..end].to_string();
            let port = match stripped[end + 1..].strip_prefix(':') {
                Some(p) if !p.is_empty() => {
                    p.parse::<u16>().map_err(|_| "invalid port".to_string())?
                }
                _ => default_port,
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (
                    h.to_string(),
                    p.parse::<u16>().map_err(|_| "invalid port".to_string())?,
                ),
                _ => (authority.to_string(), default_port),
            }
        };
        if host.is_empty() {
            return Err("empty host".to_string());
        }
        Ok(Self {
            scheme,
            port,
            host,
            path: format!("{path}{query}"),
        })
    }

    fn host_header(&self) -> String {
        if (self.scheme == "http" && self.port == 80)
            || (self.scheme == "https" && self.port == 443)
        {
            self.host.clone()
        } else if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Go `net` 包把 errno 翻成的短文案（覆盖最常见的几类）。
fn io_err_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connect: connection refused".to_string(),
        ConnectionReset => "read: connection reset by peer".to_string(),
        TimedOut => "i/o timeout".to_string(),
        ConnectionAborted => "software caused connection abort".to_string(),
        UnexpectedEof => "unexpected EOF".to_string(),
        _ => {
            let s = e.to_string();
            match s.find(" (os error") {
                Some(i) => s[..i].to_string(),
                None => s,
            }
        }
    }
}

/// 普通 TCP / TLS / Unix socket 之上的统一连接。
enum Stream {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::rustls::StreamOwned<tokio_rustls::rustls::ClientConnection, TcpStream>>),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
            #[cfg(unix)]
            Stream::Unix(s) => s.flush(),
        }
    }
}

fn dial_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("dial tcp: lookup {host}: {}", io_err_text(&e)))?;
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, TIMEOUT) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(TIMEOUT));
                let _ = s.set_write_timeout(Some(TIMEOUT));
                return Ok(s);
            }
            Err(e) => last = Some((addr, e)),
        }
    }
    match last {
        Some((addr, e)) => {
            let text = if addr.is_ipv4() {
                format!("dial tcp {addr}: {}", io_err_text(&e))
            } else {
                format!("dial tcp [{addr}]: {}", io_err_text(&e))
            };
            Err(text)
        }
        None => Err("dial tcp: no address".to_string()),
    }
}

#[cfg(unix)]
fn dial_unix(socket_path: &str) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::unix::net::UnixStream;
    let resolved = resolve_socket_path(socket_path);
    if let Some(name) = resolved.strip_prefix('@') {
        abstract_dial(name)
    } else {
        UnixStream::connect(&resolved)
            .map_err(|e| format!("dial unix {resolved}: {}", io_err_text(&e)))
    }
}

#[cfg(target_os = "linux")]
fn abstract_dial(name: &str) -> Result<std::os::unix::net::UnixStream, String> {
    use std::os::fd::FromRawFd;
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err("dial unix: socket() failed".to_string());
        }
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::c_ushort;
        let bytes = name.as_bytes();
        let n = bytes.len().min(addr.sun_path.len() - 1);
        let dst = addr.sun_path.as_mut_ptr() as *mut u8;
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(1), n);
        let len = (std::mem::size_of::<libc::c_ushort>() + 1 + n) as libc::c_uint;
        let rc = libc::connect(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            len as libc::socklen_t,
        );
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("dial unix @{name}: {}", io_err_text(&e)));
        }
        Ok(std::os::unix::net::UnixStream::from_raw_fd(fd))
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn abstract_dial(name: &str) -> Result<std::os::unix::net::UnixStream, String> {
    Err(format!(
        "dial unix @{name}: abstract sockets are not supported on this platform"
    ))
}

fn tls_config() -> std::sync::Arc<tokio_rustls::rustls::ClientConfig> {
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    std::sync::Arc::new(
        tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn open_stream(url: &Url, socket_path: &str) -> Result<Stream, String> {
    #[cfg(unix)]
    if !socket_path.is_empty() {
        return Ok(Stream::Unix(dial_unix(socket_path)?));
    }
    #[cfg(not(unix))]
    if !socket_path.is_empty() {
        return Err("unix sockets are not supported on this platform".to_string());
    }
    let tcp = dial_tcp(&url.host, url.port)?;
    if url.scheme == "https" {
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|e| format!("failed to dial to {}: {}", url.host, e))?;
        let conn = tokio_rustls::rustls::ClientConnection::new(tls_config(), server_name)
            .map_err(|e| format!("failed to dial to {}: {}", url.host, e))?;
        Ok(Stream::Tls(Box::new(
            tokio_rustls::rustls::StreamOwned::new(conn, tcp),
        )))
    } else {
        Ok(Stream::Tcp(tcp))
    }
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_more(conn: &mut Stream, buf: &mut Vec<u8>, tmp: &mut [u8]) -> Result<usize, String> {
    match conn.read(tmp) {
        Ok(n) => {
            buf.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        Err(e) => Err(format!(
            "failed to read HTTP response > {}",
            io_err_text(&e)
        )),
    }
}

fn read_response(conn: &mut Stream) -> Result<Response, String> {
    // 只有 HTTP/1.1 的响应才按 `Transfer-Encoding: chunked` 解帧；官方
    // `net/http` 对 HTTP/1.0 响应直接当裸 body 读（这个差异会让 JSON 报错）。
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while find_header_end(&buf).is_none() {
        if read_more(conn, &mut buf, &mut tmp)? == 0 {
            return Err("failed to read HTTP response > EOF".to_string());
        }
    }
    let head_end = find_header_end(&buf).unwrap();
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let proto = parts.next().unwrap_or("");
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = buf[head_end + 4..].to_vec();
    let chunked = proto.eq_ignore_ascii_case("HTTP/1.1")
        && headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
    let content_length: Option<usize> = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok());

    if chunked {
        loop {
            if let Some((decoded, true)) = decode_chunked(&body) {
                body = decoded;
                break;
            }
            if read_more(conn, &mut body, &mut tmp)? == 0 {
                return Err("failed to read HTTP response > unexpected EOF".to_string());
            }
        }
    } else if let Some(len) = content_length {
        while body.len() < len {
            if read_more(conn, &mut body, &mut tmp)? == 0 {
                return Err("failed to read HTTP response > unexpected EOF".to_string());
            }
        }
        body.truncate(len);
    } else {
        while read_more(conn, &mut body, &mut tmp)? > 0 {}
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// 更底层的一次性请求：调用方自己给 host 与 request-target（路径 + 查询），
/// 用于需要自己控制转义（比如 SigV4 签名）的场景。返回值带上响应头。
pub(crate) fn http_send(
    method: &str,
    host_url: &str,
    request_target: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
    let url = Url::parse(host_url).map_err(|e| format!("request failed > {e}"))?;
    let mut conn = open_stream(&url, "").map_err(|e| format!("request failed > {e}"))?;
    let mut head = format!(
        "{method} {request_target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        url.host_header()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes())
        .map_err(|e| format!("request failed > {}", io_err_text(&e)))?;
    if let Some(b) = body {
        conn.write_all(b)
            .map_err(|e| format!("request failed > {}", io_err_text(&e)))?;
    }
    conn.flush()
        .map_err(|e| format!("request failed > {}", io_err_text(&e)))?;
    let resp = read_response(&mut conn).map_err(|e| format!("request failed > {e}"))?;
    Ok((resp.status, resp.headers, resp.body))
}

/// 给 xdrive 的 template 后端用的一次性 HTTP 调用（阻塞，`Connection: close`）。
/// 返回 `(状态码, body)`；连接/读失败统一成 `request failed > <原因>`。
pub(crate) fn http_call(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let url = Url::parse(target).map_err(|e| format!("request failed > {e}"))?;
    let mut conn = open_stream(&url, "").map_err(|e| format!("request failed > {e}"))?;
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        url.path,
        url.host_header()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    conn.write_all(head.as_bytes())
        .map_err(|e| format!("request failed > {}", io_err_text(&e)))?;
    if let Some(b) = body {
        conn.write_all(b)
            .map_err(|e| format!("request failed > {}", io_err_text(&e)))?;
    }
    conn.flush()
        .map_err(|e| format!("request failed > {}", io_err_text(&e)))?;
    let resp = read_response(&mut conn).map_err(|e| format!("request failed > {e}"))?;
    Ok((resp.status, resp.body))
}

/// 尝试解 chunked：`Some((解码内容, 是否已遇到终止块))`；数据不够时为 `None`。
fn decode_chunked(buf: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = buf[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let size_str = String::from_utf8_lossy(&buf[pos..line_end]);
        let size =
            usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16).ok()?;
        if size == 0 {
            return Some((out, true));
        }
        let data_start = line_end + 2;
        if buf.len() < data_start + size + 2 {
            return None;
        }
        if buf[data_start + size..data_start + size + 2] != *b"\r\n" {
            return None;
        }
        out.extend_from_slice(&buf[data_start..data_start + size]);
        pos = data_start + size + 2;
    }
}

fn resolve_redirect(base: &Url, location: &str) -> Option<String> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Some(location.to_string());
    }
    if let Some(rest) = location.strip_prefix("//") {
        return Some(format!("{}://{}", base.scheme, rest));
    }
    if location.starts_with('/') {
        return Some(format!(
            "{}://{}:{}{}",
            base.scheme, base.host, base.port, location
        ));
    }
    None
}

/// 官方 `main/commands/all/api/shared.go` 的 `fetchHTTPContent`：api CLI 的远程参数
/// 只认 `http(s)://`，错误文案也比配置加载那条短（`fmt.Errorf` 不挂 inner chain）。
pub(crate) fn fetch_api_arg(target: &str) -> Result<Vec<u8>, String> {
    let url = Url::parse(target).map_err(|_| {
        let scheme = target.split(':').next().unwrap_or("");
        format!("invalid scheme: {scheme}")
    })?;
    if url.scheme != "http" && url.scheme != "https" {
        return Err(format!("invalid scheme: {}", url.scheme));
    }
    let mut cur = url;
    let mut redirects = 0usize;
    loop {
        let mut conn = open_stream(&cur, "").map_err(|_| format!("failed to dial to {target}"))?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n\r\n",
            cur.path,
            cur.host_header()
        );
        conn.write_all(req.as_bytes())
            .map_err(|_| format!("failed to dial to {target}"))?;
        let _ = conn.flush();
        let resp = read_response(&mut conn)
            .map_err(|e| e.split_once(" > ").map(|(_, b)| b.to_string()).unwrap_or(e))?;
        if (300..400).contains(&resp.status) {
            if let Some(loc) = resp.header("location").map(|s| s.to_string()) {
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    return Err(format!("failed to dial to {target}"));
                }
                match resolve_redirect(&cur, &loc) {
                    Some(next) => {
                        cur =
                            Url::parse(&next).map_err(|_| format!("failed to dial to {target}"))?;
                        continue;
                    }
                    None => return Err(format!("failed to dial to {target}")),
                }
            }
        }
        if resp.status != 200 {
            return Err(format!("unexpected HTTP status code: {}", resp.status));
        }
        return Ok(resp.body);
    }
}

/// 官方 `FetchHTTPContent`：返回响应体，错误文本为官方链的内层
/// （不含 `main/confloader/external:` 前缀，由调用方补）。
pub(crate) fn fetch_http_content(target: &str) -> Result<Vec<u8>, String> {
    let (http_url, socket_path) = split_http_unix(target);
    let mut url = Url::parse(&http_url).map_err(|e| format!("invalid URL: {target} > {e}"))?;
    let mut redirects = 0usize;
    loop {
        let dial_wrap = |e: String| format!("failed to dial to {target} > Get \"{http_url}\": {e}");
        let mut conn = open_stream(&url, &socket_path).map_err(dial_wrap)?;
        let host_header = if socket_path.is_empty() {
            url.host_header()
        } else {
            format!("localhost:{}", url.port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n\r\n",
            url.path
        );
        conn.write_all(req.as_bytes())
            .map_err(|e| dial_wrap(io_err_text(&e)))?;
        let _ = conn.flush();
        let resp = read_response(&mut conn)?;
        if (300..400).contains(&resp.status) {
            if let Some(loc) = resp.header("location").map(|s| s.to_string()) {
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    // 官方这里是 `url.Error{URL: <Location 原样>}`：相对路径就只显示路径。
                    return Err(format!(
                        "failed to dial to {target} > Get \"{loc}\": stopped after 10 redirects"
                    ));
                }
                match resolve_redirect(&url, &loc) {
                    Some(next) => {
                        url = Url::parse(&next).map_err(dial_wrap)?;
                        continue;
                    }
                    None => return Err(dial_wrap("invalid redirect location".to_string())),
                }
            }
        }
        if resp.status != 200 {
            return Err(format!("unexpected HTTP status code: {}", resp.status));
        }
        return Ok(resp.body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- is_remote_source / canonical_target ----------

    #[test]
    fn is_remote_source_schemes_and_special() {
        assert!(is_remote_source("http://x/a"));
        assert!(is_remote_source("https://x/a"));
        assert!(is_remote_source("http+unix:///x.sock/api"));
        assert!(is_remote_source("@abstract-sock"));
        assert!(is_remote_source("/run/x.sock:/api")); // 绝对路径含 :/
        assert!(!is_remote_source(""));
        assert!(!is_remote_source("relative/path"));
        assert!(!is_remote_source("plain-file"));
    }

    #[test]
    fn canonical_target_passthrough_and_deprecated_prefix() {
        // 非 http+unix:// 原样返回。
        assert_eq!(canonical_target("/run/x.sock:/api"), "/run/x.sock:/api");
        assert_eq!(canonical_target("http://x/a"), "http://x/a");
        // 弃用前缀：`.sock/` 处把斜杠换成冒号。
        assert_eq!(
            canonical_target("http+unix:///run/x.sock/api/v1"),
            "/run/x.sock:/api/v1"
        );
        // 没有 `.sock/` 分隔时仅去掉前缀。
        assert_eq!(canonical_target("http+unix:///run/x.sock"), "/run/x.sock");
    }

    // ---------- split_http_unix ----------

    #[test]
    fn split_http_unix_plain_target() {
        assert_eq!(
            split_http_unix("http://x/a"),
            ("http://x/a".into(), String::new())
        );
        assert_eq!(split_http_unix(""), (String::new(), String::new()));
    }

    #[test]
    fn split_http_unix_socket_path_with_api() {
        assert_eq!(
            split_http_unix("/run/x.sock:/api/v1"),
            ("http://localhost/api/v1".into(), "/run/x.sock".into())
        );
        assert_eq!(
            split_http_unix("@abstract:/api"),
            ("http://localhost/api".into(), "@abstract".into())
        );
    }

    #[test]
    fn split_http_unix_socket_path_without_api() {
        assert_eq!(
            split_http_unix("/run/x.sock"),
            ("http://localhost/".into(), "/run/x.sock".into())
        );
    }

    // ---------- resolve_socket_path ----------

    #[test]
    fn resolve_socket_path_non_padded_unchanged() {
        assert_eq!(resolve_socket_path("/run/x.sock"), "/run/x.sock");
        assert_eq!(resolve_socket_path("@abstract"), "@abstract");
    }

    #[test]
    fn resolve_socket_path_double_at_strips_one_and_pads() {
        let out = resolve_socket_path("@@foo");
        // 去掉第一个 @ 后剩 "@foo"，再补零到 108 字节。
        assert!(out.starts_with("@foo"));
        assert_eq!(out.len(), 108);
        assert!(out.as_bytes()[4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn resolve_socket_path_long_name_truncated() {
        let long = format!("@@{}", "a".repeat(200));
        let out = resolve_socket_path(&long);
        assert_eq!(out.len(), 108);
    }

    // ---------- Url::parse ----------

    #[test]
    fn url_parse_basic_and_default_ports() {
        let u = Url::parse("http://example.com/path?q=1").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 80);
        assert_eq!(u.path, "/path?q=1");

        let u = Url::parse("https://example.com").unwrap();
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/");
    }

    #[test]
    fn url_parse_explicit_port() {
        let u = Url::parse("http://example.com:8080/api").unwrap();
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/api");
    }

    #[test]
    fn url_parse_ipv6_bracketed() {
        let u = Url::parse("http://[::1]:8080/api").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/api");

        let u = Url::parse("https://[2001:db8::1]/").unwrap();
        assert_eq!(u.host, "2001:db8::1");
        assert_eq!(u.port, 443);
    }

    #[test]
    fn url_parse_errors() {
        assert!(Url::parse("example.com/path").is_err()); // 无 scheme
        assert!(Url::parse("ftp://example.com").is_err()); // 不支持的 scheme
        assert!(Url::parse("http:///path").is_err()); // 空 host
        assert!(Url::parse("http://host:99999").is_err()); // 端口超 u16
        assert!(Url::parse("http://[::1/path").is_err()); // 缺 ]
    }

    #[test]
    fn url_parse_non_numeric_port_treated_as_host() {
        // 实际行为：非数字端口段不报错，整体当作 host（复刻宽松解析）。
        let u = Url::parse("http://host:abc/").unwrap();
        assert_eq!(u.host, "host:abc");
        assert_eq!(u.port, 80);
    }

    // ---------- Url::host_header ----------

    #[test]
    fn url_host_header_default_and_custom() {
        assert_eq!(Url::parse("http://h.com/").unwrap().host_header(), "h.com");
        assert_eq!(Url::parse("https://h.com/").unwrap().host_header(), "h.com");
        assert_eq!(
            Url::parse("http://h.com:8080/").unwrap().host_header(),
            "h.com:8080"
        );
        assert_eq!(
            Url::parse("https://h.com:8443/").unwrap().host_header(),
            "h.com:8443"
        );
    }

    #[test]
    fn url_host_header_ipv6() {
        // 非默认端口加方括号；默认端口分支直接返回 host（与 Go Host 行为一致）。
        assert_eq!(
            Url::parse("http://[::1]:8080/").unwrap().host_header(),
            "[::1]:8080"
        );
        assert_eq!(
            Url::parse("https://[::1]:8443/").unwrap().host_header(),
            "[::1]:8443"
        );
        assert_eq!(Url::parse("http://[::1]/").unwrap().host_header(), "::1");
    }

    // ---------- io_err_text ----------

    #[test]
    fn io_err_text_known_kinds() {
        assert_eq!(
            io_err_text(&std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            "connect: connection refused"
        );
        assert_eq!(
            io_err_text(&std::io::Error::from(std::io::ErrorKind::TimedOut)),
            "i/o timeout"
        );
        assert_eq!(
            io_err_text(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            "unexpected EOF"
        );
    }

    #[test]
    fn io_err_text_strips_os_error_suffix() {
        let e = std::io::Error::from_raw_os_error(2);
        let text = io_err_text(&e);
        assert!(!text.contains("(os error"), "应去掉 os error 后缀：{text}");
    }

    // ---------- find_header_end ----------

    #[test]
    fn find_header_end_finds_blank_line() {
        let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab";
        let end = find_header_end(buf).unwrap();
        assert_eq!(&buf[end..end + 4], b"\r\n\r\n");
        assert_eq!(&buf[end + 4..], b"ab"); // 头结束后是 body
        assert_eq!(find_header_end(b"no headers"), None);
        assert_eq!(find_header_end(b""), None);
        // 仅 \n\n 不构成 HTTP 头结束。
        assert_eq!(find_header_end(b"a: b\n\n"), None);
    }

    // ---------- decode_chunked ----------

    #[test]
    fn decode_chunked_single_block() {
        let buf = b"5\r\nHello\r\n0\r\n\r\n";
        let (out, done) = decode_chunked(buf).unwrap();
        assert_eq!(out, b"Hello");
        assert!(done);
    }

    #[test]
    fn decode_chunked_multiple_blocks() {
        let buf = b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n";
        let (out, done) = decode_chunked(buf).unwrap();
        assert_eq!(out, b"Hello World");
        assert!(done);
    }

    #[test]
    fn decode_chunked_extension_and_hex_size() {
        let buf = b"5;foo=bar\r\nHello\r\nA\r\n0123456789\r\n0\r\n\r\n";
        let (out, done) = decode_chunked(buf).unwrap();
        assert_eq!(out, b"Hello0123456789");
        assert!(done);
    }

    #[test]
    fn decode_chunked_incomplete_returns_none() {
        // 声明 5 字节但数据不足。
        assert!(decode_chunked(b"5\r\nHel").is_none());
        // 块尾缺少 CRLF。
        assert!(decode_chunked(b"5\r\nHelloXX").is_none());
        // 空终止块立即完成（不要求尾部 trailer）。
        let (_, done) = decode_chunked(b"0\r\n").unwrap();
        assert!(done);
    }

    // ---------- resolve_redirect ----------

    fn base() -> Url {
        Url::parse("http://example.com:8080/base/path").unwrap()
    }

    #[test]
    fn resolve_redirect_absolute_and_protocol_relative() {
        let b = base();
        assert_eq!(
            resolve_redirect(&b, "https://other.com/x"),
            Some("https://other.com/x".into())
        );
        assert_eq!(
            resolve_redirect(&b, "//cdn.example.com/a"),
            Some("http://cdn.example.com/a".into())
        );
    }

    #[test]
    fn resolve_redirect_root_relative_uses_base_host_port() {
        let b = base();
        assert_eq!(
            resolve_redirect(&b, "/new/path"),
            Some("http://example.com:8080/new/path".into())
        );
    }

    #[test]
    fn resolve_redirect_relative_path_unsupported() {
        // 代码只处理绝对 URL、协议相对与根相对；普通相对路径返回 None。
        let b = base();
        assert_eq!(resolve_redirect(&b, "sub/page"), None);
    }

    // ---------- Response::header ----------

    #[test]
    fn response_header_case_insensitive_and_missing() {
        let resp = Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: vec![],
        };
        assert_eq!(resp.header("content-type"), Some("application/json"));
        assert_eq!(resp.header("CONTENT-TYPE"), Some("application/json"));
        assert_eq!(resp.header("x-missing"), None);
    }
}
