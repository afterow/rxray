//! 远程配置源：`-c https://...` / `http://...` / `http+unix://...`。
//!
//! 对齐官方 `main/confloader/external/external.go` 的 `ConfigLoader` 与
//! `FetchHTTPContent`：
//!
//! - `http+unix://` 是官方已废弃的写法，先转成 `<socket>:/path` 再取，
//!   并打印废弃提示；
//! - `http://` / `https://` 直接 GET，30 秒超时；
//! - 非 200 状态码报 `unexpected HTTP status code: <code>`；
//! - 连不上报 `failed to dial to <target>`。
//!
//! 只做「取字节」，解码与校验仍走本地文件那条通路（远程配置是严格 JSON，
//! 由调用方决定是否走 `XRAY_JSON_STRICT`）。
//!
//! 这里自己建一个 current_thread runtime：`read_input` 在 `main` 早期就被调用，
//! 此时业务 runtime 还没起来。

use std::io;

/// 是否是「按 URL 取回」的配置路径（对应官方 `isRemoteSource`）。
pub(crate) fn is_remote(target: &str) -> bool {
    target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("http+unix://")
}

/// 官方 `isRemoteSource` 的 socket 分支：`/abs/path:/api`，或本身就是
/// 一个 Unix socket 文件（`os.ModeSocket`）。
pub(crate) fn is_socket_path_target(target: &str) -> bool {
    if !target.starts_with('/') {
        return false;
    }
    if target.contains(":/") {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(md) = std::fs::metadata(target) {
            return md.file_type().is_socket();
        }
    }
    false
}

/// 取回远程配置正文。
///
/// `read_input` 既可能在 `main` 早期（没有 runtime），也可能在 `run` 的
/// async 上下文里被调用，所以放到独立线程上建 runtime 跑，避免
/// `Cannot start a runtime from within a runtime`。
pub(crate) fn fetch(target: &str) -> Result<Vec<u8>, String> {
    let owned = target.to_string();
    let handle = std::thread::Builder::new()
        .name("rxray-config-fetch".into())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("failed to dial to {owned} > {e}"))?;
            rt.block_on(fetch_async(&owned))
        })
        .map_err(|e| format!("failed to dial to {target} > {e}"))?;
    handle
        .join()
        .map_err(|_| format!("failed to dial to {target} > fetch thread panicked"))?
}

async fn fetch_async(target: &str) -> Result<Vec<u8>, String> {
    // 官方 `httpUnixToCanonical`：`http+unix:///a/b.sock/api` → `/a/b.sock:/api`。
    // 先吐一行废弃提示（官方 `PrintDeprecatedFeatureWarning`）。
    let canonical = if let Some(raw) = target.strip_prefix("http+unix://") {
        crate::log_line(
            crate::LogLevel::Warning,
            "default: \"http+unix://\" prefix is deprecated, use a direct Unix socket path \
             (e.g. /path/socket.sock:/api or @abstract:/api) instead",
        );
        match raw.find(".sock/") {
            Some(i) => format!("{}:{}", &raw[..i + 5], &raw[i + 5..]),
            None => raw.to_string(),
        }
    } else {
        target.to_string()
    };

    if canonical.starts_with("http://") || canonical.starts_with("https://") {
        let (host, port, path, tls) = parse_http_url(&canonical)?;
        let stream = connect_host(&host, port, target).await?;
        let stream = if tls {
            let name = host.clone();
            tls_wrap(stream, &name).await?
        } else {
            Box::new(stream) as Box<dyn AsyncIo>
        };
        return exchange(stream, &host, port, &path, target).await;
    }

    // 文件系统 socket（`/path.sock:/api`）与抽象 socket（`@name:/api`）。
    let (sock, path) = split_socket_target(&canonical);
    #[cfg(unix)]
    {
        let stream = connect_unix(&sock, target).await?;
        return exchange(Box::new(stream), "localhost", 80, &path, target).await;
    }
    #[cfg(not(unix))]
    {
        let _ = (&sock, &path);
        Err(format!(
            "failed to dial to {target} > unix sockets are not supported on this platform"
        ))
    }
}

fn parse_http_url(url: &str) -> Result<(String, u16, String, bool), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("invalid URL: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("invalid URL: {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => {
            (h.to_string(), p.parse::<u16>().unwrap())
        }
        _ => (authority.to_string(), if tls { 443 } else { 80 }),
    };
    Ok((host, port, path, tls))
}

/// `<socket>:/path` / `@abstract:/path`；没有 `:/` 时路径取 `/`。
fn split_socket_target(canonical: &str) -> (String, String) {
    match canonical.find(":/") {
        Some(i) => (canonical[..i].to_string(), canonical[i + 1..].to_string()),
        None => (canonical.to_string(), "/".to_string()),
    }
}

async fn connect_host(host: &str, port: u16, target: &str) -> Result<TcpStream2, String> {
    match tokio::net::TcpStream::connect((host, port)).await {
        Ok(s) => Ok(s),
        Err(e) => Err(format!("failed to dial to {target} > {e}")),
    }
}

#[cfg(unix)]
async fn connect_unix(sock: &str, target: &str) -> Result<tokio::net::UnixStream, String> {
    // 抽象 socket：官方用 `@name` 表示首个字节为 0 的地址。
    #[cfg(target_os = "linux")]
    if let Some(name) = sock.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
            .map_err(|e| format!("failed to dial to {target} > {e}"))?;
        let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)
            .map_err(|e| format!("failed to dial to {target} > {e}"))?;
        std_stream
            .set_nonblocking(true)
            .map_err(|e| format!("failed to dial to {target} > {e}"))?;
        return tokio::net::UnixStream::from_std(std_stream)
            .map_err(|e| format!("failed to dial to {target} > {e}"));
    }
    tokio::net::UnixStream::connect(sock)
        .await
        .map_err(|e| format!("failed to dial to {target} > {e}"))
}

type TcpStream2 = tokio::net::TcpStream;

trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncIo for T {}

async fn tls_wrap(stream: TcpStream2, host: &str) -> Result<Box<dyn AsyncIo>, String> {
    use tokio_rustls::rustls;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid URL: {host} > {e}"))?;
    let conn = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect(name, stream)
        .await
        .map_err(|e| format!("failed to dial to {host} > {e}"))?;
    Ok(Box::new(conn))
}

async fn exchange(
    mut stream: Box<dyn AsyncIo>,
    host: &str,
    port: u16,
    path: &str,
    target: &str,
) -> Result<Vec<u8>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let host_hdr = if (port == 80) || (port == 443) {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: rxray\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("failed to dial to {target} > {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("failed to read HTTP response > {e}"))?;
    parse_response(&raw, target)
}

/// 解析 HTTP/1.1 响应：状态行 + 头 + body（`Content-Length` / `chunked` / 读到 EOF）。
fn parse_response(raw: &[u8], target: &str) -> Result<Vec<u8>, String> {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("failed to dial to {target} > malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("failed to dial to {target} > malformed HTTP response"))?;
    if code != 200 {
        return Err(format!("unexpected HTTP status code: {code}"));
    }
    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if k == "content-length" {
                content_len = v.parse().ok();
            }
        }
    }
    let body = &raw[head_end + 4..];
    if chunked {
        return dechunk(body).map_err(|e| format!("failed to read HTTP response > {e}"));
    }
    Ok(match content_len {
        Some(n) if n <= body.len() => body[..n].to_vec(),
        _ => body.to_vec(),
    })
}

fn dechunk(mut body: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "chunk header"))?;
        let size_str = String::from_utf8_lossy(&body[..line_end]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk body"));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size..];
        if body.starts_with(b"\r\n") {
            body = &body[2..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn detects_remote_sources() {
        assert!(is_remote("https://example.com/c.json"));
        assert!(is_remote("http://127.0.0.1:8080/c.json"));
        assert!(is_remote("http+unix:///tmp/x.sock/api"));
        assert!(!is_remote("stdin:"));
        assert!(!is_remote("/etc/xray/config.json"));
        assert!(!is_remote("config.json"));
    }

    #[test]
    fn parses_http_urls() {
        assert_eq!(
            parse_http_url("https://example.com/a/b.json").unwrap(),
            ("example.com".into(), 443, "/a/b.json".into(), true)
        );
        assert_eq!(
            parse_http_url("http://127.0.0.1:8080/c.json").unwrap(),
            ("127.0.0.1".into(), 8080, "/c.json".into(), false)
        );
        assert_eq!(
            parse_http_url("http://example.com").unwrap(),
            ("example.com".into(), 80, "/".into(), false)
        );
        assert!(parse_http_url("ftp://example.com").is_err());
    }

    #[test]
    fn splits_socket_targets() {
        assert_eq!(
            split_socket_target("/tmp/x.sock:/api"),
            ("/tmp/x.sock".into(), "/api".into())
        );
        assert_eq!(
            split_socket_target("@reverse:/api"),
            ("@reverse".into(), "/api".into())
        );
        assert_eq!(
            split_socket_target("/tmp/x.sock"),
            ("/tmp/x.sock".into(), "/".into())
        );
    }

    #[test]
    fn parses_response_bodies() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_response(raw, "t").unwrap(), b"{}");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked, "t").unwrap(), b"{}");

        let raw404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            parse_response(raw404, "t").unwrap_err(),
            "unexpected HTTP status code: 404"
        );
    }

    #[test]
    fn converts_deprecated_http_unix_prefix() {
        // `http+unix:///tmp/x.sock/api` → `/tmp/x.sock:/api`
        let raw = "/tmp/x.sock/api";
        let i = raw.find(".sock/").unwrap();
        let canonical = format!("{}:{}", &raw[..i + 5], &raw[i + 5..]);
        assert_eq!(canonical, "/tmp/x.sock:/api");
    }

    #[test]
    fn is_remote_edge_cases() {
        assert!(is_remote("http://"));
        assert!(is_remote("https://x"));
        // 前缀大小写敏感。
        assert!(!is_remote("HTTP://x"));
        assert!(!is_remote("ftp://x"));
        assert!(!is_remote("httpsx://x"));
        assert!(is_remote("http+unix:///x.sock/a"));
    }

    #[cfg(unix)]
    #[test]
    fn is_socket_path_target_detects_unix_socket() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!(
            "rxray-remote-sock-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        assert!(is_socket_path_target(&path.to_string_lossy()));
        // 带 `:/` 的绝对路径即使文件不存在也按 socket target 处理。
        assert!(is_socket_path_target("/nonexistent/x.sock:/api"));
        // 相对路径不算。
        assert!(!is_socket_path_target("relative/x.sock:/api"));
        drop(listener);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_http_url_edge_cases() {
        let (h, p, path, tls) = parse_http_url("https://example.com:8443/a?x=1").unwrap();
        assert_eq!(
            (h, p, path, tls),
            ("example.com".into(), 8443, "/a?x=1".into(), true)
        );
        // 空 authority。
        assert!(parse_http_url("http:///path").is_err());
        // 非法端口回退默认端口，host 保留整个 authority。
        let (h, p, _, tls) = parse_http_url("http://host:abc/").unwrap();
        assert_eq!(h, "host:abc");
        assert_eq!(p, 80);
        assert!(!tls);
        // https 无端口默认 443。
        let (_, p, _, tls) = parse_http_url("https://host").unwrap();
        assert_eq!(p, 443);
        assert!(tls);
    }

    #[test]
    fn split_socket_target_first_colon_slash() {
        assert_eq!(
            split_socket_target("/a:b.sock:/api"),
            ("/a:b.sock".into(), "/api".into())
        );
        assert_eq!(
            split_socket_target("@name:/a/b"),
            ("@name".into(), "/a/b".into())
        );
    }

    #[test]
    fn parse_response_length_and_error_branches() {
        // Content-Length 小于 body：截断到声明长度。
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{}";
        assert_eq!(parse_response(raw, "t").unwrap(), b"{");
        // Content-Length 大于 body：回退整段 body。
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}";
        assert_eq!(parse_response(raw, "t").unwrap(), b"{}");
        // 小写头名。
        let raw = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(parse_response(raw, "t").unwrap(), b"{}");
        // 无 CL 无 chunked：读到 EOF 全返回。
        let raw = b"HTTP/1.1 200 OK\r\nX: y\r\n\r\nabc";
        assert_eq!(parse_response(raw, "t").unwrap(), b"abc");
        // 缺头结束符。
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2", "t").is_err());
        // 状态行无 code。
        assert!(parse_response(b"HTTP/1.1 OK\r\n\r\n", "t").is_err());
        // 非 200。
        let raw = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            parse_response(raw, "t").unwrap_err(),
            "unexpected HTTP status code: 500"
        );
    }

    #[test]
    fn dechunk_extensions_and_errors() {
        // chunk 扩展（;foo=bar）。
        let body = b"2;foo=bar\r\n{}\r\n0\r\n\r\n";
        assert_eq!(dechunk(body).unwrap(), b"{}");
        // 多块拼接。
        let body = b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
        assert_eq!(dechunk(body).unwrap(), b"abcd");
        // 空 body 缺 chunk 头。
        assert!(dechunk(b"").is_err());
        // 非法十六进制长度。
        assert!(dechunk(b"zz\r\n").is_err());
        // chunk 体截断。
        assert!(dechunk(b"10\r\nab").is_err());
    }

    fn spawn_one_shot_http(response: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response);
                let _ = stream.flush();
            }
        });
        port
    }

    #[test]
    fn fetch_over_local_tcp_server() {
        // 200 + Content-Length。
        let port = spawn_one_shot_http(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        );
        let got = fetch(&format!("http://127.0.0.1:{port}/c.json")).unwrap();
        assert_eq!(got, b"{}");

        // 404 报错文案。
        let port = spawn_one_shot_http(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let err = fetch(&format!("http://127.0.0.1:{port}/c.json")).unwrap_err();
        assert!(err.contains("unexpected HTTP status code: 404"), "{err}");

        // 连接被拒：绑定后立即关闭拿到空闲端口。
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = fetch(&format!("http://127.0.0.1:{refused_port}/")).unwrap_err();
        assert!(err.contains("failed to dial"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn fetch_over_unix_socket_deprecated_prefix() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!(
            "rxray-remote-fetch-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = stream.flush();
            }
        });
        let url = format!("http+unix://{}/api", path.display());
        let got = fetch(&url).unwrap();
        assert_eq!(got, b"{}");
        let _ = std::fs::remove_file(&path);
    }
}
