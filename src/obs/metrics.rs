//! `/debug/vars` expvar 端点 —— v2rayN 靠它显示流量。
//!
//! 官方 Xray 通过 `app/metrics` 提供它：`"metrics": {"listen": ...}`
//! 会起一个 HTTP 服务，其 `stats` expvar 值为
//! `{"inbound": {tag: {uplink, downlink}}, "outbound": {...}, "user": {...}}`
//! （`app/metrics/metrics.go:41-64`）。v2rayN 只读 `stats.outbound`
//! （`ServiceLib/Services/Statistics/StatisticsXrayService.cs`），因此形状与
//! 具体数值比外围的 expvar 键更重要。

use std::collections::BTreeMap;
use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// expvar 序列化出来的 `stats` 值。
pub fn stats_json() -> serde_json::Value {
    let mut inbound: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut outbound: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut user: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for (scope, tag, up, down) in crate::stats::visit() {
        let item = serde_json::json!({ "uplink": up, "downlink": down });
        match scope.as_str() {
            "inbound" => {
                inbound.insert(tag, item);
            }
            "outbound" => {
                outbound.insert(tag, item);
            }
            "user" => {
                user.insert(tag, item);
            }
            _ => {}
        }
    }
    serde_json::json!({
        "stats": {
            "inbound": inbound,
            "outbound": outbound,
            "user": user,
        }
    })
}

/// 在已绑定好的 `listener` 上提供 expvar 端点，直到进程退出。
///
/// 绑定由 `app::boot` 在启动期同步完成：官方 `app/metrics` 的 listen 失败是致命
/// 错误（`Failed to start: listen tcp <addr>: bind: …`，退出码 255），
/// 所以这里不再自己 bind；`Metrics server listening on` 那行也由调用点打，
/// 保证与官方顺序一致（在入站 `creating stream worker` 之后、`listening tcp` 之前）。
pub async fn serve_listener(listener: tokio::net::TcpListener) -> io::Result<()> {
    loop {
        let (client, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = serve_conn(client).await;
        });
    }
}

async fn serve_conn(mut client: tokio::net::TcpStream) -> io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let path = path.split('?').next().unwrap_or("");
    // 官方用 http.DefaultServeMux 提供 expvar，因此只有 /debug/vars
    // 可用（外加 pprof，我们没有实现）。
    if !method.eq_ignore_ascii_case("GET") {
        return respond(
            &mut client,
            405,
            "text/plain; charset=utf-8",
            b"method not allowed\n",
        )
        .await;
    }
    match path {
        "/debug/vars" => {
            let body = stats_json().to_string();
            respond(
                &mut client,
                200,
                "application/json; charset=utf-8",
                body.as_bytes(),
            )
            .await
        }
        _ => {
            respond(
                &mut client,
                404,
                "text/plain; charset=utf-8",
                b"404 page not found\n",
            )
            .await
        }
    }
}

async fn respond(
    client: &mut tokio::net::TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let reason = match code {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(head.as_bytes()).await?;
    client.write_all(body).await?;
    client.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn stats_value_matches_expvar_shape() {
        let cfg: crate::config::Config = serde_json::from_str("{}").unwrap();
        crate::stats::configure(&cfg);
        crate::stats::add_outbound("metrics-test-out", 100, 200);
        let v = stats_json();
        let out = &v["stats"]["outbound"]["metrics-test-out"];
        assert_eq!(out["uplink"], 100);
        assert_eq!(out["downlink"], 200);
        // v2rayN 要求三个桶都存在，即使为空。
        assert!(v["stats"]["inbound"].is_object());
        assert!(v["stats"]["user"].is_object());
    }

    /// 起回环服务端直接跑 `serve_conn`，客户端发原始请求并读回完整响应。
    async fn call_serve_conn(request: &[u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_conn(stream).await
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        server.await.unwrap().unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn debug_vars_get_returns_200_json_with_content_length() {
        let cfg: crate::config::Config = serde_json::from_str("{}").unwrap();
        crate::stats::configure(&cfg);
        let resp = call_serve_conn(b"GET /debug/vars HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("Content-Type: application/json; charset=utf-8"));
        assert!(head.contains("Connection: close"));
        let cl = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap();
        assert_eq!(cl.trim(), body.len().to_string());
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert!(v["stats"]["inbound"].is_object());
        assert!(v["stats"]["outbound"].is_object());
        assert!(v["stats"]["user"].is_object());
    }

    #[tokio::test]
    async fn unknown_path_returns_404() {
        let resp = call_serve_conn(b"GET /nope HTTP/1.1\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found\r\n"), "{resp}");
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "404 page not found\n");
    }

    #[tokio::test]
    async fn non_get_method_returns_405() {
        let resp = call_serve_conn(b"POST /debug/vars HTTP/1.1\r\n\r\n").await;
        assert!(
            resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{resp}"
        );
        let (_, body) = resp.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "method not allowed\n");
    }

    #[tokio::test]
    async fn query_string_is_stripped_before_route_match() {
        let resp = call_serve_conn(b"GET /debug/vars?foo=bar HTTP/1.1\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        let resp = call_serve_conn(b"GET /nope?x=1 HTTP/1.1\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found\r\n"), "{resp}");
    }

    #[tokio::test]
    async fn empty_request_line_falls_back_to_405() {
        let resp = call_serve_conn(b"\r\n\r\n").await;
        assert!(
            resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{resp}"
        );
    }
}
