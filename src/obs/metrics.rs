//! `/debug/vars` expvar endpoint — what v2rayN polls for its traffic display.
//!
//! Official Xray ships this through `app/metrics`: `"metrics": {"listen": ...}`
//! starts an HTTP server whose `stats` expvar value is
//! `{"inbound": {tag: {uplink, downlink}}, "outbound": {...}, "user": {...}}`
//! (`app/metrics/metrics.go:41-64`). v2rayN reads `stats.outbound` only
//! (`ServiceLib/Services/Statistics/StatisticsXrayService.cs`), so the shape and
//! the numeric values matter more than the surrounding expvar keys.

use std::collections::BTreeMap;
use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The `stats` value exactly as expvar marshals it.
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

/// Serve the expvar endpoint on `listen` until the process dies.
pub async fn serve(listen: &str) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("rxray: metrics listening on {listen}");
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
    // Official serves expvar from http.DefaultServeMux, so only /debug/vars
    // exists (plus pprof, which we do not implement).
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

    #[test]
    fn stats_value_matches_expvar_shape() {
        let cfg: crate::config::Config = serde_json::from_str("{}").unwrap();
        crate::stats::configure(&cfg);
        crate::stats::add_outbound("metrics-test-out", 100, 200);
        let v = stats_json();
        let out = &v["stats"]["outbound"]["metrics-test-out"];
        assert_eq!(out["uplink"], 100);
        assert_eq!(out["downlink"], 200);
        // v2rayN requires the three buckets to exist even when empty.
        assert!(v["stats"]["inbound"].is_object());
        assert!(v["stats"]["user"].is_object());
    }
}
