//! Minimal StatsService over gRPC (hand-rolled protobuf), so the official
//! `xray api statsquery` client can read rxray's counters.

use std::io;

use bytes::Bytes;

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn put_tagged(field: u8, wire: u8, out: &mut Vec<u8>) {
    varint(((field as u64) << 3) | wire as u64, out);
}

fn put_string(field: u8, s: &str, out: &mut Vec<u8>) {
    put_tagged(field, 2, out);
    varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn put_u64(field: u8, v: u64, out: &mut Vec<u8>) {
    put_tagged(field, 0, out);
    varint(v, out);
}

fn put_bool(field: u8, v: bool, out: &mut Vec<u8>) {
    put_u64(field, v as u64, out);
}

fn read_varint(buf: &[u8], off: &mut usize) -> Option<u64> {
    let mut shift = 0u64;
    let mut out = 0u64;
    loop {
        let b = *buf.get(*off)?;
        *off += 1;
        out |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(out);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// Decode the two request messages we care about: `{ string, bool }`.
fn decode_request(buf: &[u8]) -> (String, bool) {
    let mut off = 0usize;
    let mut name = String::new();
    let mut reset = false;
    while off < buf.len() {
        let Some(key) = read_varint(buf, &mut off) else { break };
        let field = (key >> 3) as u8;
        let wire = (key & 7) as u8;
        match (field, wire) {
            (1, 2) => {
                let Some(len) = read_varint(buf, &mut off) else { break };
                let Some(slice) = buf.get(off..off + len as usize) else { break };
                name = String::from_utf8_lossy(slice).into_owned();
                off += len as usize;
            }
            (2, 0) => reset = read_varint(buf, &mut off).unwrap_or(0) != 0,
            (_, 0) => {
                read_varint(buf, &mut off);
            }
            (_, 2) => {
                let Some(len) = read_varint(buf, &mut off) else { break };
                off += len as usize;
            }
            (_, 5) => off += 4,
            (_, 1) => off += 8,
            _ => break,
        }
    }
    (name, reset)
}

fn stat_message(name: &str, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_string(1, name, &mut out);
    put_u64(2, value, &mut out);
    out
}

fn grpc_frame(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 5);
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    out
}

/// Decode a `Stat` message: `{ string name = 1; int64 value = 2; }`.
fn decode_stat(buf: &[u8]) -> Option<(String, u64)> {
    let mut off = 0usize;
    let mut name = String::new();
    let mut value = 0u64;
    while off < buf.len() {
        let key = read_varint(buf, &mut off)?;
        let field = (key >> 3) as u8;
        match (field, (key & 7) as u8) {
            (1, 2) => {
                let len = read_varint(buf, &mut off)? as usize;
                let slice = buf.get(off..off + len)?;
                name = String::from_utf8_lossy(slice).into_owned();
                off += len;
            }
            (2, 0) => value = read_varint(buf, &mut off)?,
            (_, 0) => {
                read_varint(buf, &mut off)?;
            }
            (_, 2) => {
                let len = read_varint(buf, &mut off)? as usize;
                off += len;
            }
            (_, 5) => off += 4,
            (_, 1) => off += 8,
            _ => return None,
        }
    }
    Some((name, value))
}

/// Split a gRPC response body into `(name, value)` stats.
fn decode_response(body: &[u8]) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 5 <= body.len() {
        let len = u32::from_be_bytes([body[off + 1], body[off + 2], body[off + 3], body[off + 4]]) as usize;
        let Some(msg) = body.get(off + 5..off + 5 + len) else { break };
        // QueryStats wraps each entry as field 1 (embedded Stat).
        let mut inner = msg;
        if field_one_len(msg).is_some() {
            inner = &msg[..];
        }
        let mut o = 0usize;
        while o < inner.len() {
            let Some(key) = read_varint(inner, &mut o) else { break };
            if (key >> 3) as u8 == 1 && (key & 7) as u8 == 2 {
                let Some(l) = read_varint(inner, &mut o) else { break };
                let Some(stat) = inner.get(o..o + l as usize) else { break };
                if let Some(pair) = decode_stat(stat) {
                    out.push(pair);
                }
                o += l as usize;
            } else {
                break;
            }
        }
        off += 5 + len;
    }
    out
}

fn field_one_len(msg: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    let key = read_varint(msg, &mut off)?;
    if (key >> 3) as u8 == 1 && (key & 7) as u8 == 2 {
        let len = read_varint(msg, &mut off)? as usize;
        if off + len <= msg.len() {
            return Some(len);
        }
    }
    None
}

/// `xray api statsquery` / `xray api stats` — talk to the gRPC StatsService and
/// print the same JSON shape the official CLI prints.
pub async fn cli(method: &str, server: &str, name: &str, reset: bool) -> Result<String, String> {
    let (path, payload) = match method {
        "statsquery" => {
            let mut msg = Vec::new();
            put_string(1, name, &mut msg);
            put_bool(2, reset, &mut msg);
            ("/xray.app.stats.command.StatsService/QueryStats", msg)
        }
        "stats" => {
            let mut msg = Vec::new();
            put_string(1, name, &mut msg);
            put_bool(2, reset, &mut msg);
            ("/xray.app.stats.command.StatsService/GetStats", msg)
        }
        other => return Err(format!("unsupported method: {other}")),
    };

    let stream = tokio::net::TcpStream::connect(server)
        .await
        .map_err(|e| format!("connect {server}: {e}"))?;
    let (mut h2, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("h2 handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = format!("http://{server}{path}");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| format!("request: {e}"))?;
    let (resp, mut send) = h2.send_request(req, false).map_err(|e| format!("send: {e}"))?;
    send.send_data(Bytes::from(grpc_frame(&payload)), true)
        .map_err(|e| format!("send body: {e}"))?;
    let resp = resp.await.map_err(|e| format!("response: {e}"))?;
    let status = resp.headers().get("grpc-status").and_then(|v| v.to_str().ok()).unwrap_or("0");
    if status != "0" {
        return Err(format!("grpc-status {status}"));
    }
    let mut body = resp.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("read body: {e}"))?;
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|e| format!("release: {e}"))?;
        data.extend_from_slice(&chunk);
    }

    let rows = decode_response(&data);
    let json = if method == "stats" {
        let (n, v) = rows.first().cloned().unwrap_or((name.to_string(), 0));
        serde_json::json!({ "stat": { "name": n, "value": v } })
    } else {
        serde_json::json!({
            "stat": rows.into_iter().map(|(n, v)| serde_json::json!({"name": n, "value": v})).collect::<Vec<_>>(),
        })
    };
    Ok(serde_json::to_string_pretty(&json).unwrap_or_else(|_| "{}".to_string()))
}

/// Serve StatsService on `listen` (h2, no TLS — same as xray's `api` inbound).
pub async fn serve(listen: &str) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!("rxray: stats api listening on {listen}");
    loop {
        let (client, _) = listener.accept().await?;
        tokio::spawn(async move {
            let _ = serve_conn(client).await;
        });
    }
}

async fn serve_conn(client: tokio::net::TcpStream) -> io::Result<()> {
    let mut conn = h2::server::handshake(client).await.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    while let Some(req) = conn.accept().await {
        let (req, mut respond) = match req {
            Ok(v) => v,
            Err(_) => break,
        };
        tokio::spawn(async move {
            let path = req.uri().path().to_string();
            let mut body = req.into_body();
            let mut buf = Vec::new();
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(data) => {
                        let len = data.len();
                        let _ = body.flow_control().release_capacity(len);
                        buf.extend_from_slice(&data);
                    }
                    Err(_) => break,
                }
            }
            // Strip the 5-byte gRPC prefix if present.
            let payload = if buf.len() >= 5 && buf[0] == 0 { &buf[5..] } else { &buf[..] };
            let (name, reset) = decode_request(payload);

            let mut msg = Vec::new();
            let mut status = 0u64;
            match path.as_str() {
                "/xray.app.stats.command.StatsService/GetStats" => {
                    let value = crate::stats::get(&name, reset).unwrap_or(0);
                    let stat = stat_message(&name, value);
                    put_tagged(1, 2, &mut msg);
                    varint(stat.len() as u64, &mut msg);
                    msg.extend_from_slice(&stat);
                }
                "/xray.app.stats.command.StatsService/QueryStats" => {
                    for (n, v) in crate::stats::query(&name, reset) {
                        let stat = stat_message(&n, v);
                        put_tagged(1, 2, &mut msg);
                        varint(stat.len() as u64, &mut msg);
                        msg.extend_from_slice(&stat);
                    }
                }
                _ => status = 12, // UNIMPLEMENTED
            }
            let mut resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .header("grpc-encoding", "identity")
                .body(())
                .unwrap();
            if status != 0 {
                resp.headers_mut().insert("grpc-status", status.to_string().parse().unwrap());
            }
            let Ok(mut send) = respond.send_response(resp, status != 0) else { return };
            if status == 0 {
                let framed = grpc_frame(&msg);
                let _ = send.send_data(Bytes::from(framed), false);
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                let _ = send.send_trailers(trailers);
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let mut out = Vec::new();
        put_string(1, "outbound>>>proxy>>>traffic>>>uplink", &mut out);
        put_bool(2, true, &mut out);
        let (name, reset) = decode_request(&out);
        assert_eq!(name, "outbound>>>proxy>>>traffic>>>uplink");
        assert!(reset);
    }
}
