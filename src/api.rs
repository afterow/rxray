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
