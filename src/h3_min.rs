//! 最小 HTTP/3 客户端：只用于 hysteria 的 `POST /auth` 请求。
//!
//! 目的：不依赖 `h3` crate 的完整 QPACK 实现（它会把请求头编成动态表引用，
//! 而 rxray 自研的 h3 服务端只解静态表）。这里固定走「静态表 / 字面量」编码，
//! 并在 SETTINGS 中声明 `QPACK_MAX_TABLE_CAPACITY = 0`，因此：
//! - 官方 `quic-go` 服务端能正常解码（静态表是 RFC 9204 的标准编码）；
//! - rxray 自研服务端（`hysteria_server`）也能解码，闭合 rxray↔rxray 的 hysteria 数据面。
//!
//! 只实现 hysteria auth 需要的最小帧集合：SETTINGS、HEADERS（无 DATA 请求体）。

use std::io;
use std::time::Duration;

use bytes::Bytes;
use quinn::{Connection, RecvStream, SendStream};

const STREAM_TYPE_CONTROL: u64 = 0x0;
const STREAM_TYPE_QPACK_ENCODER: u64 = 0x2;
const STREAM_TYPE_QPACK_DECODER: u64 = 0x3;

const FRAME_DATA: u64 = 0x0;
const FRAME_HEADERS: u64 = 0x1;
const FRAME_SETTINGS: u64 = 0x4;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x1;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x6;

fn put_varint(buf: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        buf.push(v as u8);
    } else if v < 1 << 14 {
        buf.push(0x40 | (v >> 8) as u8);
        buf.push(v as u8);
    } else if v < 1 << 30 {
        buf.extend_from_slice(&(0x8000_0000u32 | v as u32).to_be_bytes());
    } else {
        buf.extend_from_slice(&(0xC000_0000_0000_0000u64 | v).to_be_bytes());
    }
}

async fn write_frame(w: &mut SendStream, kind: u64, payload: &[u8]) -> io::Result<()> {
    let mut head = Vec::with_capacity(16);
    put_varint(&mut head, kind);
    put_varint(&mut head, payload.len() as u64);
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    Ok(())
}

async fn read_varint(r: &mut RecvStream) -> io::Result<u64> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).await.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3 read: {e}")))?;
    let len = (b[0] >> 6) as usize + 1;
    let mut v = (b[0] & 0x3f) as u64;
    for _ in 1..len {
        let mut c = [0u8; 1];
        r.read_exact(&mut c).await.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3 read: {e}")))?;
        v = (v << 8) | c[0] as u64;
    }
    Ok(v)
}

async fn read_frame(r: &mut RecvStream) -> io::Result<(u64, Vec<u8>)> {
    let kind = read_varint(r).await?;
    let len = read_varint(r).await?;
    if len > 1 << 20 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        r.read_exact(&mut buf).await.map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3 read: {e}")))?;
    }
    Ok((kind, buf))
}

fn qpack_encode(fields: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    let hf: Vec<crate::h3_qpack::HeaderField> = fields
        .iter()
        .map(|(k, v)| crate::h3_qpack::HeaderField::new(k.to_ascii_lowercase(), v.clone()))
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

/// 建立 HTTP/3 的客户端侧状态：控制流（SETTINGS）+ QPACK encoder/decoder 流。
///
/// 三条单向流都要保持打开到连接结束，否则对端会认为传输语义被破坏。
pub async fn handshake(conn: &Connection) -> io::Result<()> {
    let mut ctl = conn.open_uni().await?;
    let mut buf = Vec::with_capacity(16);
    put_varint(&mut buf, STREAM_TYPE_CONTROL);
    put_varint(&mut buf, FRAME_SETTINGS);
    let mut payload = Vec::with_capacity(8);
    // 不允许动态表：本实现只用静态表/字面量编码。
    put_varint(&mut payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, 0);
    put_varint(&mut payload, SETTINGS_MAX_FIELD_SECTION_SIZE);
    put_varint(&mut payload, 65536);
    put_varint(&mut buf, payload.len() as u64);
    buf.extend_from_slice(&payload);
    ctl.write_all(&buf).await?;

    let mut enc = conn.open_uni().await?;
    enc.write_all(&[0x02]).await?;
    let mut dec = conn.open_uni().await?;
    dec.write_all(&[0x03]).await?;

    let hold = conn.clone();
    tokio::spawn(async move {
        let _streams = (ctl, enc, dec);
        while hold.close_reason().is_none() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Ok(())
}

/// 一条 hysteria auth 请求的响应。
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// 发一个无请求体的请求，读回 HEADERS 里的 `:status`。
pub async fn request(conn: &Connection, fields: &[(String, String)]) -> io::Result<Response> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h3 open stream: {e}")))?;
    let block = qpack_encode(fields);
    write_frame(&mut send, FRAME_HEADERS, &block).await?;
    // 请求无 body：HEADERS 之后立刻结束发送方向，服务端才能判定请求读完。
    let _ = send.finish();

    let mut status = 0u16;
    let mut headers = Vec::new();
    // 只关心第一个 HEADERS；DATA 帧直接丢弃。
    loop {
        let (kind, payload) = read_frame(&mut recv).await?;
        match kind {
            FRAME_HEADERS => {
                headers = qpack_decode(&payload);
                if let Some((_, v)) = headers.iter().find(|(k, _)| k == ":status") {
                    status = v.parse().unwrap_or(0);
                }
                break;
            }
            FRAME_DATA => continue,
            _ => continue,
        }
    }
    Ok(Response { status, headers })
}

/// `bytes` 的重导出，避免调用方再引依赖。
pub type H3Bytes = Bytes;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_prefix_lengths() {
        let mut b = Vec::new();
        put_varint(&mut b, 0x1);
        assert_eq!(b, vec![0x01]);
        let mut b = Vec::new();
        put_varint(&mut b, 16_383);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0] & 0xC0, 0x40);
        let mut b = Vec::new();
        put_varint(&mut b, 1 << 20);
        assert_eq!(b.len(), 4);
        assert_eq!(b[0] & 0xC0, 0x80);
        let mut b = Vec::new();
        put_varint(&mut b, u64::MAX >> 2);
        assert_eq!(b.len(), 8);
    }

    #[test]
    fn qpack_roundtrip_lowercases_names() {
        let fields = vec![
            (":method".to_string(), "POST".to_string()),
            (":path".to_string(), "/auth".to_string()),
            ("Hysteria-Auth".to_string(), "sekret".to_string()),
        ];
        let block = qpack_encode(&fields);
        let back = qpack_decode(&block);
        assert!(back.iter().any(|(k, v)| k == ":method" && v == "POST"));
        assert!(back.iter().any(|(k, v)| k == ":path" && v == "/auth"));
        // HTTP/3 要求字段名小写，编码时统一转换。
        assert!(back.iter().any(|(k, v)| k == "hysteria-auth" && v == "sekret"));
    }

    #[test]
    fn qpack_rejects_dynamic_refs() {
        // 0x00 前缀：Required Insert Count = 0；0xFF 表示引用动态表（静态解码必须拒绝）。
        let raw = vec![0x00, 0xFF];
        assert!(qpack_decode(&raw).is_empty());
    }
}
