//! 最小 HTTP/3 客户端：hysteria 的 `POST /auth`，以及 QPACK 动态表验证路径。
//!
//! - `handshake` / `request`：静态表 + 字面量编码，与官方 `quic-go` 客户端同口径
//!   （`quic-go` 的 QPACK 编码器不做动态表插入，`h3` crate 默认表容量也是 0）；
//! - `request_dynamic`：按 RFC 9204 动态表编码（encoder 单向流插入表项 + HEADERS 只留
//!   相对索引），用于验证/排查对端动态表解码（`RXRAY_H3_DYNAMIC_TABLE=1` 触发）。
//!
//! 帧集合保持最小：SETTINGS、HEADERS（无 DATA 请求体）。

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
    r.read_exact(&mut b)
        .await
        .map_err(|e| io::Error::other(format!("h3 read: {e}")))?;
    let len = (b[0] >> 6) as usize + 1;
    let mut v = (b[0] & 0x3f) as u64;
    for _ in 1..len {
        let mut c = [0u8; 1];
        r.read_exact(&mut c)
            .await
            .map_err(|e| io::Error::other(format!("h3 read: {e}")))?;
        v = (v << 8) | c[0] as u64;
    }
    Ok(v)
}

async fn read_frame(r: &mut RecvStream) -> io::Result<(u64, Vec<u8>)> {
    let kind = read_varint(r).await?;
    let len = read_varint(r).await?;
    if len > 1 << 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    if len > 0 {
        r.read_exact(&mut buf)
            .await
            .map_err(|e| io::Error::other(format!("h3 read: {e}")))?;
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
        .map_err(|e| io::Error::other(format!("h3 open stream: {e}")))?;
    let block = qpack_encode(fields);
    write_frame(&mut send, FRAME_HEADERS, &block).await?;
    // 请求无 body：HEADERS 之后立刻结束发送方向，服务端才能判定请求读完。
    let _ = send.finish();

    let mut status = 0u16;
    let headers: Vec<(String, String)>;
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

/// 用 RFC 9204 **动态表** 编码发一条无 body 请求。
///
/// 官方客户端（`quic-go`）与 `h3` crate 都只用静态表，这里提供动态表路径用于：
/// - 验证 rxray 服务端的 QPACK 动态表解码（encoder 单向流插入 + HEADERS 相对索引）；
/// - 排查对端动态表实现问题（`RXRAY_H3_DYNAMIC_TABLE=1` 时出站会走这条路径）。
pub async fn request_dynamic(
    conn: &Connection,
    fields: &[(String, String)],
) -> io::Result<Response> {
    // 控制流：声明本端解码器能收下的动态表容量（同时也表示允许对端用动态表）。
    let mut ctl = conn.open_uni().await?;
    let mut buf = Vec::with_capacity(16);
    put_varint(&mut buf, STREAM_TYPE_CONTROL);
    put_varint(&mut buf, FRAME_SETTINGS);
    let mut payload = Vec::with_capacity(16);
    put_varint(&mut payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, 4096);
    put_varint(&mut payload, SETTINGS_MAX_FIELD_SECTION_SIZE);
    put_varint(&mut payload, 65536);
    put_varint(&mut buf, payload.len() as u64);
    buf.extend_from_slice(&payload);
    ctl.write_all(&buf).await?;

    // 双向请求流：先拿 stream id（QPACK 的 base/引用按流跟踪），再编码。
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::other(format!("h3 open stream: {e}")))?;
    let sid = send.id().index();

    let hf: Vec<crate::h3_qpack::HeaderField> = fields
        .iter()
        .map(|(k, v)| crate::h3_qpack::HeaderField::new(k.to_ascii_lowercase(), v.clone()))
        .collect();
    let mut encoder = crate::h3_qpack::Encoder::new(4096, 100);
    let mut block = Vec::new();
    let mut ebuf = Vec::new();
    encoder
        .encode(sid, &mut block, &mut ebuf, hf.iter())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("qpack encode: {e}")))?;

    // encoder 单向流：把「插入表项」指令送过去，HEADERS 里只留相对索引。
    let mut enc = conn.open_uni().await?;
    enc.write_all(&[0x02]).await?;
    // 默认先插表项再发 HEADERS（不会阻塞）。`RXRAY_H3_DYNAMIC_HEADERS_FIRST=1` 时
    // 故意先发 HEADERS：服务端此时必然拿到 `MissingRefs`，用于验证阻塞/唤醒语义。
    let headers_first = std::env::var("RXRAY_H3_DYNAMIC_HEADERS_FIRST").is_ok();
    if headers_first {
        write_frame(&mut send, FRAME_HEADERS, &block).await?;
        let _ = send.finish();
        enc.write_all(&ebuf).await?;
    } else {
        enc.write_all(&ebuf).await?;
        write_frame(&mut send, FRAME_HEADERS, &block).await?;
        let _ = send.finish();
    }

    let mut status = 0u16;
    let headers: Vec<(String, String)>;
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
            _ => continue,
        }
    }

    // 控制流与 encoder 流要保持打开到连接结束；对端开的反馈流读掉即可。
    let hold = conn.clone();
    tokio::spawn(async move {
        let _streams = (ctl, enc);
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if hold.close_reason().is_some() { break; }
                }
                r = hold.accept_uni() => {
                    let Ok(mut s) = r else { break };
                    let mut scratch = [0u8; 256];
                    while let Ok(Some(_)) = s.read(&mut scratch).await {}
                }
            }
        }
    });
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
        assert!(back
            .iter()
            .any(|(k, v)| k == "hysteria-auth" && v == "sekret"));
    }

    #[test]
    fn qpack_rejects_dynamic_refs() {
        // 0x00 前缀：Required Insert Count = 0；0xFF 表示引用动态表（静态解码必须拒绝）。
        let raw = vec![0x00, 0xFF];
        assert!(qpack_decode(&raw).is_empty());
    }

    #[test]
    fn varint_encoding_boundaries_and_roundtrip() {
        fn enc(v: u64) -> Vec<u8> {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            b
        }
        // 各长度区间边界：编码长度与高 2 位前缀。
        let cases: [(u64, usize, u8); 8] = [
            (0, 1, 0x00),
            (63, 1, 0x00),
            (64, 2, 0x40),
            (16383, 2, 0x40),
            (16384, 4, 0x80),
            ((1 << 30) - 1, 4, 0x80),
            (1 << 30, 8, 0xC0),
            (u64::MAX >> 2, 8, 0xC0),
        ];
        for (v, len, prefix) in cases {
            let b = enc(v);
            assert_eq!(b.len(), len, "v={v}");
            assert_eq!(b[0] & 0xC0, prefix, "v={v}");
        }
        // 本地按 QUIC varint 规则回读，验证编码自洽。
        fn dec(b: &[u8]) -> u64 {
            let n = match b[0] >> 6 {
                0 => 1usize,
                1 => 2,
                2 => 4,
                _ => 8,
            };
            let mut v = (b[0] & 0x3f) as u64;
            for &c in &b[1..n] {
                v = (v << 8) | c as u64;
            }
            v
        }
        for v in [
            0u64,
            1,
            63,
            64,
            127,
            16383,
            16384,
            1 << 20,
            (1 << 30) - 1,
            1 << 30,
            u64::MAX >> 2,
        ] {
            assert_eq!(dec(&enc(v)), v);
        }
    }

    #[test]
    fn qpack_empty_roundtrip_and_garbage_payload() {
        // 空字段编码后解码仍为空（不依赖编码器是否写空前缀）。
        let back = qpack_decode(&qpack_encode(&[]));
        assert!(back.is_empty());
        assert!(qpack_decode(&[]).is_empty());
        // 明显非法/截断的 payload 被吞掉错误，返回空 vec 而不 panic。
        assert!(qpack_decode(&[0xFF]).is_empty());
        assert!(qpack_decode(&[0xDE, 0xAD, 0xBE, 0xEF]).is_empty());
    }

    #[test]
    fn qpack_preserves_order_and_special_values() {
        let fields = vec![
            (":method".to_string(), "GET".to_string()),
            ("x-a".to_string(), "v1".to_string()),
            ("x-b".to_string(), "含 空格:冒号".to_string()),
        ];
        let back = qpack_decode(&qpack_encode(&fields));
        assert_eq!(back.len(), 3);
        assert_eq!(back[0], (":method".to_string(), "GET".to_string()));
        assert_eq!(back[1], ("x-a".to_string(), "v1".to_string()));
        assert_eq!(back[2], ("x-b".to_string(), "含 空格:冒号".to_string()));
    }
}
