//! Minecraft 协议的最小子集（照抄官方 `xmc/protocol.go`）：varint、字符串、字节数组、
//! UUID、包框架。错误文案与官方逐字一致，方便差分门禁与端到端排查。

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_PACKET_DATA_LENGTH: usize = 32 * 1024;
pub const MAX_PACKET_BODY_LENGTH: usize = MAX_PACKET_DATA_LENGTH + 5;

pub const SEGMENT_BITS: i32 = 0x7F;
pub const CONTINUE_BIT: i32 = 0x80;

/// 一个 MC 包：ID + 原始 body（不含 ID）。
#[derive(Debug, Clone)]
pub struct McPacket {
    pub id: i32,
    pub data: Vec<u8>,
}

pub fn varint_size(value: i32) -> usize {
    let mut v = value as u32;
    let mut size = 0;
    for _ in 0..5 {
        size += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    size
}

/// 把一个 varint 当成字段（return Vec 以便拼进 fields 列表）。
pub fn write_varint_field(value: i32) -> Vec<u8> {
    let mut out = Vec::new();
    write_varint(&mut out, value);
    out
}

pub fn write_varint(out: &mut Vec<u8>, value: i32) {
    let mut v = value as u32;
    loop {
        let mut current = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            current |= 0x80;
        }
        out.push(current);
        if v == 0 {
            break;
        }
    }
}

/// 读 varint，返回 (值, 消耗字节数)。
pub fn read_varint_bytes(buf: &[u8]) -> Result<(i32, usize), String> {
    let mut value: i32 = 0;
    for index in 0..5usize {
        let current = *buf
            .get(index)
            .ok_or_else(|| "read varint: unexpected EOF".to_string())?;
        if index == 4 && current & 0xf0 != 0 {
            return Err("read varint: too large".into());
        }
        value |= ((current as i32) & SEGMENT_BITS) << (7 * index);
        if current & (CONTINUE_BIT as u8) == 0 {
            let length = index + 1;
            if length != varint_size(value) {
                return Err("read varint: non-canonical encoding".into());
            }
            return Ok((value, length));
        }
    }
    Err("read varint: too large".into())
}

pub async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> Result<(i32, usize), String> {
    let mut value: i32 = 0;
    for index in 0..5usize {
        let current = r.read_u8().await.map_err(|e| format!("read varint: {e}"))?;
        if index == 4 && current & 0xf0 != 0 {
            return Err("read varint: too large".into());
        }
        value |= ((current as i32) & SEGMENT_BITS) << (7 * index);
        if current & (CONTINUE_BIT as u8) == 0 {
            let length = index + 1;
            if length != varint_size(value) {
                return Err("read varint: non-canonical encoding".into());
            }
            return Ok((value, length));
        }
    }
    Err("read varint: too large".into())
}

/// 读一个 frame（长度 varint + 正文），返回 (正文, 线上字节数)。
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max_length: usize,
) -> Result<(Vec<u8>, usize), String> {
    let (frame_length, prefix_length) = read_varint(r)
        .await
        .map_err(|e| format!("read packet length: {e}"))?;
    if frame_length < 1 || frame_length as usize > max_length {
        return Err(format!("read packet: bad length: {frame_length}"));
    }
    let mut frame = vec![0u8; frame_length as usize];
    r.read_exact(&mut frame)
        .await
        .map_err(|e| format!("read packet data: {e}"))?;
    let wire = prefix_length + frame.len();
    Ok((frame, wire))
}

pub fn decode_packet_body(packet_data: &[u8]) -> Result<McPacket, String> {
    if packet_data.is_empty() || packet_data.len() > MAX_PACKET_BODY_LENGTH {
        return Err(format!("read packet: bad length: {}", packet_data.len()));
    }
    let (id, used) = read_varint_bytes(packet_data).map_err(|e| format!("read packet ID: {e}"))?;
    let data = &packet_data[used..];
    if data.len() > MAX_PACKET_DATA_LENGTH {
        return Err(format!("read packet: bad length: {}", data.len()));
    }
    Ok(McPacket {
        id,
        data: data.to_vec(),
    })
}

pub async fn read_packet<R: AsyncRead + Unpin>(r: &mut R) -> Result<McPacket, String> {
    Ok(read_packet_with_length(r).await?.0)
}

pub async fn read_packet_with_length<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(McPacket, usize), String> {
    let (frame, wire) = read_frame(r, MAX_PACKET_BODY_LENGTH).await?;
    let packet = decode_packet_body(&frame)?;
    Ok((packet, wire))
}

pub fn encode_packet(id: i32, fields: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    for field in fields {
        data.extend_from_slice(field);
    }
    if data.len() > MAX_PACKET_DATA_LENGTH {
        return Err(format!("write packet: bad length: {}", data.len()));
    }
    let body_length = varint_size(id) + data.len();
    if body_length > MAX_PACKET_BODY_LENGTH {
        return Err(format!("write packet: bad length: {body_length}"));
    }
    let mut frame = Vec::with_capacity(varint_size(body_length as i32) + body_length);
    write_varint(&mut frame, body_length as i32);
    write_varint(&mut frame, id);
    frame.extend_from_slice(&data);
    Ok(frame)
}

pub async fn write_packet<W: AsyncWrite + Unpin>(
    w: &mut W,
    id: i32,
    fields: &[Vec<u8>],
) -> Result<(), String> {
    let frame = encode_packet(id, fields)?;
    w.write_all(&frame)
        .await
        .map_err(|e| format!("write packet data: {e}"))
}

/// 返回写出的线上字节数。
pub async fn write_packet_with_length<W: AsyncWrite + Unpin>(
    w: &mut W,
    id: i32,
    fields: &[Vec<u8>],
) -> Result<usize, String> {
    let frame = encode_packet(id, fields)?;
    w.write_all(&frame)
        .await
        .map_err(|e| format!("write packet data: {e}"))?;
    Ok(frame.len())
}

// ---- 字段编码 ----------------------------------------------------------------

pub fn field_string(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 4);
    write_varint(&mut out, s.len() as i32);
    out.extend_from_slice(s.as_bytes());
    out
}

pub fn field_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() + 4);
    write_varint(&mut out, b.len() as i32);
    out.extend_from_slice(b);
    out
}

pub fn field_long(v: i64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn field_ushort(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn field_boolean(v: bool) -> Vec<u8> {
    vec![if v { 1 } else { 0 }]
}

pub fn field_uuid(v: &[u8; 16]) -> Vec<u8> {
    v.to_vec()
}

// ---- 字段读取 ----------------------------------------------------------------

pub struct FieldReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> FieldReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { buf: data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.buf.len() {
            return Err("unexpected EOF".into());
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn rest(&mut self) -> Vec<u8> {
        let s = self.buf[self.pos..].to_vec();
        self.pos = self.buf.len();
        s
    }

    pub fn varint(&mut self) -> Result<i32, String> {
        let slice = &self.buf[self.pos..];
        let (v, n) = read_varint_bytes(slice)?;
        self.pos += n;
        Ok(v)
    }

    pub fn string(&mut self) -> Result<String, String> {
        let len = self.varint()?;
        if !(0..=4096).contains(&len) {
            return Err(format!("read string: bad length: {len}"));
        }
        let bytes = self
            .take(len as usize)
            .map_err(|_| "read string: unexpected EOF".to_string())?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    pub fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.varint()?;
        if !(0..1024).contains(&len) {
            return Err(format!("read bytes: invalid size: {len}"));
        }
        let data = self
            .take(len as usize)
            .map_err(|_| "read bytes: unexpected EOF".to_string())?;
        Ok(data.to_vec())
    }

    pub fn long(&mut self) -> Result<i64, String> {
        let b = self
            .take(8)
            .map_err(|_| "read long: unexpected EOF".to_string())?;
        let mut v: i64 = 0;
        for byte in b {
            v = (v << 8) | *byte as i64;
        }
        Ok(v)
    }

    pub fn ushort(&mut self) -> Result<u16, String> {
        let b = self
            .take(2)
            .map_err(|_| "read unsigned short: unexpected EOF".to_string())?;
        Ok(((b[0] as u16) << 8) | b[1] as u16)
    }

    pub fn boolean(&mut self) -> Result<bool, String> {
        let b = self
            .take(1)
            .map_err(|_| "read boolean: unexpected EOF".to_string())?[0];
        if b > 1 {
            return Err(format!("read boolean: invalid value: {b}"));
        }
        Ok(b == 1)
    }

    pub fn uuid(&mut self) -> Result<[u8; 16], String> {
        let b = self
            .take(16)
            .map_err(|_| "read UUID: unexpected EOF".to_string())?;
        let mut out = [0u8; 16];
        out.copy_from_slice(b);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_and_canonical_check() {
        for v in [0i32, 1, 127, 128, 255, 65535, -1, i32::MAX] {
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            let (got, n) = read_varint_bytes(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(n, buf.len());
        }
        // 非规范编码（0x80 0x00 = 0 的两字节写法）必须拒绝。
        assert_eq!(
            read_varint_bytes(&[0x80, 0x00]).unwrap_err(),
            "read varint: non-canonical encoding"
        );
        // 第五个字节高位必须为 0。
        assert_eq!(
            read_varint_bytes(&[0xff, 0xff, 0xff, 0xff, 0x7f]).unwrap_err(),
            "read varint: too large"
        );
    }

    #[test]
    fn packet_encode_decode_roundtrip() {
        let fields = vec![field_string("hello"), field_long(7)];
        let frame = encode_packet(0x02, &fields).unwrap();
        let (frame_len, head) = read_varint_bytes(&frame).unwrap();
        assert_eq!(frame_len as usize, frame.len() - head);
        let packet = decode_packet_body(&frame[head..]).unwrap();
        assert_eq!(packet.id, 0x02);
        let mut r = FieldReader::new(&packet.data);
        assert_eq!(r.string().unwrap(), "hello");
        assert_eq!(r.long().unwrap(), 7);
        assert_eq!(r.remaining(), 0);
    }
}
