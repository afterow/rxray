//! Minecraft 协议的最小子集（照抄官方 `xmc/protocol.go`）：varint、字符串、字节数组、
//! UUID、包框架。错误文案与官方逐字一致，方便差分门禁与端到端排查。

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 官方 `maxPacketDataLength` = 1 MiB：vanilla 允许 clientbound custom payload 到 1 MiB
/// （配置态的 registry 数据包就很大），XMC 只是把它当解码上限，自己发得更小。
pub const MAX_PACKET_DATA_LENGTH: usize = 1024 * 1024;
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
mod field_tests {
    use super::*;

    #[test]
    fn varint_size_boundaries() {
        for (v, want) in [
            (0i32, 1usize),
            (1, 1),
            (127, 1),
            (128, 2),
            (16383, 2),
            (16384, 3),
            ((1 << 21) - 1, 3),
            (1 << 21, 4),
            ((1 << 28) - 1, 4),
            (1 << 28, 5),
            (i32::MAX, 5),
            (-1, 5),
            (i32::MIN, 5),
        ] {
            assert_eq!(varint_size(v), want, "varint_size({v})");
            let mut buf = Vec::new();
            write_varint(&mut buf, v);
            assert_eq!(buf.len(), want, "write_varint({v}) 字节数");
            assert_eq!(read_varint_bytes(&buf).unwrap(), (v, want));
        }
    }

    #[test]
    fn varint_error_paths() {
        assert_eq!(
            read_varint_bytes(&[]).unwrap_err(),
            "read varint: unexpected EOF"
        );
        assert_eq!(
            read_varint_bytes(&[0x80]).unwrap_err(),
            "read varint: unexpected EOF",
            "续位后面没有下一字节"
        );
        // 五个字节都带续位 → 超长。
        assert_eq!(
            read_varint_bytes(&[0x80; 5]).unwrap_err(),
            "read varint: too large"
        );
        // 第五字节高四位非零同样算超长（与官方 go 的 32 位截断口径一致）。
        assert_eq!(
            read_varint_bytes(&[0xff, 0xff, 0xff, 0xff, 0x1f]).unwrap_err(),
            "read varint: too large"
        );
        // -1 的规范编码是 5 字节 ff ff ff ff 0f。
        assert_eq!(write_varint_field(-1), vec![0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(
            read_varint_bytes(&[0xff, 0xff, 0xff, 0xff, 0x0f]).unwrap(),
            (-1, 5)
        );
    }

    #[test]
    fn field_encodings_round_trip() {
        assert_eq!(field_string(""), vec![0]);
        assert_eq!(field_string("abc"), vec![3, b'a', b'b', b'c']);
        // 长度按字节算，不是字符数。
        assert_eq!(field_string("汉字").len(), 1 + 6);

        assert_eq!(field_bytes(&[]), vec![0]);
        assert_eq!(
            field_long(-2),
            vec![0xff; 7].into_iter().chain([0xfe]).collect::<Vec<_>>()
        );
        assert_eq!(field_ushort(0x1234), vec![0x12, 0x34]);
        assert_eq!(field_boolean(true), vec![1]);
        assert_eq!(field_boolean(false), vec![0]);

        let uuid = [7u8; 16];
        assert_eq!(field_uuid(&uuid), uuid.to_vec());

        let wire = [
            field_string("hi"),
            field_bytes(&[1, 2, 3]),
            field_long(-5),
            field_ushort(9),
            field_boolean(true),
            field_uuid(&uuid),
        ]
        .concat();
        let mut r = FieldReader::new(&wire);
        assert_eq!(r.string().unwrap(), "hi");
        assert_eq!(r.bytes().unwrap(), vec![1, 2, 3]);
        assert_eq!(r.long().unwrap(), -5);
        assert_eq!(r.ushort().unwrap(), 9);
        assert!(r.boolean().unwrap());
        assert_eq!(r.uuid().unwrap(), uuid);
        assert_eq!(r.remaining(), 0);
        assert!(r.rest().is_empty());
    }

    #[test]
    fn field_reader_limits_and_errors() {
        // 字符串长度上限 4096。
        let mut over = Vec::new();
        write_varint(&mut over, 4097);
        assert_eq!(
            FieldReader::new(&over).string().unwrap_err(),
            "read string: bad length: 4097"
        );
        let mut neg = Vec::new();
        write_varint(&mut neg, -1);
        assert_eq!(
            FieldReader::new(&neg).string().unwrap_err(),
            "read string: bad length: -1"
        );
        // 声明长度够但实际字节不足。
        assert_eq!(
            FieldReader::new(&[5, b'a']).string().unwrap_err(),
            "read string: unexpected EOF"
        );

        // 字节数组上限 1024（1023 合法）。
        assert_eq!(FieldReader::new(&[0]).bytes().unwrap(), Vec::<u8>::new());
        let mut over = Vec::new();
        write_varint(&mut over, 1024);
        assert_eq!(
            FieldReader::new(&over).bytes().unwrap_err(),
            "read bytes: invalid size: 1024"
        );

        assert_eq!(
            FieldReader::new(&[1, 2, 3]).long().unwrap_err(),
            "read long: unexpected EOF"
        );
        assert_eq!(
            FieldReader::new(&[1]).ushort().unwrap_err(),
            "read unsigned short: unexpected EOF"
        );
        assert_eq!(
            FieldReader::new(&[2]).boolean().unwrap_err(),
            "read boolean: invalid value: 2"
        );
        assert_eq!(
            FieldReader::new(&[]).boolean().unwrap_err(),
            "read boolean: unexpected EOF"
        );
        assert_eq!(
            FieldReader::new(&[0u8; 15]).uuid().unwrap_err(),
            "read UUID: unexpected EOF"
        );

        // remaining/rest 只吃剩余部分，重复调用 rest 为空。
        let mut r = FieldReader::new(&[0xaa, 0xbb, 0xcc]);
        assert_eq!(r.remaining(), 3);
        assert_eq!(r.rest(), vec![0xaa, 0xbb, 0xcc]);
        assert_eq!(r.remaining(), 0);
        assert!(r.rest().is_empty());
    }

    #[test]
    fn packet_body_limits() {
        assert_eq!(
            decode_packet_body(&[]).unwrap_err(),
            "read packet: bad length: 0"
        );
        let too_long = vec![0u8; MAX_PACKET_BODY_LENGTH + 1];
        assert_eq!(
            decode_packet_body(&too_long).unwrap_err(),
            format!("read packet: bad length: {}", MAX_PACKET_BODY_LENGTH + 1)
        );
        // body 整体不超限，但 ID 之后的 data 超 MAX_PACKET_DATA_LENGTH。
        let mut body = vec![0x01];
        body.extend(std::iter::repeat_n(0u8, MAX_PACKET_DATA_LENGTH + 1));
        assert_eq!(
            decode_packet_body(&body).unwrap_err(),
            format!("read packet: bad length: {}", MAX_PACKET_DATA_LENGTH + 1),
            "data 长度判定是严格大于，MAX+1 才拒"
        );

        // 刚好等于上限仍可解析。
        let mut body = vec![0x01];
        body.extend(std::iter::repeat_n(0u8, MAX_PACKET_DATA_LENGTH - 1));
        let p = decode_packet_body(&body).unwrap();
        assert_eq!(p.id, 1);
        assert_eq!(p.data.len(), MAX_PACKET_DATA_LENGTH - 1);

        // 空 fields 的包体只有 ID。
        let frame = encode_packet(0, &[]).unwrap();
        assert_eq!(frame, vec![1, 0]);
        // 超限的字段和直接被拒。
        let big = vec![vec![0u8; MAX_PACKET_DATA_LENGTH + 1]];
        assert_eq!(
            encode_packet(1, &big).unwrap_err(),
            format!("write packet: bad length: {}", MAX_PACKET_DATA_LENGTH + 1)
        );
    }

    #[tokio::test]
    async fn async_frame_io() {
        let frame = encode_packet(0x02, &[field_string("ping")]).unwrap();
        let mut src: &[u8] = &frame;
        let (packet, wire) = read_packet_with_length(&mut src).await.unwrap();
        assert_eq!(packet.id, 0x02);
        assert_eq!(wire, frame.len());

        // 长度前缀为 0 / 超上限都报 bad length。
        let mut bad: &[u8] = &[0x00];
        assert_eq!(
            read_frame(&mut bad, 1024).await.unwrap_err(),
            "read packet: bad length: 0"
        );
        let body = encode_packet(1, &[]).unwrap();
        let mut limited: &[u8] = &body;
        assert!(read_frame(&mut limited, 0)
            .await
            .unwrap_err()
            .starts_with("read packet: bad length:"));

        // 正文被截断：长度前缀读完但数据不够。
        let mut short: &[u8] = &body[..body.len() - 1];
        let err = read_frame(&mut short, 1024).await.unwrap_err();
        assert!(err.starts_with("read packet data:"), "{err}");

        // 写出字节数与 encode 结果一致。
        let mut out = Vec::new();
        let n = write_packet_with_length(&mut out, 0x0f, &[field_boolean(true)])
            .await
            .unwrap();
        assert_eq!(n, out.len());
        assert_eq!(out, encode_packet(0x0f, &[field_boolean(true)]).unwrap());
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

// ---------------------------------------------------------------- 协议版本表
//
// 照抄官方 `xmc/protocol_table.go`：握手声明的版本决定服务端的登录包 ID、
// 是否在 Login Finished 末尾带 connection session id，以及 status 回显的版本。

/// 协议版本表的一行。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolVersion {
    pub number: i32,
    pub name: &'static str,
    /// 26.2（776）起 Login Finished 在 properties 之后多一个 session id。
    pub login_finished_session_id: bool,
}

/// 767（1.21.1）到 777（26.3）；顺序与官方一致，末项即「最新」。
pub const PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion {
        number: 767,
        name: "1.21.1",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 768,
        name: "1.21.3",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 769,
        name: "1.21.4",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 770,
        name: "1.21.5",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 771,
        name: "1.21.6",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 772,
        name: "1.21.8",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 773,
        name: "1.21.9",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 774,
        name: "1.21.11",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 775,
        name: "26.1",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 776,
        name: "26.2",
        login_finished_session_id: true,
    },
    ProtocolVersion {
        number: 777,
        name: "26.3",
        login_finished_session_id: true,
    },
];

/// 最新一行：客户端未配置 `protocolVersion` 时声明它，服务端 status 也回显它。
pub fn latest_protocol_version() -> ProtocolVersion {
    *PROTOCOL_VERSIONS
        .last()
        .expect("protocol table is not empty")
}

pub fn protocol_version_by_number(number: i32) -> Option<ProtocolVersion> {
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|v| v.number == number)
}

/// 官方 `protocolVersionRange()`：`767 (1.21.1) to 777 (26.3)`。
pub fn protocol_version_range() -> String {
    let first = PROTOCOL_VERSIONS[0];
    let last = PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1];
    format!(
        "{} ({}) to {} ({})",
        first.number, first.name, last.number, last.name
    )
}

/// 官方 `ValidateProtocolVersion`：0 表示「用最新」，不在表里直接报错。
pub fn validate_protocol_version(number: u32) -> Result<(), String> {
    if number == 0 {
        return Ok(());
    }
    if protocol_version_by_number(number as i32).is_none() {
        return Err(format!(
            "unsupported protocol version {number} (supported: {})",
            protocol_version_range()
        ));
    }
    Ok(())
}

/// 配置值 → 表里的一行（0 取最新）。调用前必须已通过 `validate_protocol_version`。
pub fn resolve_protocol_version(number: u32) -> ProtocolVersion {
    if number == 0 {
        return latest_protocol_version();
    }
    protocol_version_by_number(number as i32).unwrap_or_else(latest_protocol_version)
}
