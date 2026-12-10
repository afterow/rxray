mod bitwin;
mod decode;
mod encode;

use std::convert::TryInto;
use std::fmt;
use std::num::TryFromIntError;

use bytes::{Buf, BufMut};

pub use self::bitwin::BitWindow;

pub use self::{
    decode::{Error as HuffmanDecodingError, HpackStringDecode},
    encode::{Error as HuffmanEncodingError, HpackStringEncode},
};

use super::coding::BufMutExt;
use crate::h3_qpack::prefix_int::{self, Error as IntegerError};

#[derive(Debug, PartialEq)]
pub enum Error {
    UnexpectedEnd,
    Integer(IntegerError),
    HuffmanDecoding(HuffmanDecodingError),
    HuffmanEncoding(HuffmanEncodingError),
    BufSize(TryFromIntError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnexpectedEnd => write!(f, "unexpected end"),
            Error::Integer(e) => write!(f, "could not parse integer: {}", e),
            Error::HuffmanDecoding(e) => write!(f, "Huffman decode failed: {:?}", e),
            Error::HuffmanEncoding(e) => write!(f, "Huffman encode failed: {:?}", e),
            Error::BufSize(_) => write!(f, "number in buffer wrong size"),
        }
    }
}

pub fn decode<B: Buf>(size: u8, buf: &mut B) -> Result<Vec<u8>, Error> {
    let (flags, len) = prefix_int::decode(size - 1, buf)?;
    let len: usize = len.try_into()?;
    if buf.remaining() < len {
        return Err(Error::UnexpectedEnd);
    }

    let payload = buf.copy_to_bytes(len);
    let value = if flags & 1 == 0 {
        payload.into_iter().collect()
    } else {
        let mut decoded = Vec::new();
        for byte in payload.into_iter().collect::<Vec<u8>>().hpack_decode() {
            decoded.push(byte?);
        }
        decoded
    };
    Ok(value)
}

pub fn encode<B: BufMut>(size: u8, flags: u8, value: &[u8], buf: &mut B) -> Result<(), Error> {
    let encoded = Vec::from(value).hpack_encode()?;
    prefix_int::encode(size - 1, flags << 1 | 1, encoded.len().try_into()?, buf);
    for byte in encoded {
        buf.write(byte);
    }
    Ok(())
}

impl From<HuffmanEncodingError> for Error {
    fn from(error: HuffmanEncodingError) -> Self {
        Error::HuffmanEncoding(error)
    }
}

impl From<IntegerError> for Error {
    fn from(error: IntegerError) -> Self {
        match error {
            IntegerError::UnexpectedEnd => Error::UnexpectedEnd,
            e => Error::Integer(e),
        }
    }
}

impl From<HuffmanDecodingError> for Error {
    fn from(error: HuffmanDecodingError) -> Self {
        Error::HuffmanDecoding(error)
    }
}

impl From<TryFromIntError> for Error {
    fn from(error: TryFromIntError) -> Self {
        Error::BufSize(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    /// 按 `size` 位长度前缀 + Huffman 编码，返回整段（含前缀字节）。
    fn enc(size: u8, value: &[u8]) -> Vec<u8> {
        let mut buf = BytesMut::new();
        encode(size, 0, value, &mut buf).expect("编码不该失败");
        buf.to_vec()
    }

    fn dec(size: u8, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buf: &[u8] = bytes;
        decode(size, &mut buf)
    }

    /// RFC 7541 附录 C 的官方测试向量：(原文, Huffman 载荷)。
    /// 载荷逐字节比对，编解码两侧都要对上——这一组是整段 Huffman 实现的黄金标准。
    const RFC_VECTORS: &[(&[u8], &[u8])] = &[
        (
            b"www.example.com",
            &[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
            ],
        ),
        (b"no-cache", &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]),
        (
            b"custom-key",
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
        ),
        (
            b"custom-value",
            &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
        ),
        (b"302", &[0x64, 0x02]),
        (b"private", &[0xae, 0xc3, 0x77, 0x1a, 0x4b]),
        (
            b"Mon, 21 Oct 2013 20:13:21 GMT",
            &[
                0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b,
                0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff,
            ],
        ),
        (
            b"https://www.example.com",
            &[
                0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82,
                0xae, 0x43, 0xd3,
            ],
        ),
    ];

    #[test]
    fn huffman_matches_rfc7541_appendix_c() {
        for (plain, payload) in RFC_VECTORS {
            // 长度前缀：size=7 时最高位是 H 标志，低 7 位是长度。
            let mut want = vec![0x80 | payload.len() as u8];
            want.extend_from_slice(payload);
            assert_eq!(
                enc(8, plain),
                want,
                "编码结果与 RFC 不一致：{:?}",
                String::from_utf8_lossy(plain)
            );
            assert_eq!(&dec(8, &want).unwrap(), plain, "解码结果与 RFC 不一致");
        }
    }

    #[test]
    fn huffman_roundtrips_every_byte() {
        let all: Vec<u8> = (0..=255u8).collect();
        let encoded = enc(8, &all);
        assert_eq!(dec(8, &encoded).unwrap(), all);

        for b in 0..=255u8 {
            let one = [b];
            let e = enc(8, &one);
            assert_eq!(
                dec(8, &e).unwrap().as_slice(),
                &one,
                "单字节 {b:#04x} 往返失败"
            );
        }
    }

    #[test]
    fn huffman_roundtrips_long_repetitive_input() {
        // 反复压同一批字符，考验比特窗口跨字节搬移（编码器按需扩容那段）。
        for pattern in [&b"a"[..], &b"0"[..], &b"\xff"[..], b"abcdefgh"] {
            let name = String::from_utf8_lossy(pattern).to_string();
            let long: Vec<u8> = pattern.iter().copied().cycle().take(4096).collect();
            let e = enc(8, &long);
            assert!(
                e.len() <= long.len() * 4 + 8,
                "{name:?} 编码后长度异常：{}",
                e.len()
            );
            let got = match dec(8, &e) {
                Ok(v) => v,
                Err(err) => panic!("{name:?} 解码失败：{err:?}（编码 {} 字节）", e.len()),
            };
            assert_eq!(got, long, "{name:?} 往返不一致");
        }
    }

    #[test]
    fn empty_value_is_just_the_flag() {
        let e = enc(8, b"");
        assert_eq!(e, vec![0x80]);
        assert_eq!(dec(8, &e).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn truncated_payload_is_rejected() {
        let e = enc(8, b"www.example.com");
        assert_eq!(dec(8, &e[..e.len() - 1]), Err(Error::UnexpectedEnd));

        // 连长度前缀都不完整
        assert!(dec(8, &[]).is_err());
    }

    #[test]
    fn bad_padding_is_rejected() {
        // "a" 的码是 5 位 00011，尾部补 3 个 1 → 0x1f。把填充位改成 0 必须被拒。
        let e = enc(8, b"a");
        assert_eq!(e, vec![0x81, 0x1f]);
        assert_eq!(&dec(8, &e).unwrap(), b"a");

        let mut broken = e.clone();
        broken[1] = 0x1e;
        assert!(dec(8, &broken).is_err(), "填充位不是全 1 时应当拒绝");
    }

    #[test]
    fn eos_symbol_in_stream_is_rejected() {
        // 30 位全 1 是 EOS，不允许出现在字符串里。长度前缀 4 字节全 0xff。
        let e = vec![0x84, 0xff, 0xff, 0xff, 0xff];
        assert!(dec(8, &e).is_err(), "EOS 出现在载荷中应当拒绝");
    }
}
