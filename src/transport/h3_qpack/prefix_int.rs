use std::fmt;

use bytes::{Buf, BufMut};

use super::coding::{self, BufExt, BufMutExt};

#[derive(Debug, PartialEq)]
pub enum Error {
    Overflow,
    UnexpectedEnd,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Overflow => write!(f, "value overflow"),
            Error::UnexpectedEnd => write!(f, "unexpected end"),
        }
    }
}

pub fn decode<B: Buf>(size: u8, buf: &mut B) -> Result<(u8, u64), Error> {
    assert!(size <= 8);
    let mut first = buf.get::<u8>()?;

    // 注意：下面转成 u8 的强制转换用于裁掉高位，
    //       用来绕开 size == 8 时的移位溢出错误。
    let flags = ((first as usize) >> size) as u8;
    let mask = 0xFF >> (8 - size);
    first &= mask;

    // 等价于 if first < 2usize.pow(size) - 1
    if first < mask {
        return Ok((flags, first as u64));
    }

    let mut value = mask as u64;
    let mut power = 0usize;
    loop {
        let byte = buf.get::<u8>()? as u64;
        value += (byte & 127) << power;
        power += 7;

        if byte & 128 == 0 {
            break;
        }

        if power >= MAX_POWER {
            return Err(Error::Overflow);
        }
    }

    Ok((flags, value))
}

pub fn encode<B: BufMut>(size: u8, flags: u8, value: u64, buf: &mut B) {
    assert!(size <= 8);
    // 注意：下面转成 u8 的强制转换用于裁掉高位，
    //       用来绕开 size == 8 时的移位溢出错误。
    let mask = !(0xFF << size) as u8;
    let flags = ((flags as usize) << size) as u8;

    // 等价于 if value < 2usize.pow(size) - 1
    if value < (mask as u64) {
        buf.write(flags | value as u8);
        return;
    }

    buf.write(mask | flags);
    let mut remaining = value - mask as u64;

    while remaining >= 128 {
        let rest = (remaining % 128) as u8;
        buf.write(rest + 128);
        remaining /= 128;
    }
    buf.write(remaining as u8);
}

const MAX_POWER: usize = 9 * 7;

impl From<coding::UnexpectedEnd> for Error {
    fn from(_: coding::UnexpectedEnd) -> Self {
        Error::UnexpectedEnd
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    /// 编码后解码，断言 flags 与 value 都还原。
    fn roundtrip(size: u8, flags: u8, value: u64) -> (u8, u64) {
        let mut buf = BytesMut::new();
        encode(size, flags, value, &mut buf);
        let mut slice: &[u8] = &buf;
        decode(size, &mut slice).expect("解码不应失败")
    }

    #[test]
    fn small_value_fits_in_prefix_and_keeps_flags() {
        // size=6：低 6 位是值，高 2 位是 flags；值 0..=62 走单字节。
        for flags in 0u8..4 {
            for value in 0u64..63 {
                let (f, v) = roundtrip(6, flags, value);
                assert_eq!(f, flags, "flags 被破坏：size=6 value={value}");
                assert_eq!(v, value);
            }
        }
        // size=8：没有 flags 位，整个字节都是值（0..=254）。
        for value in 0u64..255 {
            let (f, v) = roundtrip(8, 0, value);
            assert_eq!(f, 0);
            assert_eq!(v, value);
        }
    }

    #[test]
    fn prefix_boundary_uses_continuation() {
        // size=6 前缀容量 63（mask=0x3f）：值 63 必须进入续字节编码。
        let mut buf = BytesMut::new();
        encode(6, 0b10, 63, &mut buf);
        // 首字节 = flags<<6 | 0x3f = 0x80 | 0x3f = 0xbf；续字节 63-63=0 → 0x00。
        assert_eq!(&buf[..], &[0xbf, 0x00]);
        let mut slice: &[u8] = &buf;
        let (f, v) = decode(6, &mut slice).unwrap();
        assert_eq!((f, v), (0b10, 63));

        // 64：64 - 63 = 1，续字节 0x01。
        let (f, v) = roundtrip(6, 0, 64);
        assert_eq!((f, v), (0, 64));
    }

    #[test]
    fn multi_byte_continuation_roundtrips() {
        // 覆盖多字节续位与高位进位：127、128、16383、16384、大值。
        for size in [3u8, 4, 5, 6, 7, 8] {
            let mask = (1u64 << size) - 1;
            for value in [
                mask,
                mask + 1,
                127,
                128,
                16383,
                16384,
                1_000_000,
                u64::MAX / 8,
            ] {
                let (f, v) = roundtrip(size, 0, value);
                assert_eq!(v, value, "size={size} value={value} 往返不一致");
                assert_eq!(f, 0);
            }
        }
    }

    #[test]
    fn flags_survive_continuation() {
        // 进入续字节后 flags 仍只占首字节高位，不能被续位污染。
        for size in [4u8, 5, 6, 7] {
            let flags = (1u8 << (8 - size)) - 1; // 该 size 下合法的最大 flags
            let mask = (1u64 << size) - 1;
            let (f, v) = roundtrip(size, flags, mask + 12345);
            assert_eq!(f, flags, "size={size} 续字节后 flags 丢失");
            assert_eq!(v, mask + 12345);
        }
    }

    #[test]
    fn truncated_first_byte_is_unexpected_end() {
        let mut empty: &[u8] = &[];
        assert_eq!(decode(6, &mut empty).unwrap_err(), Error::UnexpectedEnd);
    }

    #[test]
    fn truncated_continuation_is_unexpected_end() {
        // size=6 首字节 0x3f（前缀满，期待续字节），但没有后续字节。
        let mut buf: &[u8] = &[0x3f];
        assert_eq!(decode(6, &mut buf).unwrap_err(), Error::UnexpectedEnd);

        // 续字节带高位 1（还要再来一个），却在第二个字节后结束。
        let mut buf: &[u8] = &[0x3f, 0x80];
        assert_eq!(decode(6, &mut buf).unwrap_err(), Error::UnexpectedEnd);
    }

    #[test]
    fn too_many_continuation_bytes_is_overflow() {
        // size=6：首字节 0x3f 后连续 10 个带高位 1 的续字节，超过 MAX_POWER(63 bit)。
        let mut data = vec![0x3fu8];
        data.extend(std::iter::repeat_n(0x80u8, 10));
        data.push(0x00);
        let mut buf: &[u8] = &data;
        assert_eq!(decode(6, &mut buf).unwrap_err(), Error::Overflow);
    }

    #[test]
    fn decode_returns_flags_separately_from_value() {
        // 0xC0：size=6 时高 2 位 flags=0b11，低 6 位 0 → 值 0（单字节）。
        let mut buf: &[u8] = &[0xc0];
        let (flags, value) = decode(6, &mut buf).unwrap();
        assert_eq!(flags, 0b11);
        assert_eq!(value, 0);
    }
}
