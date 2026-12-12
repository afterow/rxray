use std::{convert::TryInto, fmt, ops::Div};

use bytes::{Buf, BufMut};

pub use super::coding::UnexpectedEnd;

/// 小于 2^62 的整数
///
/// 该类型的值适合编码为 QUIC 变长整数。
// 如果能让 Rust 知道高两位可以当枚举判别值用就好了
#[derive(Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VarInt(pub(crate) u64);

impl Div<u64> for VarInt {
    type Output = Self;

    fn div(self, rhs: u64) -> Self::Output {
        Self(self.0 / rhs)
    }
}

impl VarInt {
    /// 可表示的最大值
    pub const MAX: VarInt = VarInt((1 << 62) - 1);
    /// 编码后的最大字节数
    pub const MAX_SIZE: usize = 8;

    /// 无失败地构造一个 `VarInt`
    pub const fn from_u32(x: u32) -> Self {
        VarInt(x as u64)
    }

    /// 当且仅当 `x` < 2^62 时成功
    pub fn from_u64(x: u64) -> Result<Self, VarIntBoundsExceeded> {
        if x < 2u64.pow(62) {
            Ok(VarInt(x))
        } else {
            Err(VarIntBoundsExceeded(x))
        }
    }

    /// 直接构造 `VarInt`，不做范围检查
    ///
    /// # Safety
    ///
    /// `x` 必须小于 2^62。
    pub const unsafe fn from_u64_unchecked(x: u64) -> Self {
        VarInt(x)
    }

    /// 取出整数值
    pub const fn into_inner(self) -> u64 {
        self.0
    }

    /// 计算该值编码所需的字节数
    pub fn size(self) -> usize {
        let x = self.0;
        if x < 2u64.pow(6) {
            1
        } else if x < 2u64.pow(14) {
            2
        } else if x < 2u64.pow(30) {
            4
        } else if x < 2u64.pow(62) {
            8
        } else {
            unreachable!("malformed VarInt");
        }
    }

    /// 由首字节推断编码后的长度
    pub fn encoded_size(first: u8) -> usize {
        2usize.pow((first >> 6) as u32)
    }

    pub fn decode<B: Buf>(r: &mut B) -> Result<Self, UnexpectedEnd> {
        if !r.has_remaining() {
            return Err(UnexpectedEnd(0));
        }
        let mut buf = [0; 8];
        buf[0] = r.get_u8();
        let tag = buf[0] >> 6;
        buf[0] &= 0b0011_1111;
        let x = match tag {
            0b00 => u64::from(buf[0]),
            0b01 => {
                if r.remaining() < 1 {
                    return Err(UnexpectedEnd(1));
                }
                r.copy_to_slice(&mut buf[1..2]);
                u64::from(u16::from_be_bytes(buf[..2].try_into().unwrap()))
            }
            0b10 => {
                if r.remaining() < 3 {
                    return Err(UnexpectedEnd(2));
                }
                r.copy_to_slice(&mut buf[1..4]);
                u64::from(u32::from_be_bytes(buf[..4].try_into().unwrap()))
            }
            0b11 => {
                if r.remaining() < 7 {
                    return Err(UnexpectedEnd(3));
                }
                r.copy_to_slice(&mut buf[1..8]);
                u64::from_be_bytes(buf)
            }
            _ => unreachable!(),
        };
        Ok(VarInt(x))
    }

    pub fn encode<B: BufMut>(&self, w: &mut B) {
        let x = self.0;
        if x < 2u64.pow(6) {
            w.put_u8(x as u8);
        } else if x < 2u64.pow(14) {
            w.put_u16(0b01 << 14 | x as u16);
        } else if x < 2u64.pow(30) {
            w.put_u32(0b10 << 30 | x as u32);
        } else if x < 2u64.pow(62) {
            w.put_u64(0b11 << 62 | x);
        } else {
            unreachable!("malformed VarInt")
        }
    }
}

impl From<VarInt> for u64 {
    fn from(x: VarInt) -> u64 {
        x.0
    }
}

impl From<u8> for VarInt {
    fn from(x: u8) -> Self {
        VarInt(x.into())
    }
}

impl From<u16> for VarInt {
    fn from(x: u16) -> Self {
        VarInt(x.into())
    }
}

impl From<u32> for VarInt {
    fn from(x: u32) -> Self {
        VarInt(x.into())
    }
}

impl std::convert::TryFrom<u64> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// 当且仅当 `x` < 2^62 时成功
    fn try_from(x: u64) -> Result<Self, VarIntBoundsExceeded> {
        VarInt::from_u64(x)
    }
}

impl std::convert::TryFrom<usize> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// 当且仅当 `x` < 2^62 时成功
    fn try_from(x: usize) -> Result<Self, VarIntBoundsExceeded> {
        VarInt::try_from(x as u64)
    }
}

impl fmt::Debug for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

pub trait BufExt {
    fn get_var(&mut self) -> Result<u64, UnexpectedEnd>;
}

impl<T: Buf> BufExt for T {
    fn get_var(&mut self) -> Result<u64, UnexpectedEnd> {
        Ok(VarInt::decode(self)?.into_inner())
    }
}

pub trait BufMutExt {
    fn write_var(&mut self, x: u64);
}

impl<T: BufMut> BufMutExt for T {
    fn write_var(&mut self, x: u64) {
        VarInt::from_u64(x).unwrap().encode(self);
    }
}
/// 由 >= 2^62 的值构造 `VarInt` 时返回的错误
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct VarIntBoundsExceeded(pub(crate) u64);

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    fn roundtrip(x: u64) -> u64 {
        let v = VarInt::from_u64(x).expect("x 必须 < 2^62");
        let mut buf = BytesMut::new();
        v.encode(&mut buf);
        let mut slice: &[u8] = &buf;
        VarInt::decode(&mut slice)
            .expect("解码不应失败")
            .into_inner()
    }

    #[test]
    fn size_matches_encoding_width() {
        // 各档上界：<2^6 单字节、<2^14 两字节、<2^30 四字节、<2^62 八字节。
        assert_eq!(VarInt::from_u64(0).unwrap().size(), 1);
        assert_eq!(VarInt::from_u64(63).unwrap().size(), 1);
        assert_eq!(VarInt::from_u64(64).unwrap().size(), 2);
        assert_eq!(VarInt::from_u64(16383).unwrap().size(), 2);
        assert_eq!(VarInt::from_u64(16384).unwrap().size(), 4);
        assert_eq!(VarInt::from_u64((1 << 30) - 1).unwrap().size(), 4);
        assert_eq!(VarInt::from_u64(1 << 30).unwrap().size(), 8);
        assert_eq!(VarInt::MAX.size(), 8);
    }

    #[test]
    fn encoded_size_from_first_byte_tag() {
        // 高两位 tag：00→1、01→2、10→4、11→8。
        assert_eq!(VarInt::encoded_size(0b0000_0000), 1);
        assert_eq!(VarInt::encoded_size(0b0011_1111), 1);
        assert_eq!(VarInt::encoded_size(0b0100_0000), 2);
        assert_eq!(VarInt::encoded_size(0b0111_1111), 2);
        assert_eq!(VarInt::encoded_size(0b1000_0000), 4);
        assert_eq!(VarInt::encoded_size(0b1011_1111), 4);
        assert_eq!(VarInt::encoded_size(0b1100_0000), 8);
        assert_eq!(VarInt::encoded_size(0b1111_1111), 8);
    }

    #[test]
    fn encode_decode_roundtrips_across_boundaries() {
        for x in [
            0u64,
            1,
            63,
            64,
            127,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            1 << 40,
            VarInt::MAX.into_inner(),
        ] {
            assert_eq!(roundtrip(x), x, "x={x} 往返不一致");
        }
    }

    #[test]
    fn encodes_expected_wire_bytes() {
        // 63 单字节；64 = 0x40 前缀两字节（0b01<<14 | 64 = 0x4040）。
        let mut buf = BytesMut::new();
        VarInt::from_u64(63).unwrap().encode(&mut buf);
        assert_eq!(&buf[..], &[63]);

        let mut buf = BytesMut::new();
        VarInt::from_u64(64).unwrap().encode(&mut buf);
        assert_eq!(&buf[..], &[0x40, 0x40]);

        // 16384 = 0b10<<30 | 16384 = 0x8000_4000。
        let mut buf = BytesMut::new();
        VarInt::from_u64(16384).unwrap().encode(&mut buf);
        assert_eq!(&buf[..], &[0x80, 0x00, 0x40, 0x00]);
    }

    #[test]
    fn rejects_value_at_or_above_2_pow_62() {
        assert!(VarInt::from_u64(1 << 62).is_err());
        assert!(VarInt::from_u64(u64::MAX).is_err());
        // TryFrom 路径同样拒绝。
        assert!(VarInt::try_from(1u64 << 62).is_err());
    }

    #[test]
    fn decode_truncated_returns_unexpected_end() {
        // 空缓冲：首字节都没有。
        let mut empty: &[u8] = &[];
        assert!(VarInt::decode(&mut empty).is_err());

        // tag=01 声明 2 字节，但只给 1 字节。
        let mut one: &[u8] = &[0x40];
        assert!(VarInt::decode(&mut one).is_err());

        // tag=10 声明 4 字节，只给 2 字节。
        let mut two: &[u8] = &[0x80, 0x00];
        assert!(VarInt::decode(&mut two).is_err());

        // tag=11 声明 8 字节，只给 4 字节。
        let mut four: &[u8] = &[0xc0, 0x00, 0x00, 0x00];
        assert!(VarInt::decode(&mut four).is_err());
    }

    #[test]
    fn decode_masks_off_tag_bits() {
        // 首字节 0xFF（tag=11，低 6 位全 1）+ 7 字节 0，tag 高位必须被掩掉。
        let mut buf: &[u8] = &[0xff, 0, 0, 0, 0, 0, 0, 0];
        let v = VarInt::decode(&mut buf).unwrap();
        assert_eq!(v.into_inner(), 0x3f << 56);
    }

    #[test]
    fn buf_ext_write_and_read_var() {
        let mut buf = BytesMut::new();
        buf.write_var(0);
        buf.write_var(63);
        buf.write_var(64);
        buf.write_var(16384);
        buf.write_var(1 << 40);
        // 前四档的线字节布局。
        assert_eq!(&buf[..2], &[0, 63]);
        assert_eq!(&buf[2..4], &[0x40, 0x40]);
        assert_eq!(&buf[4..8], &[0x80, 0x00, 0x40, 0x00]);

        let mut slice: &[u8] = &buf;
        assert_eq!(slice.get_var().unwrap(), 0);
        assert_eq!(slice.get_var().unwrap(), 63);
        assert_eq!(slice.get_var().unwrap(), 64);
        assert_eq!(slice.get_var().unwrap(), 16384);
        assert_eq!(slice.get_var().unwrap(), 1 << 40);
        assert!(slice.is_empty());

        // 空缓冲读取报错。
        let mut empty: &[u8] = &[];
        assert!(empty.get_var().is_err());
    }

    #[test]
    fn conversions_div_and_display() {
        // From<u8/u16/u32>
        assert_eq!(VarInt::from(63u8).into_inner(), 63);
        assert_eq!(VarInt::from(16384u16).into_inner(), 16384);
        assert_eq!(VarInt::from(1u32).into_inner(), 1);
        // From<VarInt> for u64
        assert_eq!(u64::from(VarInt::from_u64(12345).unwrap()), 12345);
        // TryFrom<usize>
        assert_eq!(VarInt::try_from(100usize).unwrap().into_inner(), 100);
        assert!(VarInt::try_from(usize::MAX).is_err());
        // Div<u64>（整数除法）
        assert_eq!((VarInt::from_u64(100).unwrap() / 10).into_inner(), 10);
        assert_eq!((VarInt::from_u64(7).unwrap() / 3).into_inner(), 2);
        // Display / Debug 均为十进制值。
        let v = VarInt::from_u64(42).unwrap();
        assert_eq!(format!("{v}"), "42");
        assert_eq!(format!("{v:?}"), "42");
    }
}
