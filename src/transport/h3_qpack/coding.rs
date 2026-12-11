use bytes::{Buf, BufMut};

use super::varint::VarInt;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct UnexpectedEnd(pub usize);

pub type Result<T> = ::std::result::Result<T, UnexpectedEnd>;

// 基本类型（如 `u16`）的编解码辅助 trait，
// 例如 `buf.decode::<u16>()?`。
// 这样字节不足时可以返回 `UnexpectedEnd`，而不是像 `Buf`
// 的实现那样直接 panic。

pub trait Encode {
    fn encode<B: BufMut>(&self, buf: &mut B);
}

pub trait Decode: Sized {
    fn decode<B: Buf>(buf: &mut B) -> Result<Self>;
}

impl Encode for u8 {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.put_u8(*self);
    }
}

impl Decode for u8 {
    fn decode<B: Buf>(buf: &mut B) -> Result<u8> {
        if buf.remaining() < 1 {
            return Err(UnexpectedEnd(1));
        }
        Ok(buf.get_u8())
    }
}

pub trait BufExt {
    fn get<T: Decode>(&mut self) -> Result<T>;
    fn get_var(&mut self) -> Result<u64>;
}

impl<T: Buf> BufExt for T {
    fn get<U: Decode>(&mut self) -> Result<U> {
        U::decode(self)
    }

    fn get_var(&mut self) -> Result<u64> {
        Ok(VarInt::decode(self)?.into_inner())
    }
}

pub trait BufMutExt {
    fn write<T: Encode>(&mut self, x: T);
    fn write_var(&mut self, x: u64);
}

impl<T: BufMut> BufMutExt for T {
    fn write<U: Encode>(&mut self, x: U) {
        x.encode(self);
    }

    fn write_var(&mut self, x: u64) {
        VarInt::from_u64(x).unwrap().encode(self);
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;

    #[test]
    fn u8_encode_decode_roundtrip() {
        let mut buf = BytesMut::new();
        0xABu8.encode(&mut buf);
        assert_eq!(buf.as_ref(), &[0xAB]);

        let mut input = &[0xAB][..];
        let decoded = u8::decode(&mut input).unwrap();
        assert_eq!(decoded, 0xAB);
        assert_eq!(input.remaining(), 0);
    }

    #[test]
    fn u8_decode_empty_returns_unexpected_end() {
        let mut empty: &[u8] = &[];
        let err = u8::decode(&mut empty).unwrap_err();
        assert_eq!(err, UnexpectedEnd(1));
    }

    #[test]
    fn buf_ext_get_u8_and_short_buffer() {
        let mut input = &[0x01, 0x02][..];
        // 显式走 BufExt::get，避免与 slice 固有 get 方法歧义。
        assert_eq!(BufExt::get::<u8>(&mut input).unwrap(), 0x01);
        assert_eq!(BufExt::get::<u8>(&mut input).unwrap(), 0x02);
        // 已耗尽，再取一个字节报 UnexpectedEnd。
        assert!(matches!(
            BufExt::get::<u8>(&mut input),
            Err(UnexpectedEnd(1))
        ));
    }

    #[test]
    fn buf_mut_ext_write_u8() {
        let mut buf = BytesMut::new();
        buf.write(0x7Fu8);
        assert_eq!(buf.as_ref(), &[0x7F]);
    }

    #[test]
    fn write_var_then_get_var_roundtrip() {
        // VarInt 为 QUIC 可变长整数，合法上限 2^62-1（VarInt::MAX）。
        for value in [
            0u64,
            1,
            127,
            128,
            16383,
            16384,
            1 << 30,
            VarInt::MAX.into_inner(),
        ] {
            let mut buf = BytesMut::new();
            buf.write_var(value);
            let mut input = buf.as_ref();
            let decoded = input.get_var().unwrap();
            assert_eq!(decoded, value, "varint 往返失败：{value}");
        }
    }

    #[test]
    fn get_var_on_empty_returns_error() {
        let mut empty: &[u8] = &[];
        assert!(empty.get_var().is_err());
    }
}
