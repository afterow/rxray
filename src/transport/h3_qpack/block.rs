use bytes::{Buf, BufMut};

use super::{parse_error::ParseError, prefix_int, prefix_string};

// 4.5. Field Line Representations
// 单个头字段行。这些表示要么引用静态表，要么引用某个特定状态下的
// 动态表，但都不修改该状态。
pub enum HeaderBlockField {
    // 4.5.2. Indexed Field Line
    // 静态表中的条目，或动态表中绝对索引小于 Base 值的
    // 条目。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 1 | T |      Index (6+)       |
    // +---+---+-----------------------+
    Indexed,
    // 4.5.3. Indexed Field Line With Post-Base Index
    // 动态表中绝对索引大于等于 Base 值的条目。
    //
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 0 | 0 | 1 |  Index (4+)   |
    // +---+---+---+---+---------------+
    IndexedWithPostBase,
    // 4.5.4. Literal Field Line With Name Reference
    // 动态表中绝对索引大于等于 Base 值的条目。
    //
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 1 | N | T |Name Index (4+)|
    // +---+---+---+---+---------------+
    // | H |     Value Length (7+)     |
    // +---+---------------------------+
    // |  Value String (Length bytes)  |
    // +-------------------------------+
    LiteralWithNameRef,
    // 4.5.5. Literal Field Line With Post-Base Name Reference
    // 字段名取自静态表，或取自动态表中绝对索引小于 Base
    // 值的条目。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 0 | 0 | 0 | N |NameIdx(3+)|
    // +---+---+---+---+---+-----------+
    // | H |     Value Length (7+)     |
    // +---+---------------------------+
    // |  Value String (Length bytes)  |
    // +-------------------------------+
    LiteralWithPostBaseNameRef,
    // 4.5.6. Literal Field Line With Literal Name
    // 字段名与字段值都按字符串字面量编码。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 0 | 1 | N | H |NameLen(3+)|
    // +---+---+---+---+---+-----------+
    // |  Name String (Length bytes)   |
    // +---+---------------------------+
    // | H |     Value Length (7+)     |
    // +---+---------------------------+
    // |  Value String (Length bytes)  |
    // +-------------------------------+
    Literal,
    Unknown,
}

impl HeaderBlockField {
    // 按首字节判断下一个字段使用哪种编码
    pub fn decode(first: u8) -> Self {
        if first & 0b1000_0000 != 0 {
            HeaderBlockField::Indexed
        } else if first & 0b1111_0000 == 0b0001_0000 {
            HeaderBlockField::IndexedWithPostBase
        } else if first & 0b1100_0000 == 0b0100_0000 {
            HeaderBlockField::LiteralWithNameRef
        } else if first & 0b1111_0000 == 0 {
            HeaderBlockField::LiteralWithPostBaseNameRef
        } else if first & 0b1110_0000 == 0b0010_0000 {
            HeaderBlockField::Literal
        } else {
            HeaderBlockField::Unknown
        }
    }
}

// 4.5.1. Encoded Field Section Prefix
#[derive(Debug, PartialEq)]
pub struct HeaderPrefix {
    encoded_insert_count: usize,
    sign_negative: bool,
    delta_base: usize,
}

impl HeaderPrefix {
    pub fn new(required: usize, base: usize, total_inserted: usize, max_table_size: usize) -> Self {
        if max_table_size == 0 {
            return Self {
                encoded_insert_count: 0,
                sign_negative: false,
                delta_base: 0,
            };
        }

        if required == 0 {
            return Self {
                encoded_insert_count: 0,
                delta_base: 0,
                sign_negative: false,
            };
        }

        assert!(required <= total_inserted);
        let (sign_negative, delta_base) = if required > base {
            (true, required - base - 1)
        } else {
            (false, base - required)
        };

        let max_entries = max_table_size / 32;

        Self {
            encoded_insert_count: required % (2 * max_entries) + 1,
            sign_negative,
            delta_base,
        }
    }

    pub fn get(
        self,
        total_inserted: usize,
        max_table_size: usize,
    ) -> Result<(usize, usize), ParseError> {
        if max_table_size == 0 {
            return Ok((0, 0));
        }

        // 4.5.1.1. Required Insert Count
        let required = if self.encoded_insert_count == 0 {
            0
        } else {
            let mut insert_count = self.encoded_insert_count - 1;
            let max_entries = max_table_size / 32;
            let mut wrapped = total_inserted % (2 * max_entries);

            if wrapped >= insert_count + max_entries {
                insert_count += 2 * max_entries;
            } else if wrapped + max_entries < insert_count {
                wrapped += 2 * max_entries;
            }

            insert_count + total_inserted - wrapped
        };

        let base = if required == 0 {
            0
        } else if !self.sign_negative {
            required + self.delta_base
        } else {
            if self.delta_base + 1 > required {
                return Err(ParseError::InvalidBase(
                    required as isize - self.delta_base as isize - 1,
                ));
            }
            required - self.delta_base - 1
        };

        Ok((required, base))
    }

    // 4.5.1. Encoded Field Section Prefix
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // |   Required Insert Count (8+)  |
    // +---+---------------------------+
    // | S |      Delta Base (7+)      |
    // +---+---------------------------+
    // |      Encoded Field Lines    ...
    // +-------------------------------+
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Self, ParseError> {
        let (_, encoded_insert_count) = prefix_int::decode(8, buf)?;
        let (sign_negative, delta_base) = prefix_int::decode(7, buf)?;

        if encoded_insert_count > (usize::MAX as u64) {
            return Err(ParseError::Integer(
                crate::h3_qpack::prefix_int::Error::Overflow,
            ));
        }

        if delta_base > (usize::MAX as u64) {
            return Err(ParseError::Integer(
                crate::h3_qpack::prefix_int::Error::Overflow,
            ));
        }

        Ok(Self {
            encoded_insert_count: encoded_insert_count as usize,
            delta_base: delta_base as usize,
            sign_negative: sign_negative == 1,
        })
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        let sign_bit = if self.sign_negative { 1 } else { 0 };
        prefix_int::encode(8, 0, self.encoded_insert_count as u64, buf);
        prefix_int::encode(7, sign_bit, self.delta_base as u64, buf);
    }
}

#[derive(Debug, PartialEq)]
pub enum Indexed {
    Static(usize),
    Dynamic(usize),
}

impl Indexed {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Self, ParseError> {
        match prefix_int::decode(6, buf)? {
            (0b11, i) => {
                if i > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }

                Ok(Indexed::Static(i as usize))
            }
            (0b10, i) => {
                if i > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }

                Ok(Indexed::Dynamic(i as usize))
            }
            (f, _) => Err(ParseError::InvalidPrefix(f)),
        }
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        match self {
            Indexed::Static(i) => prefix_int::encode(6, 0b11, *i as u64, buf),
            Indexed::Dynamic(i) => prefix_int::encode(6, 0b10, *i as u64, buf),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct IndexedWithPostBase(pub usize);

impl IndexedWithPostBase {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Self, ParseError> {
        match prefix_int::decode(4, buf)? {
            (0b0001, i) => {
                if i > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }

                Ok(IndexedWithPostBase(i as usize))
            }
            (f, _) => Err(ParseError::InvalidPrefix(f)),
        }
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        prefix_int::encode(4, 0b0001, self.0 as u64, buf)
    }
}

#[derive(Debug, PartialEq)]
pub enum LiteralWithNameRef {
    Static { index: usize, value: Vec<u8> },
    Dynamic { index: usize, value: Vec<u8> },
}

impl LiteralWithNameRef {
    pub fn new_static<T: Into<Vec<u8>>>(index: usize, value: T) -> Self {
        LiteralWithNameRef::Static {
            index,
            value: value.into(),
        }
    }

    pub fn new_dynamic<T: Into<Vec<u8>>>(index: usize, value: T) -> Self {
        LiteralWithNameRef::Dynamic {
            index,
            value: value.into(),
        }
    }

    pub fn decode<R: Buf>(buf: &mut R) -> Result<Self, ParseError> {
        match prefix_int::decode(4, buf)? {
            (f, i) if f & 0b0101 == 0b0101 => {
                if i > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }

                Ok(LiteralWithNameRef::new_static(
                    i as usize,
                    prefix_string::decode(8, buf)?,
                ))
            }
            (f, i) if f & 0b0101 == 0b0100 => {
                if i > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }

                Ok(LiteralWithNameRef::new_dynamic(
                    i as usize,
                    prefix_string::decode(8, buf)?,
                ))
            }
            (f, _) => Err(ParseError::InvalidPrefix(f)),
        }
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) -> Result<(), prefix_string::Error> {
        match self {
            LiteralWithNameRef::Static { index, value } => {
                prefix_int::encode(4, 0b0101, *index as u64, buf);
                prefix_string::encode(8, 0, value, buf)?;
            }
            LiteralWithNameRef::Dynamic { index, value } => {
                prefix_int::encode(4, 0b0100, *index as u64, buf);
                prefix_string::encode(8, 0, value, buf)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub struct LiteralWithPostBaseNameRef {
    pub index: usize,
    pub value: Vec<u8>,
}

impl LiteralWithPostBaseNameRef {
    pub fn new<T: Into<Vec<u8>>>(index: usize, value: T) -> Self {
        LiteralWithPostBaseNameRef {
            index,
            value: value.into(),
        }
    }

    pub fn decode<R: Buf>(buf: &mut R) -> Result<Self, ParseError> {
        match prefix_int::decode(3, buf)? {
            (f, i) if f & 0b1111_0000 == 0 => {
                if i > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }

                Ok(LiteralWithPostBaseNameRef::new(
                    i as usize,
                    prefix_string::decode(8, buf)?,
                ))
            }
            (f, _) => Err(ParseError::InvalidPrefix(f)),
        }
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) -> Result<(), prefix_string::Error> {
        prefix_int::encode(3, 0b0000, self.index as u64, buf);
        prefix_string::encode(8, 0, &self.value, buf)?;
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub struct Literal {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Literal {
    pub fn new<T: Into<Vec<u8>>>(name: T, value: T) -> Self {
        Literal {
            name: name.into(),
            value: value.into(),
        }
    }

    pub fn decode<R: Buf>(buf: &mut R) -> Result<Self, ParseError> {
        if buf.remaining() < 1 {
            return Err(ParseError::Integer(prefix_int::Error::UnexpectedEnd));
        } else if buf.chunk()[0] & 0b1110_0000 != 0b0010_0000 {
            return Err(ParseError::InvalidPrefix(buf.chunk()[0]));
        }
        Ok(Literal::new(
            prefix_string::decode(4, buf)?,
            prefix_string::decode(8, buf)?,
        ))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) -> Result<(), prefix_string::Error> {
        prefix_string::encode(4, 0b0010, &self.name, buf)?;
        prefix_string::encode(8, 0, &self.value, buf)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    fn bytes(buf: &BytesMut) -> &[u8] {
        buf.as_ref()
    }

    #[test]
    fn first_byte_discriminates_representation() {
        // 0x80 高位 1 → Indexed；0x10 高四位 0001 → PostBase；0x40 高两位 01 → NameRef；
        // 0x00 高四位 0 → PostBaseNameRef；0x20 高三位 001 → Literal；其余 Unknown。
        assert!(matches!(
            HeaderBlockField::decode(0x80),
            HeaderBlockField::Indexed
        ));
        assert!(matches!(
            HeaderBlockField::decode(0xff),
            HeaderBlockField::Indexed
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x10),
            HeaderBlockField::IndexedWithPostBase
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x1f),
            HeaderBlockField::IndexedWithPostBase
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x40),
            HeaderBlockField::LiteralWithNameRef
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x5f),
            HeaderBlockField::LiteralWithNameRef
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x00),
            HeaderBlockField::LiteralWithPostBaseNameRef
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x0f),
            HeaderBlockField::LiteralWithPostBaseNameRef
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x20),
            HeaderBlockField::Literal
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x3f),
            HeaderBlockField::Literal
        ));
        // 0x40-0x7f 高两位为 01，整段都是 LiteralWithNameRef（N/T 位在低 6 位）。
        assert!(matches!(
            HeaderBlockField::decode(0x60),
            HeaderBlockField::LiteralWithNameRef
        ));
        assert!(matches!(
            HeaderBlockField::decode(0x7f),
            HeaderBlockField::LiteralWithNameRef
        ));
    }

    #[test]
    fn first_byte_never_unknown_for_any_byte() {
        // 当前掩码按优先级覆盖了全部 256 个首字节（0x80-ff / 0x10-1f / 0x40-7f /
        // 0x00-0f / 0x20-3f），Unknown 仅为防御性保留；穷尽一遍防止掩码改动后漏分类。
        for b in 0u8..=255 {
            assert!(
                !matches!(HeaderBlockField::decode(b), HeaderBlockField::Unknown),
                "首字节 {b:#04x} 落入 Unknown"
            );
        }
    }

    #[test]
    fn indexed_static_and_dynamic_roundtrip() {
        for idx in [0usize, 1, 62, 63, 64, 1000] {
            let mut buf = BytesMut::new();
            Indexed::Static(idx).encode(&mut buf);
            let mut slice = bytes(&buf);
            assert_eq!(Indexed::decode(&mut slice).unwrap(), Indexed::Static(idx));

            let mut buf = BytesMut::new();
            Indexed::Dynamic(idx).encode(&mut buf);
            let mut slice = bytes(&buf);
            assert_eq!(Indexed::decode(&mut slice).unwrap(), Indexed::Dynamic(idx));
        }
    }

    #[test]
    fn indexed_rejects_wrong_prefix_flags() {
        // 首字节 0x00：size=6 前缀 flags=0b00，既非 11(静态) 也非 10(动态)。
        let mut buf: &[u8] = &[0x00];
        assert!(matches!(
            Indexed::decode(&mut buf),
            Err(ParseError::InvalidPrefix(0b00))
        ));
    }

    #[test]
    fn indexed_with_post_base_roundtrip() {
        for idx in [0usize, 15, 16, 100] {
            let mut buf = BytesMut::new();
            IndexedWithPostBase(idx).encode(&mut buf);
            let mut slice = bytes(&buf);
            assert_eq!(
                IndexedWithPostBase::decode(&mut slice).unwrap(),
                IndexedWithPostBase(idx)
            );
        }
    }

    #[test]
    fn literal_with_name_ref_static_dynamic_roundtrip() {
        for idx in [0usize, 13] {
            let mut buf = BytesMut::new();
            LiteralWithNameRef::new_static(idx, b"value".as_slice())
                .encode(&mut buf)
                .unwrap();
            let mut slice = bytes(&buf);
            assert_eq!(
                LiteralWithNameRef::decode(&mut slice).unwrap(),
                LiteralWithNameRef::Static {
                    index: idx,
                    value: b"value".to_vec()
                }
            );

            let mut buf = BytesMut::new();
            LiteralWithNameRef::new_dynamic(idx, b"value".as_slice())
                .encode(&mut buf)
                .unwrap();
            let mut slice = bytes(&buf);
            assert_eq!(
                LiteralWithNameRef::decode(&mut slice).unwrap(),
                LiteralWithNameRef::Dynamic {
                    index: idx,
                    value: b"value".to_vec()
                }
            );
        }
    }

    #[test]
    fn literal_with_post_base_name_ref_roundtrip() {
        let mut buf = BytesMut::new();
        LiteralWithPostBaseNameRef::new(7usize, b"v".as_slice())
            .encode(&mut buf)
            .unwrap();
        let mut slice = bytes(&buf);
        let decoded = LiteralWithPostBaseNameRef::decode(&mut slice).unwrap();
        assert_eq!(decoded.index, 7);
        assert_eq!(decoded.value, b"v");
    }

    #[test]
    fn literal_with_literal_name_roundtrip() {
        let mut buf = BytesMut::new();
        Literal::new(b"content-type".as_slice(), b"text/plain".as_slice())
            .encode(&mut buf)
            .unwrap();
        let mut slice = bytes(&buf);
        let decoded = Literal::decode(&mut slice).unwrap();
        assert_eq!(decoded.name, b"content-type");
        assert_eq!(decoded.value, b"text/plain");
    }

    #[test]
    fn literal_rejects_bad_first_byte_and_empty() {
        // 空缓冲：连首字节都没有。
        let mut empty: &[u8] = &[];
        assert!(matches!(
            Literal::decode(&mut empty),
            Err(ParseError::Integer(prefix_int::Error::UnexpectedEnd))
        ));

        // 首字节 0x80（Indexed 判别位），不是 Literal 的 001 前缀。
        let mut bad: &[u8] = &[0x80];
        assert!(matches!(
            Literal::decode(&mut bad),
            Err(ParseError::InvalidPrefix(0x80))
        ));
    }

    #[test]
    fn header_prefix_encode_decode_roundtrip() {
        for (enc_count, sign, delta) in [(1usize, false, 0usize), (3, true, 5), (100, false, 12)] {
            let prefix = HeaderPrefix {
                encoded_insert_count: enc_count,
                sign_negative: sign,
                delta_base: delta,
            };
            let mut buf = BytesMut::new();
            prefix.encode(&mut buf);
            let mut slice = bytes(&buf);
            let decoded = HeaderPrefix::decode(&mut slice).unwrap();
            assert_eq!(decoded.encoded_insert_count, enc_count);
            assert_eq!(decoded.sign_negative, sign);
            assert_eq!(decoded.delta_base, delta);
        }
    }

    #[test]
    fn header_prefix_new_and_get_agree_on_positive_base() {
        // required=5、base=3（required > base → 负向 S=1，delta=5-3-1=1）。
        let p = HeaderPrefix::new(5, 3, 10, 1024);
        assert!(p.sign_negative);
        assert_eq!(p.delta_base, 1);
        // 用 total_inserted=10、max_table_size=1024 还原 required/base。
        let (required, base) = p.get(10, 1024).unwrap();
        assert_eq!(required, 5);
        assert_eq!(base, 3);

        // required=2、base=5（required <= base → 正向，delta=5-2=3）。
        let p = HeaderPrefix::new(2, 5, 10, 1024);
        assert!(!p.sign_negative);
        assert_eq!(p.delta_base, 3);
        let (required, base) = p.get(10, 1024).unwrap();
        assert_eq!(required, 2);
        assert_eq!(base, 5);
    }

    #[test]
    fn header_prefix_zero_table_size_yields_zero_base() {
        let p = HeaderPrefix::new(5, 3, 10, 0);
        assert_eq!(p.encoded_insert_count, 0);
        let (required, base) = p.get(10, 0).unwrap();
        assert_eq!((required, base), (0, 0));
    }

    #[test]
    fn header_prefix_decode_truncated_is_error() {
        // 只有 Required Insert Count 首字节，缺 Delta Base。
        let mut buf: &[u8] = &[0x01];
        assert!(HeaderPrefix::decode(&mut buf).is_err());
    }
}
