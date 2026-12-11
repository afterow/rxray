use bytes::{Buf, BufMut};
use std::convert::TryInto;

use super::{
    parse_error::ParseError,
    prefix_int::{self, Error as IntError},
    prefix_string::{self, Error as StringError},
};

// 4.3. Encoder Instructions
pub enum EncoderInstruction {
    // 4.3.1. Set Dynamic Table Capacity
    // 编码器把动态表容量的变更告知解码器。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 0 | 1 |   Capacity (5+)   |
    // +---+---+---+-------------------+
    DynamicTableSizeUpdate,
    // 4.3.2. Insert With Name Reference
    // 编码器往动态表插入一条表项，其字段名
    // 与静态表或动态表中已有表项的字段名
    // 相同。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 1 | T |    Name Index (6+)    |
    // +---+---+-----------------------+
    // | H |     Value Length (7+)     |
    // +---+---------------------------+
    // |  Value String (Length bytes)  |
    // +-------------------------------+
    InsertWithNameRef,
    // 4.3.3. Insert With Literal Name
    // 编码器往动态表插入一条表项，字段名和
    // 字段值都以字符串字面量表示。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 1 | H | Name Length (5+)  |
    // +---+---+---+-------------------+
    // |  Name String (Length bytes)   |
    // +---+---------------------------+
    // | H |     Value Length (7+)     |
    // +---+---------------------------+
    // |  Value String (Length bytes)  |
    // +-------------------------------+
    InsertWithoutNameRef,
    // 4.3.4. Duplicate
    // 编码器把动态表中已有的一条表项再插一份。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 0 | 0 |    Index (5+)     |
    // +---+---+---+-------------------+
    Duplicate,
    Unknown,
}

impl EncoderInstruction {
    pub fn decode(first: u8) -> Self {
        if first & 0b1000_0000 != 0 {
            EncoderInstruction::InsertWithNameRef
        } else if first & 0b0100_0000 == 0b0100_0000 {
            EncoderInstruction::InsertWithoutNameRef
        } else if first & 0b1110_0000 == 0 {
            EncoderInstruction::Duplicate
        } else if first & 0b0010_0000 == 0b0010_0000 {
            EncoderInstruction::DynamicTableSizeUpdate
        } else {
            EncoderInstruction::Unknown
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum InsertWithNameRef {
    Static { index: usize, value: Vec<u8> },
    Dynamic { index: usize, value: Vec<u8> },
}

impl InsertWithNameRef {
    pub fn new_static<T: Into<Vec<u8>>>(index: usize, value: T) -> Self {
        InsertWithNameRef::Static {
            index,
            value: value.into(),
        }
    }

    pub fn new_dynamic<T: Into<Vec<u8>>>(index: usize, value: T) -> Self {
        InsertWithNameRef::Dynamic {
            index,
            value: value.into(),
        }
    }

    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let (flags, index) = match prefix_int::decode(6, buf) {
            Ok((f, x)) if f & 0b10 == 0b10 => (f, x),
            Ok((f, _)) => return Err(ParseError::InvalidPrefix(f)),
            Err(IntError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let index: usize = index
            .try_into()
            .map_err(|_e| ParseError::Integer(crate::h3_qpack::prefix_int::Error::Overflow))?;

        let value = match prefix_string::decode(8, buf) {
            Ok(x) => x,
            Err(StringError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };

        if flags & 0b01 == 0b01 {
            Ok(Some(InsertWithNameRef::new_static(index, value)))
        } else {
            Ok(Some(InsertWithNameRef::new_dynamic(index, value)))
        }
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) -> Result<(), prefix_string::Error> {
        match self {
            InsertWithNameRef::Static { index, value } => {
                prefix_int::encode(6, 0b11, *index as u64, buf);
                prefix_string::encode(8, 0, value, buf)?;
            }
            InsertWithNameRef::Dynamic { index, value } => {
                prefix_int::encode(6, 0b10, *index as u64, buf);
                prefix_string::encode(8, 0, value, buf)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub struct InsertWithoutNameRef {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl InsertWithoutNameRef {
    pub fn new<T: Into<Vec<u8>>>(name: T, value: T) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let name = match prefix_string::decode(6, buf) {
            Ok(x) => x,
            Err(StringError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let value = match prefix_string::decode(8, buf) {
            Ok(x) => x,
            Err(StringError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(Self::new(name, value)))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) -> Result<(), prefix_string::Error> {
        prefix_string::encode(6, 0b01, &self.name, buf)?;
        prefix_string::encode(8, 0, &self.value, buf)?;
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub struct Duplicate(pub usize);

impl Duplicate {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let index = match prefix_int::decode(5, buf) {
            Ok((0, x)) => {
                if x > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }
                x as usize
            }
            Ok((f, _)) => return Err(ParseError::InvalidPrefix(f)),
            Err(IntError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(Duplicate(index)))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        prefix_int::encode(5, 0, self.0 as u64, buf);
    }
}

#[derive(Debug, PartialEq)]
pub struct DynamicTableSizeUpdate(pub usize);

impl DynamicTableSizeUpdate {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let size = match prefix_int::decode(5, buf) {
            Ok((0b001, x)) => {
                if x > (usize::MAX as u64) {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }
                x as usize
            }
            Ok((f, _)) => return Err(ParseError::InvalidPrefix(f)),
            Err(IntError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(DynamicTableSizeUpdate(size)))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        prefix_int::encode(5, 0b001, self.0 as u64, buf);
    }
}

// 4.4. Decoder Instructions
// 解码器在解码器流上发送解码器指令，把字段段的
// 处理情况与表更新告知编码器，以保证
// 动态表的一致性。
#[derive(Debug, PartialEq)]
pub enum DecoderInstruction {
    // 4.4.1. Section Acknowledgement
    // 确认某个编码字段段已处理完毕，该段的 Required
    // Insert Count 不为零。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 1 |      Stream ID (7+)       |
    // +---+---------------------------+
    HeaderAck,
    // 4.4.2. Stream Cancellation
    // 流被重置或读取被放弃时使用。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 1 |     Stream ID (6+)    |
    // +---+---+-----------------------+
    StreamCancel,
    //  4.4.3. Insert Count Increment
    //  把 Known Received Count 提升到目前处理过的
    //  动态表插入与复制总数。
    //   0   1   2   3   4   5   6   7
    // +---+---+---+---+---+---+---+---+
    // | 0 | 0 |     Increment (6+)    |
    // +---+---+-----------------------+
    InsertCountIncrement,
    Unknown,
}

impl DecoderInstruction {
    pub fn decode(first: u8) -> Self {
        if first & 0b1100_0000 == 0 {
            DecoderInstruction::InsertCountIncrement
        } else if first & 0b1000_0000 != 0 {
            DecoderInstruction::HeaderAck
        } else if first & 0b0100_0000 == 0b0100_0000 {
            DecoderInstruction::StreamCancel
        } else {
            DecoderInstruction::Unknown
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct InsertCountIncrement(pub u8);

impl InsertCountIncrement {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let insert_count = match prefix_int::decode(6, buf) {
            Ok((0b00, x)) => {
                if x > 64 {
                    return Err(ParseError::Integer(
                        crate::h3_qpack::prefix_int::Error::Overflow,
                    ));
                }
                x as u8
            }
            Ok((f, _)) => return Err(ParseError::InvalidPrefix(f)),
            Err(IntError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(InsertCountIncrement(insert_count)))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        prefix_int::encode(6, 0b00, self.0 as u64, buf);
    }
}

#[derive(Debug, PartialEq)]
pub struct HeaderAck(pub u64);

impl HeaderAck {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let stream_id = match prefix_int::decode(7, buf) {
            Ok((0b1, x)) => x,
            Ok((f, _)) => return Err(ParseError::InvalidPrefix(f)),
            Err(IntError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(HeaderAck(stream_id)))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        prefix_int::encode(7, 0b1, self.0, buf);
    }
}

#[derive(Debug, PartialEq)]
pub struct StreamCancel(pub u64);

impl StreamCancel {
    pub fn decode<R: Buf>(buf: &mut R) -> Result<Option<Self>, ParseError> {
        let stream_id = match prefix_int::decode(6, buf) {
            Ok((0b01, x)) => x,
            Ok((f, _)) => return Err(ParseError::InvalidPrefix(f)),
            Err(IntError::UnexpectedEnd) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(StreamCancel(stream_id)))
    }

    pub fn encode<W: BufMut>(&self, buf: &mut W) {
        prefix_int::encode(6, 0b01, self.0, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    fn roundtrip<T, F, G>(encode: F, decode: G) -> T
    where
        F: FnOnce(&mut BytesMut),
        G: FnOnce(&mut &[u8]) -> Result<Option<T>, ParseError>,
    {
        let mut buf = BytesMut::new();
        encode(&mut buf);
        let mut slice: &[u8] = &buf;
        decode(&mut slice)
            .expect("解码不应报错")
            .expect("完整输入应返回 Some")
    }

    #[test]
    fn encoder_instruction_discriminates_first_byte() {
        assert!(matches!(
            EncoderInstruction::decode(0x80),
            EncoderInstruction::InsertWithNameRef
        ));
        assert!(matches!(
            EncoderInstruction::decode(0xff),
            EncoderInstruction::InsertWithNameRef
        ));
        assert!(matches!(
            EncoderInstruction::decode(0x40),
            EncoderInstruction::InsertWithoutNameRef
        ));
        assert!(matches!(
            EncoderInstruction::decode(0x7f),
            EncoderInstruction::InsertWithoutNameRef
        ));
        assert!(matches!(
            EncoderInstruction::decode(0x00),
            EncoderInstruction::Duplicate
        ));
        assert!(matches!(
            EncoderInstruction::decode(0x1f),
            EncoderInstruction::Duplicate
        ));
        assert!(matches!(
            EncoderInstruction::decode(0x20),
            EncoderInstruction::DynamicTableSizeUpdate
        ));
        assert!(matches!(
            EncoderInstruction::decode(0x3f),
            EncoderInstruction::DynamicTableSizeUpdate
        ));
        // 掩码按优先级覆盖全部 256 个首字节，Unknown 仅防御性保留。
        for b in 0u8..=255 {
            assert!(
                !matches!(EncoderInstruction::decode(b), EncoderInstruction::Unknown),
                "编码器指令首字节 {b:#04x} 落入 Unknown"
            );
        }
    }

    #[test]
    fn decoder_instruction_discriminates_first_byte() {
        assert!(matches!(
            DecoderInstruction::decode(0x00),
            DecoderInstruction::InsertCountIncrement
        ));
        assert!(matches!(
            DecoderInstruction::decode(0x3f),
            DecoderInstruction::InsertCountIncrement
        ));
        assert!(matches!(
            DecoderInstruction::decode(0x80),
            DecoderInstruction::HeaderAck
        ));
        assert!(matches!(
            DecoderInstruction::decode(0xff),
            DecoderInstruction::HeaderAck
        ));
        assert!(matches!(
            DecoderInstruction::decode(0x40),
            DecoderInstruction::StreamCancel
        ));
        assert!(matches!(
            DecoderInstruction::decode(0x7f),
            DecoderInstruction::StreamCancel
        ));
        for b in 0u8..=255 {
            assert!(
                !matches!(DecoderInstruction::decode(b), DecoderInstruction::Unknown),
                "解码器指令首字节 {b:#04x} 落入 Unknown"
            );
        }
    }

    #[test]
    fn insert_with_name_ref_roundtrip() {
        for idx in [0usize, 13] {
            let decoded = roundtrip(
                |buf| {
                    InsertWithNameRef::new_static(idx, b"v".as_slice())
                        .encode(buf)
                        .unwrap()
                },
                |s| InsertWithNameRef::decode(s),
            );
            assert_eq!(
                decoded,
                InsertWithNameRef::Static {
                    index: idx,
                    value: b"v".to_vec()
                }
            );

            let decoded = roundtrip(
                |buf| {
                    InsertWithNameRef::new_dynamic(idx, b"v".as_slice())
                        .encode(buf)
                        .unwrap()
                },
                |s| InsertWithNameRef::decode(s),
            );
            assert_eq!(
                decoded,
                InsertWithNameRef::Dynamic {
                    index: idx,
                    value: b"v".to_vec()
                }
            );
        }
    }

    #[test]
    fn insert_without_name_ref_roundtrip() {
        let decoded = roundtrip(
            |buf| {
                InsertWithoutNameRef::new(b"name".as_slice(), b"value".as_slice())
                    .encode(buf)
                    .unwrap()
            },
            |s| InsertWithoutNameRef::decode(s),
        );
        assert_eq!(decoded.name, b"name");
        assert_eq!(decoded.value, b"value");
    }

    #[test]
    fn duplicate_and_capacity_roundtrip() {
        let dup = roundtrip(|buf| Duplicate(100).encode(buf), |s| Duplicate::decode(s));
        assert_eq!(dup.0, 100);

        let cap = roundtrip(
            |buf| DynamicTableSizeUpdate(2048).encode(buf),
            |s| DynamicTableSizeUpdate::decode(s),
        );
        assert_eq!(cap.0, 2048);
    }

    #[test]
    fn decoder_instructions_roundtrip() {
        let inc = roundtrip(
            |buf| InsertCountIncrement(64).encode(buf),
            |s| InsertCountIncrement::decode(s),
        );
        assert_eq!(inc.0, 64);

        let ack = roundtrip(|buf| HeaderAck(12345).encode(buf), |s| HeaderAck::decode(s));
        assert_eq!(ack.0, 12345);

        let cancel = roundtrip(
            |buf| StreamCancel(99).encode(buf),
            |s| StreamCancel::decode(s),
        );
        assert_eq!(cancel.0, 99);
    }

    #[test]
    fn truncated_input_returns_none() {
        // 空缓冲：所有指令都应返回 Ok(None)（流指令的「尚不完整」约定）。
        let mut empty: &[u8] = &[];
        assert!(InsertWithNameRef::decode(&mut empty).unwrap().is_none());
        let mut empty: &[u8] = &[];
        assert!(InsertWithoutNameRef::decode(&mut empty).unwrap().is_none());
        let mut empty: &[u8] = &[];
        assert!(Duplicate::decode(&mut empty).unwrap().is_none());
        let mut empty: &[u8] = &[];
        assert!(DynamicTableSizeUpdate::decode(&mut empty)
            .unwrap()
            .is_none());
        let mut empty: &[u8] = &[];
        assert!(InsertCountIncrement::decode(&mut empty).unwrap().is_none());
        let mut empty: &[u8] = &[];
        assert!(HeaderAck::decode(&mut empty).unwrap().is_none());
        let mut empty: &[u8] = &[];
        assert!(StreamCancel::decode(&mut empty).unwrap().is_none());

        // 完整编码后砍掉最后一个字节（value 载荷不完整）→ None 而非 Err。
        let mut buf = BytesMut::new();
        InsertWithNameRef::new_static(3usize, b"long-value".as_slice())
            .encode(&mut buf)
            .unwrap();
        let truncated = &buf[..buf.len() - 1];
        let mut slice: &[u8] = truncated;
        assert!(InsertWithNameRef::decode(&mut slice).unwrap().is_none());
    }

    #[test]
    fn invalid_prefix_flags_are_rejected() {
        // InsertWithNameRef 要求 flags 高两位为 10/11；0x00 为 00 → InvalidPrefix。
        let mut buf: &[u8] = &[0x00];
        assert!(matches!(
            InsertWithNameRef::decode(&mut buf),
            Err(ParseError::InvalidPrefix(0))
        ));

        // Duplicate 要求 flags=000；0x20 高三位为 001 → InvalidPrefix(1)。
        let mut buf: &[u8] = &[0x20];
        assert!(matches!(
            Duplicate::decode(&mut buf),
            Err(ParseError::InvalidPrefix(1))
        ));

        // DynamicTableSizeUpdate 要求 flags=001；0x00 → InvalidPrefix(0)。
        let mut buf: &[u8] = &[0x00];
        assert!(matches!(
            DynamicTableSizeUpdate::decode(&mut buf),
            Err(ParseError::InvalidPrefix(0))
        ));

        // InsertCountIncrement 要求 flags=00；0x40（size=6 高两位 01）→ InvalidPrefix(1)。
        let mut buf: &[u8] = &[0x40];
        assert!(matches!(
            InsertCountIncrement::decode(&mut buf),
            Err(ParseError::InvalidPrefix(1))
        ));

        // HeaderAck 要求 flags=1；0x00（size=7 高一位 0）→ InvalidPrefix(0)。
        let mut buf: &[u8] = &[0x00];
        assert!(matches!(
            HeaderAck::decode(&mut buf),
            Err(ParseError::InvalidPrefix(0))
        ));

        // StreamCancel 要求 flags=01；0x00 → InvalidPrefix(0)。
        let mut buf: &[u8] = &[0x00];
        assert!(matches!(
            StreamCancel::decode(&mut buf),
            Err(ParseError::InvalidPrefix(0))
        ));
    }

    #[test]
    fn insert_count_increment_over_64_is_overflow() {
        // 编码 65（超过代码允许的 64 上限），解码应报 Overflow。
        let mut buf = BytesMut::new();
        InsertCountIncrement(65).encode(&mut buf);
        let mut slice: &[u8] = &buf;
        assert!(matches!(
            InsertCountIncrement::decode(&mut slice),
            Err(ParseError::Integer(IntError::Overflow))
        ));
    }
}
