use bytes::{Buf, BufMut};
use std::{convert::TryInto, fmt, io::Cursor, num::TryFromIntError};

use super::{
    dynamic::{DynamicTable, DynamicTableDecoder, Error as DynamicTableError},
    field::HeaderField,
    static_::{Error as StaticError, StaticTable},
    vas,
};

use super::{
    block::{
        HeaderBlockField, HeaderPrefix, Indexed, IndexedWithPostBase, Literal, LiteralWithNameRef,
        LiteralWithPostBaseNameRef,
    },
    parse_error::ParseError,
    stream::{
        Duplicate, DynamicTableSizeUpdate, EncoderInstruction, HeaderAck, InsertCountIncrement,
        InsertWithNameRef, InsertWithoutNameRef, StreamCancel,
    },
};

use super::{prefix_int, prefix_string};

#[derive(Debug, PartialEq)]
pub enum DecoderError {
    InvalidInteger(prefix_int::Error),
    InvalidString(prefix_string::Error),
    InvalidIndex(vas::Error),
    DynamicTable(DynamicTableError),
    InvalidStaticIndex(usize),
    UnknownPrefix(u8),
    MissingRefs(usize),
    BadBaseIndex(isize),
    UnexpectedEnd,
    HeaderTooLong(u64),
    BufSize(TryFromIntError),
}

impl std::error::Error for DecoderError {}

impl std::fmt::Display for DecoderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecoderError::InvalidInteger(e) => write!(f, "invalid integer: {}", e),
            DecoderError::InvalidString(e) => write!(f, "invalid string: {:?}", e),
            DecoderError::InvalidIndex(e) => write!(f, "invalid dynamic index: {:?}", e),
            DecoderError::DynamicTable(e) => write!(f, "dynamic table error: {:?}", e),
            DecoderError::InvalidStaticIndex(i) => write!(f, "unknown static index: {}", i),
            DecoderError::UnknownPrefix(p) => write!(f, "unknown instruction code: 0x{}", p),
            DecoderError::MissingRefs(n) => write!(f, "missing {} refs to decode bloc", n),
            DecoderError::BadBaseIndex(i) => write!(f, "out of bounds base index: {}", i),
            DecoderError::UnexpectedEnd => write!(f, "unexpected end"),
            DecoderError::HeaderTooLong(_) => write!(f, "header too long"),
            DecoderError::BufSize(_) => write!(f, "number in buffer wrong size"),
        }
    }
}

pub fn ack_header<W: BufMut>(stream_id: u64, decoder: &mut W) {
    HeaderAck(stream_id).encode(decoder);
}

pub fn stream_canceled<W: BufMut>(stream_id: u64, decoder: &mut W) {
    StreamCancel(stream_id).encode(decoder);
}

#[derive(PartialEq, Debug)]
pub struct Decoded {
    /// The decoded fields
    pub fields: Vec<HeaderField>,
    /// Whether one or more encoded fields were referencing the dynamic table
    pub dyn_ref: bool,
    /// 解码后的体积，按「4.1.1.3. Header Size Constraints」计算。
    pub mem_size: u64,
}

pub struct Decoder {
    table: DynamicTable,
}

impl Decoder {
    /// 新建一个按 RFC 9204 管理动态表的解码器。
    ///
    /// `max_table_capacity` 要与本端 SETTINGS 里声明的
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` 一致；`max_blocked_streams` 对应
    /// `SETTINGS_QPACK_BLOCKED_STREAMS`。
    pub fn new(max_table_capacity: usize, max_blocked_streams: usize) -> Decoder {
        let mut table = DynamicTable::new();
        let _ = table.set_max_size(max_table_capacity);
        let _ = table.set_max_blocked(max_blocked_streams);
        Decoder { table }
    }

    // 解码 Request 或 Push 流上收到的字段行。
    // https://www.rfc-editor.org/rfc/rfc9204.html#name-field-line-representations
    pub fn decode_header<T: Buf>(&self, buf: &mut T) -> Result<Decoded, DecoderError> {
        let (required_ref, base) = HeaderPrefix::decode(buf)?
            .get(self.table.total_inserted(), self.table.max_mem_size())?;

        if required_ref > self.table.total_inserted() {
            return Err(DecoderError::MissingRefs(required_ref));
        }

        let decoder_table = self.table.decoder(base);

        let mut mem_size = 0;
        let mut fields = Vec::new();
        while buf.has_remaining() {
            let field = Self::parse_header_field(&decoder_table, buf)?;
            mem_size += field.mem_size() as u64;
            fields.push(field);
        }

        Ok(Decoded {
            fields,
            mem_size,
            dyn_ref: required_ref > 0,
        })
    }

    // The receiving side of encoder stream
    pub fn on_encoder_recv<R: Buf, W: BufMut>(
        &mut self,
        read: &mut R,
        write: &mut W,
    ) -> Result<usize, DecoderError> {
        let inserted_on_start = self.table.total_inserted();

        while let Some(instruction) = self.parse_instruction(read)? {
            match instruction {
                Instruction::Insert(field) => self.table.put(field)?,
                Instruction::TableSizeUpdate(size) => {
                    self.table.set_max_size(size)?;
                }
            }
        }

        if self.table.total_inserted() != inserted_on_start {
            InsertCountIncrement((self.table.total_inserted() - inserted_on_start).try_into()?)
                .encode(write);
        }

        Ok(self.table.total_inserted())
    }

    fn parse_instruction<R: Buf>(&self, read: &mut R) -> Result<Option<Instruction>, DecoderError> {
        if read.remaining() < 1 {
            return Ok(None);
        }

        let mut buf = Cursor::new(read.chunk());
        let first = buf.chunk()[0];
        let instruction = match EncoderInstruction::decode(first) {
            EncoderInstruction::Unknown => return Err(DecoderError::UnknownPrefix(first)),
            EncoderInstruction::DynamicTableSizeUpdate => {
                DynamicTableSizeUpdate::decode(&mut buf)?.map(|x| Instruction::TableSizeUpdate(x.0))
            }
            EncoderInstruction::InsertWithoutNameRef => InsertWithoutNameRef::decode(&mut buf)?
                .map(|x| Instruction::Insert(HeaderField::new(x.name, x.value))),
            EncoderInstruction::Duplicate => match Duplicate::decode(&mut buf)? {
                Some(Duplicate(index)) => {
                    Some(Instruction::Insert(self.table.get_relative(index)?.clone()))
                }
                None => None,
            },
            EncoderInstruction::InsertWithNameRef => match InsertWithNameRef::decode(&mut buf)? {
                Some(InsertWithNameRef::Static { index, value }) => Some(Instruction::Insert(
                    StaticTable::get(index)?.with_value(value),
                )),
                Some(InsertWithNameRef::Dynamic { index, value }) => Some(Instruction::Insert(
                    self.table.get_relative(index)?.with_value(value),
                )),
                None => None,
            },
        };

        if instruction.is_some() {
            let pos = buf.position();
            read.advance(pos as usize);
        }

        Ok(instruction)
    }

    fn parse_header_field<R: Buf>(
        table: &DynamicTableDecoder,
        buf: &mut R,
    ) -> Result<HeaderField, DecoderError> {
        let first = buf.chunk()[0];
        let field = match HeaderBlockField::decode(first) {
            HeaderBlockField::Indexed => match Indexed::decode(buf)? {
                Indexed::Static(index) => StaticTable::get(index)?.clone(),
                Indexed::Dynamic(index) => table.get_relative(index)?.clone(),
            },
            HeaderBlockField::IndexedWithPostBase => {
                let index = IndexedWithPostBase::decode(buf)?.0;
                table.get_postbase(index)?.clone()
            }
            HeaderBlockField::LiteralWithNameRef => match LiteralWithNameRef::decode(buf)? {
                LiteralWithNameRef::Static { index, value } => {
                    StaticTable::get(index)?.with_value(value)
                }
                LiteralWithNameRef::Dynamic { index, value } => {
                    table.get_relative(index)?.with_value(value)
                }
            },
            HeaderBlockField::LiteralWithPostBaseNameRef => {
                let literal = LiteralWithPostBaseNameRef::decode(buf)?;
                table.get_postbase(literal.index)?.with_value(literal.value)
            }
            HeaderBlockField::Literal => {
                let literal = Literal::decode(buf)?;
                HeaderField::new(literal.name, literal.value)
            }
            _ => return Err(DecoderError::UnknownPrefix(first)),
        };
        Ok(field)
    }
}

// 解码 Request 或 Push 流上收到的字段行。
// https://www.rfc-editor.org/rfc/rfc9204.html#name-field-line-representations
pub fn decode_stateless<T: Buf>(buf: &mut T, max_size: u64) -> Result<Decoded, DecoderError> {
    let (required_ref, _base) = HeaderPrefix::decode(buf)?.get(0, 0)?;

    if required_ref > 0 {
        return Err(DecoderError::MissingRefs(required_ref));
    }

    let mut mem_size = 0;
    let mut fields = Vec::new();
    while buf.has_remaining() {
        let field = match HeaderBlockField::decode(buf.chunk()[0]) {
            HeaderBlockField::IndexedWithPostBase => return Err(DecoderError::MissingRefs(0)),
            HeaderBlockField::LiteralWithPostBaseNameRef => {
                return Err(DecoderError::MissingRefs(0))
            }
            HeaderBlockField::Indexed => match Indexed::decode(buf)? {
                Indexed::Static(index) => StaticTable::get(index)?.clone(),
                Indexed::Dynamic(_) => return Err(DecoderError::MissingRefs(0)),
            },
            HeaderBlockField::LiteralWithNameRef => match LiteralWithNameRef::decode(buf)? {
                LiteralWithNameRef::Dynamic { .. } => return Err(DecoderError::MissingRefs(0)),
                LiteralWithNameRef::Static { index, value } => {
                    StaticTable::get(index)?.with_value(value)
                }
            },
            HeaderBlockField::Literal => {
                let literal = Literal::decode(buf)?;
                HeaderField::new(literal.name, literal.value)
            }
            _ => return Err(DecoderError::UnknownPrefix(buf.chunk()[0])),
        };
        mem_size += field.mem_size() as u64;
        // Cancel decoding if the header is considered too big
        if mem_size > max_size {
            return Err(DecoderError::HeaderTooLong(mem_size));
        }
        fields.push(field);
    }

    Ok(Decoded {
        fields,
        mem_size,
        dyn_ref: false,
    })
}

#[derive(PartialEq)]
enum Instruction {
    Insert(HeaderField),
    TableSizeUpdate(usize),
}

impl fmt::Debug for Instruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Instruction::Insert(h) => write!(f, "Instruction::Insert {{ {} }}", h),
            Instruction::TableSizeUpdate(n) => {
                write!(f, "Instruction::TableSizeUpdate {{ {} }}", n)
            }
        }
    }
}

impl From<prefix_int::Error> for DecoderError {
    fn from(e: prefix_int::Error) -> Self {
        match e {
            prefix_int::Error::UnexpectedEnd => DecoderError::UnexpectedEnd,
            e => DecoderError::InvalidInteger(e),
        }
    }
}

impl From<prefix_string::Error> for DecoderError {
    fn from(e: prefix_string::Error) -> Self {
        match e {
            prefix_string::Error::UnexpectedEnd => DecoderError::UnexpectedEnd,
            e => DecoderError::InvalidString(e),
        }
    }
}

impl From<vas::Error> for DecoderError {
    fn from(e: vas::Error) -> Self {
        DecoderError::InvalidIndex(e)
    }
}

impl From<StaticError> for DecoderError {
    fn from(e: StaticError) -> Self {
        match e {
            StaticError::Unknown(i) => DecoderError::InvalidStaticIndex(i),
        }
    }
}

impl From<DynamicTableError> for DecoderError {
    fn from(e: DynamicTableError) -> Self {
        DecoderError::DynamicTable(e)
    }
}

impl From<ParseError> for DecoderError {
    fn from(e: ParseError) -> Self {
        match e {
            ParseError::Integer(x) => DecoderError::InvalidInteger(x),
            ParseError::String(x) => DecoderError::InvalidString(x),
            ParseError::InvalidPrefix(p) => DecoderError::UnknownPrefix(p),
            ParseError::InvalidBase(b) => DecoderError::BadBaseIndex(b),
        }
    }
}

impl From<TryFromIntError> for DecoderError {
    fn from(error: TryFromIntError) -> Self {
        DecoderError::BufSize(error)
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;
    use crate::h3_qpack::encode_stateless;

    fn field(name: &[u8], value: &[u8]) -> HeaderField {
        HeaderField::new(name.to_vec(), value.to_vec())
    }

    fn decode_block(block: &[u8]) -> Decoded {
        let mut cur = block;
        decode_stateless(&mut cur, u64::MAX).unwrap()
    }

    fn prefix_only() -> BytesMut {
        let mut block = BytesMut::new();
        HeaderPrefix::new(0, 0, 0, 0).encode(&mut block);
        block
    }

    #[test]
    fn decode_stateless_empty_block() {
        let block = prefix_only();
        let decoded = decode_block(block.as_ref());
        assert!(decoded.fields.is_empty());
        assert_eq!(decoded.mem_size, 0);
        assert!(!decoded.dyn_ref);
    }

    #[test]
    fn stateless_roundtrip_static_name_ref_and_literal() {
        let fields = [
            field(b":method", b"GET"),
            // 名字命中静态表（content-type=44），但值不精确匹配任何静态条目。
            field(b"content-type", b"text/plain; charset=utf-8"),
            field(b"x-custom", b"hello-world"),
        ];
        let mut block = BytesMut::new();
        let encoded_size = encode_stateless(&mut block, fields.iter().cloned()).unwrap();
        let decoded = decode_block(block.as_ref());
        assert_eq!(decoded.fields.len(), 3);
        for (got, want) in decoded.fields.iter().zip(fields.iter()) {
            assert_eq!(got.name, want.name);
            assert_eq!(got.value, want.value);
        }
        assert_eq!(decoded.mem_size, encoded_size);
        assert!(!decoded.dyn_ref);
    }

    #[test]
    fn decode_stateless_static_indexed() {
        let mut block = prefix_only();
        Indexed::Static(25).encode(&mut block); // :status 200
        let decoded = decode_block(block.as_ref());
        assert_eq!(decoded.fields.len(), 1);
        assert_eq!(&decoded.fields[0].name[..], b":status");
        assert_eq!(&decoded.fields[0].value[..], b"200");
    }

    #[test]
    fn decode_stateless_literal_with_static_name_ref() {
        let mut block = prefix_only();
        LiteralWithNameRef::new_static(44, b"application/json")
            .encode(&mut block)
            .unwrap();
        let decoded = decode_block(block.as_ref());
        assert_eq!(decoded.fields.len(), 1);
        assert_eq!(&decoded.fields[0].name[..], b"content-type");
        assert_eq!(&decoded.fields[0].value[..], b"application/json");
    }

    #[test]
    fn decode_stateless_full_literal() {
        let mut block = prefix_only();
        Literal::new(b"x-foo".to_vec(), b"bar".to_vec())
            .encode(&mut block)
            .unwrap();
        let decoded = decode_block(block.as_ref());
        assert_eq!(&decoded.fields[0].name[..], b"x-foo");
        assert_eq!(&decoded.fields[0].value[..], b"bar");
    }

    #[test]
    fn decode_stateless_rejects_dynamic_indexed() {
        let mut block = prefix_only();
        Indexed::Dynamic(0).encode(&mut block);
        let mut cur = block.as_ref();
        assert!(matches!(
            decode_stateless(&mut cur, u64::MAX),
            Err(DecoderError::MissingRefs(0))
        ));
    }

    #[test]
    fn decode_stateless_rejects_dynamic_name_ref() {
        let mut block = prefix_only();
        LiteralWithNameRef::new_dynamic(0, b"v")
            .encode(&mut block)
            .unwrap();
        let mut cur = block.as_ref();
        assert!(matches!(
            decode_stateless(&mut cur, u64::MAX),
            Err(DecoderError::MissingRefs(0))
        ));
    }

    #[test]
    fn decode_stateless_rejects_postbase_indexed() {
        let mut block = prefix_only();
        IndexedWithPostBase(0).encode(&mut block);
        let mut cur = block.as_ref();
        assert!(matches!(
            decode_stateless(&mut cur, u64::MAX),
            Err(DecoderError::MissingRefs(0))
        ));
    }

    #[test]
    fn decode_stateless_rejects_postbase_name_ref() {
        let mut block = prefix_only();
        LiteralWithPostBaseNameRef::new(0, b"v")
            .encode(&mut block)
            .unwrap();
        let mut cur = block.as_ref();
        assert!(matches!(
            decode_stateless(&mut cur, u64::MAX),
            Err(DecoderError::MissingRefs(0))
        ));
    }

    #[test]
    fn decode_stateless_rejects_unknown_static_index() {
        let mut block = prefix_only();
        Indexed::Static(99).encode(&mut block); // 静态表仅 0..98
        let mut cur = block.as_ref();
        assert!(matches!(
            decode_stateless(&mut cur, u64::MAX),
            Err(DecoderError::InvalidStaticIndex(99))
        ));
    }

    #[test]
    fn decode_stateless_rejects_oversized_header() {
        let mut block = prefix_only();
        Literal::new(b"x-big".to_vec(), b"0123456789".to_vec())
            .encode(&mut block)
            .unwrap();
        let mut cur = block.as_ref();
        let err = decode_stateless(&mut cur, 1).unwrap_err();
        assert!(matches!(err, DecoderError::HeaderTooLong(_)));
    }

    #[test]
    fn ack_header_encodes_ack_instruction() {
        let mut buf = BytesMut::new();
        ack_header(0x1234, &mut buf);
        let mut cur = buf.as_ref();
        let ack = HeaderAck::decode(&mut cur).unwrap().unwrap();
        assert_eq!(ack.0, 0x1234);
    }

    #[test]
    fn stream_canceled_encodes_cancel_instruction() {
        let mut buf = BytesMut::new();
        stream_canceled(0xABCD, &mut buf);
        let mut cur = buf.as_ref();
        let cancel = StreamCancel::decode(&mut cur).unwrap().unwrap();
        assert_eq!(cancel.0, 0xABCD);
    }

    #[test]
    fn decoder_new_constructs_without_panic() {
        let _dec = Decoder::new(4096, 16);
    }

    fn enc_dec_pair() -> (crate::h3_qpack::Encoder, Decoder) {
        (
            crate::h3_qpack::Encoder::new(4096, 100),
            Decoder::new(4096, 100),
        )
    }

    #[test]
    fn encoder_decoder_dynamic_roundtrip_with_feedback_loop() {
        let (mut enc, mut dec) = enc_dec_pair();
        let fields = [
            HeaderField::new(":method".to_string(), "GET".to_string()),
            HeaderField::new("x-dyn-one".to_string(), "v1".to_string()),
            HeaderField::new("x-dyn-two".to_string(), "v2".to_string()),
        ];
        let mut block = Vec::new();
        let mut ebuf = Vec::new();
        let required = enc.encode(1, &mut block, &mut ebuf, fields.iter()).unwrap();
        assert!(required > 0, "自定义头应产生动态引用");
        assert!(!ebuf.is_empty(), "应写出编码器插入指令");

        // encoder 流尚未到达：解码必须阻塞在 MissingRefs，而不是静默解出空。
        let mut early = block.as_slice();
        assert!(matches!(
            dec.decode_header(&mut early),
            Err(DecoderError::MissingRefs(_))
        ));

        // 喂入 encoder 指令，Decoder 回 InsertCountIncrement，再把反馈喂回 Encoder。
        let mut feedback = Vec::new();
        dec.on_encoder_recv(&mut ebuf.as_slice(), &mut feedback)
            .unwrap();
        assert!(
            !feedback.is_empty(),
            "有新插入时必须回 InsertCountIncrement"
        );
        enc.on_decoder_recv(&mut feedback.as_slice()).unwrap();

        let mut block_cur = block.as_slice();
        let decoded = dec.decode_header(&mut block_cur).unwrap();
        assert!(decoded.dyn_ref);
        assert_eq!(decoded.fields.len(), fields.len());
        for (got, want) in decoded.fields.iter().zip(fields.iter()) {
            assert_eq!(got.name, want.name);
            assert_eq!(got.value, want.value);
        }
    }

    #[test]
    fn encoder_decoder_ack_releases_block_and_duplicate_ack_errors() {
        let (mut enc, mut dec) = enc_dec_pair();
        let fields = [HeaderField::new("x-ack".to_string(), "v".to_string())];
        let mut block = Vec::new();
        let mut ebuf = Vec::new();
        enc.encode(7, &mut block, &mut ebuf, fields.iter()).unwrap();

        let mut feedback = Vec::new();
        dec.on_encoder_recv(&mut ebuf.as_slice(), &mut feedback)
            .unwrap();
        enc.on_decoder_recv(&mut feedback.as_slice()).unwrap();
        dec.decode_header(&mut block.as_slice()).unwrap();

        // 首次 HeaderAck：untrack 成功，归还块引用。
        let mut ack = Vec::new();
        ack_header(7, &mut ack);
        enc.on_decoder_recv(&mut ack.as_slice()).unwrap();

        // 重复 ack 同一流：块已释放，untrack 报 UnknownStreamId，经 EncoderError 传播。
        let mut ack2 = Vec::new();
        ack_header(7, &mut ack2);
        assert!(enc.on_decoder_recv(&mut ack2.as_slice()).is_err());
    }

    #[test]
    fn encoder_decoder_stream_cancel_is_tolerant() {
        let (mut enc, _dec) = enc_dec_pair();
        let fields = [HeaderField::new("x-c".to_string(), "v".to_string())];
        let mut block = Vec::new();
        let mut ebuf = Vec::new();
        enc.encode(3, &mut block, &mut ebuf, fields.iter()).unwrap();

        // 对已编码的流取消：第一次 untrack 成功、第二次容错忽略，整体 Ok。
        let mut cancel = Vec::new();
        stream_canceled(3, &mut cancel);
        enc.on_decoder_recv(&mut cancel.as_slice()).unwrap();

        // 对从未登记的流取消也不报错（StreamCancel 按 RFC 容错处理）。
        let mut cancel2 = Vec::new();
        stream_canceled(99, &mut cancel2);
        enc.on_decoder_recv(&mut cancel2.as_slice()).unwrap();
    }

    #[test]
    fn decoder_on_encoder_recv_empty_input() {
        let mut dec = Decoder::new(4096, 100);
        let mut empty: &[u8] = &[];
        let mut out = Vec::new();
        let n = dec.on_encoder_recv(&mut empty, &mut out).unwrap();
        assert_eq!(n, 0);
        assert!(out.is_empty());
    }

    #[test]
    fn encoder_decoder_static_only_block_needs_no_encoder_stream() {
        let (mut enc, dec) = enc_dec_pair();
        let fields = [
            HeaderField::new(":method".to_string(), "GET".to_string()),
            HeaderField::new(":path".to_string(), "/".to_string()),
            HeaderField::new(":scheme".to_string(), "https".to_string()),
            HeaderField::new(":status".to_string(), "200".to_string()),
        ];
        let mut block = Vec::new();
        let mut ebuf = Vec::new();
        let required = enc.encode(2, &mut block, &mut ebuf, fields.iter()).unwrap();
        assert_eq!(required, 0, "纯静态头不产生动态引用");
        assert!(ebuf.is_empty(), "纯静态头不写编码器插入指令");

        let decoded = dec.decode_header(&mut block.as_slice()).unwrap();
        assert!(!decoded.dyn_ref);
        assert_eq!(decoded.fields.len(), 4);
        for (got, want) in decoded.fields.iter().zip(fields.iter()) {
            assert_eq!(got.name, want.name);
            assert_eq!(got.value, want.value);
        }
    }
}
