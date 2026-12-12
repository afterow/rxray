use std::{cmp, io::Cursor};

use bytes::{Buf, BufMut};

use super::{
    block::{
        HeaderPrefix, Indexed, IndexedWithPostBase, Literal, LiteralWithNameRef,
        LiteralWithPostBaseNameRef,
    },
    dynamic::{
        DynamicInsertionResult, DynamicLookupResult, DynamicTable, DynamicTableEncoder,
        Error as DynamicTableError,
    },
    parse_error::ParseError,
    prefix_int::Error as IntError,
    prefix_string::Error as StringError,
    static_::StaticTable,
    stream::{
        DecoderInstruction, Duplicate, DynamicTableSizeUpdate, HeaderAck, InsertCountIncrement,
        InsertWithNameRef, InsertWithoutNameRef, StreamCancel,
    },
    HeaderField,
};

#[derive(Debug, PartialEq)]
pub enum EncoderError {
    Insertion(DynamicTableError),
    InvalidString(StringError),
    InvalidInteger(IntError),
    UnknownDecoderInstruction(u8),
}

impl std::error::Error for EncoderError {}

impl std::fmt::Display for EncoderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncoderError::Insertion(e) => write!(f, "dynamic table insertion: {:?}", e),
            EncoderError::InvalidString(e) => write!(f, "could not parse string: {}", e),
            EncoderError::InvalidInteger(e) => write!(f, "could not parse integer: {}", e),
            EncoderError::UnknownDecoderInstruction(e) => {
                write!(f, "got unkown decoder instruction: {}", e)
            }
        }
    }
}

pub struct Encoder {
    table: DynamicTable,
}

impl Encoder {
    /// 新建一个带动态表容量的编码器。
    ///
    /// `max_table_capacity` 对应对端 SETTINGS 的 `MAX_TABLE_CAPACITY`，
    /// `max_blocked_streams` 对应 `QPACK_BLOCKED_STREAMS`——注意后者必须非零，
    /// 否则 `insert` 会因 `blocked_count >= blocked_max` 永远返回 `NotInserted`。
    pub fn new(max_table_capacity: usize, max_blocked_streams: usize) -> Encoder {
        let mut table = DynamicTable::new();
        let _ = table.set_max_size(max_table_capacity);
        let _ = table.set_max_blocked(max_blocked_streams);
        Encoder { table }
    }

    /// 当前动态表已插入的表项总数（调试/单测用）。
    pub fn total_inserted(&self) -> usize {
        self.table.total_inserted()
    }

    pub fn encode<W, T, H>(
        &mut self,
        stream_id: u64,
        block: &mut W,
        encoder_buf: &mut W,
        fields: T,
    ) -> Result<usize, EncoderError>
    where
        W: BufMut,
        T: IntoIterator<Item = H>,
        H: AsRef<HeaderField>,
    {
        let mut required_ref = 0;
        let mut block_buf = Vec::new();
        let mut encoder = self.table.encoder(stream_id);

        for field in fields {
            if let Some(reference) =
                Self::encode_field(&mut encoder, &mut block_buf, encoder_buf, field.as_ref())?
            {
                required_ref = cmp::max(required_ref, reference);
            }
        }

        HeaderPrefix::new(
            required_ref,
            encoder.base(),
            encoder.total_inserted(),
            encoder.max_size(),
        )
        .encode(block);
        block.put(block_buf.as_slice());

        encoder.commit(required_ref);

        Ok(required_ref)
    }

    pub fn on_decoder_recv<R: Buf>(&mut self, read: &mut R) -> Result<(), EncoderError> {
        while let Some(instruction) = Action::parse(read)? {
            match instruction {
                Action::Untrack(stream_id) => self.table.untrack_block(stream_id)?,
                Action::StreamCancel(stream_id) => {
                    // 对同一个块做两次 untrack：该流除头部之外可能还有
                    // trailer。失败可以忽略，因为块可能在此之前已被 ack 或
                    // 被取消。
                    if self.table.untrack_block(stream_id).is_ok() {
                        let _ = self.table.untrack_block(stream_id);
                    }
                }
                Action::ReceivedRefIncrement(increment) => {
                    self.table.update_largest_received(increment)
                }
            }
        }
        Ok(())
    }

    fn encode_field<W: BufMut>(
        table: &mut DynamicTableEncoder,
        block: &mut Vec<u8>,
        encoder: &mut W,
        field: &HeaderField,
    ) -> Result<Option<usize>, EncoderError> {
        if let Some(index) = StaticTable::find(field) {
            Indexed::Static(index).encode(block);
            return Ok(None);
        }

        if let DynamicLookupResult::Relative { index, absolute } = table.find(field) {
            Indexed::Dynamic(index).encode(block);
            return Ok(Some(absolute));
        }

        let reference = match table.insert(field)? {
            DynamicInsertionResult::Duplicated {
                relative,
                postbase,
                absolute,
            } => {
                Duplicate(relative).encode(encoder);
                IndexedWithPostBase(postbase).encode(block);
                Some(absolute)
            }
            DynamicInsertionResult::Inserted { postbase, absolute } => {
                InsertWithoutNameRef::new(field.name.clone(), field.value.clone())
                    .encode(encoder)?;
                IndexedWithPostBase(postbase).encode(block);
                Some(absolute)
            }
            DynamicInsertionResult::InsertedWithStaticNameRef {
                postbase,
                index,
                absolute,
            } => {
                InsertWithNameRef::new_static(index, field.value.clone()).encode(encoder)?;
                IndexedWithPostBase(postbase).encode(block);
                Some(absolute)
            }
            DynamicInsertionResult::InsertedWithNameRef {
                postbase,
                relative,
                absolute,
            } => {
                InsertWithNameRef::new_dynamic(relative, field.value.clone()).encode(encoder)?;
                IndexedWithPostBase(postbase).encode(block);
                Some(absolute)
            }
            DynamicInsertionResult::NotInserted(lookup_result) => match lookup_result {
                DynamicLookupResult::Static(index) => {
                    LiteralWithNameRef::new_static(index, field.value.clone()).encode(block)?;
                    None
                }
                DynamicLookupResult::Relative { index, absolute } => {
                    LiteralWithNameRef::new_dynamic(index, field.value.clone()).encode(block)?;
                    Some(absolute)
                }
                DynamicLookupResult::PostBase { index, absolute } => {
                    LiteralWithPostBaseNameRef::new(index, field.value.clone()).encode(block)?;
                    Some(absolute)
                }
                DynamicLookupResult::NotFound => {
                    Literal::new(field.name.clone(), field.value.clone()).encode(block)?;
                    None
                }
            },
        };
        Ok(reference)
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            table: DynamicTable::new(),
        }
    }
}

pub fn encode_stateless<W, T, H>(block: &mut W, fields: T) -> Result<u64, EncoderError>
where
    W: BufMut,
    T: IntoIterator<Item = H>,
    H: AsRef<HeaderField>,
{
    let mut size = 0;

    HeaderPrefix::new(0, 0, 0, 0).encode(block);
    for field in fields {
        let field = field.as_ref();

        if let Some(index) = StaticTable::find(field) {
            Indexed::Static(index).encode(block);
        } else if let Some(index) = StaticTable::find_name(&field.name) {
            LiteralWithNameRef::new_static(index, field.value.clone()).encode(block)?;
        } else {
            Literal::new(field.name.clone(), field.value.clone()).encode(block)?;
        }

        size += field.mem_size() as u64;
    }
    Ok(size)
}

// 依据解码器发来的指令，对编码器表执行的动作。
#[derive(Debug, PartialEq)]
enum Action {
    ReceivedRefIncrement(usize),
    Untrack(u64),
    StreamCancel(u64),
}

impl Action {
    fn parse<R: Buf>(read: &mut R) -> Result<Option<Action>, EncoderError> {
        if read.remaining() < 1 {
            return Ok(None);
        }

        let mut buf = Cursor::new(read.chunk());
        let first = buf.chunk()[0];
        let instruction = match DecoderInstruction::decode(first) {
            DecoderInstruction::Unknown => {
                return Err(EncoderError::UnknownDecoderInstruction(first))
            }
            DecoderInstruction::InsertCountIncrement => InsertCountIncrement::decode(&mut buf)?
                .map(|x| Action::ReceivedRefIncrement(x.0 as usize)),
            DecoderInstruction::HeaderAck => {
                HeaderAck::decode(&mut buf)?.map(|x| Action::Untrack(x.0))
            }
            DecoderInstruction::StreamCancel => {
                StreamCancel::decode(&mut buf)?.map(|x| Action::StreamCancel(x.0))
            }
        };

        if instruction.is_some() {
            let pos = buf.position();
            read.advance(pos as usize);
        }

        Ok(instruction)
    }
}

pub fn set_dynamic_table_size<W: BufMut>(
    table: &mut DynamicTable,
    encoder: &mut W,
    size: usize,
) -> Result<(), EncoderError> {
    table.set_max_size(size)?;
    DynamicTableSizeUpdate(size).encode(encoder);
    Ok(())
}

impl From<DynamicTableError> for EncoderError {
    fn from(e: DynamicTableError) -> Self {
        EncoderError::Insertion(e)
    }
}

impl From<StringError> for EncoderError {
    fn from(e: StringError) -> Self {
        EncoderError::InvalidString(e)
    }
}

impl From<ParseError> for EncoderError {
    fn from(e: ParseError) -> Self {
        match e {
            ParseError::Integer(x) => EncoderError::InvalidInteger(x),
            ParseError::String(x) => EncoderError::InvalidString(x),
            ParseError::InvalidPrefix(x) => EncoderError::UnknownDecoderInstruction(x),
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;

    fn field(name: &[u8], value: &[u8]) -> HeaderField {
        HeaderField::new(name.to_vec(), value.to_vec())
    }

    #[test]
    fn encode_stateless_empty_block_only_writes_prefix() {
        let mut block = BytesMut::new();
        let size = encode_stateless(&mut block, std::iter::empty::<HeaderField>()).unwrap();
        assert_eq!(size, 0);
        // 至少写出 HeaderPrefix 的两个整数（Required Insert Count、Delta Base）。
        assert!(!block.is_empty());
    }

    #[test]
    fn encode_stateless_static_hit_reports_mem_size() {
        let f = field(b":method", b"GET");
        let expected = f.mem_size();
        let mut block = BytesMut::new();
        let size = encode_stateless(&mut block, [f]).unwrap();
        assert_eq!(size as usize, expected);
    }

    #[test]
    fn encode_stateless_sums_mem_size_across_fields() {
        let fields = [
            field(b":method", b"GET"),
            field(b"x-custom", b"hello"),
            field(b"content-type", b"application/json"),
        ];
        let expected: usize = fields.iter().map(|f| f.mem_size()).sum();
        let mut block = BytesMut::new();
        let size = encode_stateless(&mut block, fields.iter().cloned()).unwrap();
        assert_eq!(size as usize, expected);
    }

    #[test]
    fn encoder_new_starts_with_empty_table() {
        let enc = Encoder::new(4096, 16);
        assert_eq!(enc.total_inserted(), 0);
    }

    #[test]
    fn set_dynamic_table_size_writes_update_instruction() {
        let mut table = DynamicTable::new();
        let mut buf = BytesMut::new();
        set_dynamic_table_size(&mut table, &mut buf, 4096).unwrap();
        let mut cur = buf.as_ref();
        let update = DynamicTableSizeUpdate::decode(&mut cur)
            .unwrap()
            .expect("应解码出一条表容量更新指令");
        assert_eq!(update.0, 4096);
    }

    #[test]
    fn action_parse_empty_buffer_returns_none() {
        let mut empty: &[u8] = &[];
        assert!(Action::parse(&mut empty).unwrap().is_none());
    }

    #[test]
    fn action_parse_decodes_three_instruction_kinds() {
        let mut buf = BytesMut::new();
        InsertCountIncrement(42).encode(&mut buf);
        let mut cur = buf.as_ref();
        match Action::parse(&mut cur).unwrap() {
            Some(Action::ReceivedRefIncrement(n)) => assert_eq!(n, 42),
            _ => panic!("期望 ReceivedRefIncrement"),
        }
        assert_eq!(cur.remaining(), 0);

        let mut buf = BytesMut::new();
        HeaderAck(12345).encode(&mut buf);
        let mut cur = buf.as_ref();
        match Action::parse(&mut cur).unwrap() {
            Some(Action::Untrack(id)) => assert_eq!(id, 12345),
            _ => panic!("期望 Untrack"),
        }
        assert_eq!(cur.remaining(), 0);

        let mut buf = BytesMut::new();
        StreamCancel(99).encode(&mut buf);
        let mut cur = buf.as_ref();
        match Action::parse(&mut cur).unwrap() {
            Some(Action::StreamCancel(id)) => assert_eq!(id, 99),
            _ => panic!("期望 StreamCancel"),
        }
        assert_eq!(cur.remaining(), 0);
    }

    #[test]
    fn action_parse_consumes_one_instruction_per_call() {
        let mut buf = BytesMut::new();
        InsertCountIncrement(1).encode(&mut buf);
        HeaderAck(7).encode(&mut buf);
        let mut cur = buf.as_ref();
        let first = Action::parse(&mut cur).unwrap().expect("第一条指令");
        assert!(matches!(first, Action::ReceivedRefIncrement(1)));
        let second = Action::parse(&mut cur).unwrap().expect("第二条指令");
        assert!(matches!(second, Action::Untrack(7)));
        assert!(Action::parse(&mut cur).unwrap().is_none());
    }

    #[test]
    fn action_parse_truncated_instruction_returns_none_without_advance() {
        let mut buf = BytesMut::new();
        HeaderAck(12345).encode(&mut buf);
        let full_len = buf.len();
        buf.truncate(full_len - 1);
        let mut cur = buf.as_ref();
        assert!(Action::parse(&mut cur).unwrap().is_none());
        assert_eq!(cur.remaining(), buf.len(), "不完整指令不应推进读指针");
    }

    #[test]
    fn encoder_on_decoder_recv_accepts_count_increment() {
        let mut enc = Encoder::new(4096, 16);
        let mut buf = BytesMut::new();
        InsertCountIncrement(3).encode(&mut buf);
        let mut cur = buf.as_ref();
        enc.on_decoder_recv(&mut cur).unwrap();
        assert_eq!(cur.remaining(), 0);
    }
}
