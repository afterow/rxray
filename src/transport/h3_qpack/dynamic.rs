use std::{
    borrow::Cow,
    collections::{btree_map::Entry as BTEntry, hash_map::Entry, BTreeMap, HashMap, VecDeque},
};

use super::{field::HeaderField, static_::StaticTable};
use crate::h3_qpack::vas::{self, VirtualAddressSpace};

/**
 * https://www.rfc-editor.org/rfc/rfc9204.html#maximum-dynamic-table-capacity
 */
const SETTINGS_MAX_TABLE_CAPACITY_MAX: usize = 1_073_741_823; // 2^30 -1
const SETTINGS_MAX_BLOCKED_STREAMS_MAX: usize = 65_535; // 2^16 - 1

#[derive(Debug, PartialEq)]
pub enum Error {
    BadRelativeIndex(usize),
    BadPostbaseIndex(usize),
    BadIndex(usize),
    MaxTableSizeReached,
    MaximumTableSizeTooLarge,
    MaxBlockedStreamsTooLarge,
    UnknownStreamId(u64),
    NoTrackingData,
    InvalidTrackingCount,
    /// 缩容时腾不出空间：要驱逐的条目还被未确认的块引用着。
    CannotEvict(usize),
}

pub struct DynamicTableDecoder<'a> {
    table: &'a DynamicTable,
    base: usize,
}

impl<'a> DynamicTableDecoder<'a> {
    pub(super) fn get_relative(&self, index: usize) -> Result<&HeaderField, Error> {
        let real_index = self.table.vas.relative_base(self.base, index)?;
        self.table
            .fields
            .get(real_index)
            .ok_or(Error::BadIndex(real_index))
    }

    pub(super) fn get_postbase(&self, index: usize) -> Result<&HeaderField, Error> {
        let real_index = self.table.vas.post_base(self.base, index)?;
        self.table
            .fields
            .get(real_index)
            .ok_or(Error::BadIndex(real_index))
    }
}

pub struct DynamicTableEncoder<'a> {
    table: &'a mut DynamicTable,
    base: usize,
    commited: bool,
    stream_id: u64,
    block_refs: HashMap<usize, usize>,
}

impl<'a> Drop for DynamicTableEncoder<'a> {
    fn drop(&mut self) {
        if !self.commited {
            // 没 commit 就析构：块没发出去，把 insert 时记下的引用计数还回去。
            // 这里的 `.ok()` 是唯一可做的处理——Drop 里不能返回错误，而这些计数
            // 只影响动态表能不能驱逐对应条目（多留等于少驱逐，不会误驱逐）。
            // `commit` 里那次 `clone` 也不能换成 `take`：commit 之后再 track_ref
            // 会落到一张新表里，原引用永远不被 cancel，条目就再也驱逐不掉了。
            self.table
                .track_cancel(self.block_refs.iter().map(|(x, y)| (*x, *y)))
                .ok();
        }
    }
}

impl<'a> DynamicTableEncoder<'a> {
    pub(super) fn max_size(&self) -> usize {
        self.table.max_size
    }

    pub(super) fn base(&self) -> usize {
        self.base
    }

    pub(super) fn total_inserted(&self) -> usize {
        self.table.total_inserted()
    }

    pub(super) fn commit(&mut self, largest_ref: usize) {
        self.table
            .track_block(self.stream_id, self.block_refs.clone());
        self.table.register_blocked(largest_ref);
        self.commited = true;
    }

    pub(super) fn find(&mut self, field: &HeaderField) -> DynamicLookupResult {
        self.lookup_result(self.table.field_map.get(field).cloned())
    }

    fn lookup_result(&mut self, absolute: Option<usize>) -> DynamicLookupResult {
        match absolute {
            Some(absolute) if absolute <= self.base => {
                self.track_ref(absolute);
                DynamicLookupResult::Relative {
                    index: self.base - absolute,
                    absolute,
                }
            }
            Some(absolute) if absolute > self.base => {
                self.track_ref(absolute);
                DynamicLookupResult::PostBase {
                    index: absolute - self.base - 1,
                    absolute,
                }
            }
            _ => DynamicLookupResult::NotFound,
        }
    }

    pub(super) fn insert(&mut self, field: &HeaderField) -> Result<DynamicInsertionResult, Error> {
        if self.table.blocked_count >= self.table.blocked_max {
            return Ok(DynamicInsertionResult::NotInserted(
                self.find_name(&field.name),
            ));
        }

        let index = match self.table.insert(field.clone()) {
            Ok(Some(index)) => index,
            Err(Error::MaxTableSizeReached) | Ok(None) => {
                return Ok(DynamicInsertionResult::NotInserted(
                    self.find_name(&field.name),
                ));
            }
            Err(e) => return Err(e),
        };
        self.track_ref(index);

        let field_index = match self.table.field_map.entry(field.clone()) {
            Entry::Occupied(mut e) => {
                let ref_index = e.insert(index);
                self.table
                    .name_map
                    .entry(field.name.clone())
                    .and_modify(|i| *i = index);

                Some((
                    ref_index,
                    DynamicInsertionResult::Duplicated {
                        relative: index - ref_index - 1,
                        postbase: index - self.base - 1,
                        absolute: index,
                    },
                ))
            }
            Entry::Vacant(e) => {
                e.insert(index);
                None
            }
        };

        if let Some((ref_index, result)) = field_index {
            self.track_ref(ref_index);
            return Ok(result);
        }

        if let Some(static_idx) = StaticTable::find_name(&field.name) {
            return Ok(DynamicInsertionResult::InsertedWithStaticNameRef {
                postbase: index - self.base - 1,
                index: static_idx,
                absolute: index,
            });
        }

        let result = match self.table.name_map.entry(field.name.clone()) {
            Entry::Occupied(mut e) => {
                let ref_index = e.insert(index);
                self.track_ref(ref_index);

                DynamicInsertionResult::InsertedWithNameRef {
                    postbase: index - self.base - 1,
                    relative: index - ref_index - 1,
                    absolute: index,
                }
            }
            Entry::Vacant(e) => {
                e.insert(index);
                DynamicInsertionResult::Inserted {
                    postbase: index - self.base - 1,
                    absolute: index,
                }
            }
        };
        Ok(result)
    }

    fn find_name(&mut self, name: &[u8]) -> DynamicLookupResult {
        if let Some(index) = StaticTable::find_name(name) {
            return DynamicLookupResult::Static(index);
        }

        self.lookup_result(self.table.name_map.get(name).cloned())
    }

    fn track_ref(&mut self, reference: usize) {
        self.block_refs
            .entry(reference)
            .and_modify(|c| *c += 1)
            .or_insert(1);
        self.table.track_ref(reference);
    }
}

#[derive(Debug, PartialEq)]
pub enum DynamicLookupResult {
    Static(usize),
    Relative { index: usize, absolute: usize },
    PostBase { index: usize, absolute: usize },
    NotFound,
}

#[derive(Debug, PartialEq)]
pub enum DynamicInsertionResult {
    Inserted {
        postbase: usize,
        absolute: usize,
    },
    Duplicated {
        relative: usize,
        postbase: usize,
        absolute: usize,
    },
    InsertedWithNameRef {
        postbase: usize,
        relative: usize,
        absolute: usize,
    },
    InsertedWithStaticNameRef {
        postbase: usize,
        index: usize,
        absolute: usize,
    },
    NotInserted(DynamicLookupResult),
}

#[derive(Default)]
pub struct DynamicTable {
    fields: VecDeque<HeaderField>,
    curr_size: usize,
    max_size: usize,
    vas: VirtualAddressSpace,
    field_map: HashMap<HeaderField, usize>,
    name_map: HashMap<Cow<'static, [u8]>, usize>,
    track_map: BTreeMap<usize, usize>,
    track_blocks: HashMap<u64, VecDeque<HashMap<usize, usize>>>,
    largest_known_received: usize,
    blocked_max: usize,
    blocked_count: usize,
    blocked_streams: BTreeMap<usize, usize>, // <required_ref, blocked_count>
}

impl DynamicTable {
    pub fn new() -> DynamicTable {
        DynamicTable::default()
    }

    pub fn decoder(&self, base: usize) -> DynamicTableDecoder<'_> {
        DynamicTableDecoder { table: self, base }
    }

    pub fn encoder(&mut self, stream_id: u64) -> DynamicTableEncoder<'_> {
        for (idx, field) in self.fields.iter().enumerate() {
            self.name_map
                .insert(field.name.clone(), self.vas.index(idx).unwrap());
            self.field_map
                .insert(field.clone(), self.vas.index(idx).unwrap());
        }

        DynamicTableEncoder {
            base: self.vas.largest_ref(),
            table: self,
            block_refs: HashMap::new(),
            commited: false,
            stream_id,
        }
    }

    pub fn set_max_blocked(&mut self, max: usize) -> Result<(), Error> {
        // 只改上限，不动已经登记的数据：`blocked_count` / `blocked_streams` 记的是
        // 「本端已经发出、还没被 ack 的阻塞块」，对端把 SETTINGS 调小发生在这些块之后，
        // 已经发出去的东西没法撤回，算作继续有效（RFC 9204 §2.1.2 只约束之后的行为）。
        if max >= SETTINGS_MAX_BLOCKED_STREAMS_MAX {
            return Err(Error::MaxBlockedStreamsTooLarge);
        }
        self.blocked_max = max;
        Ok(())
    }

    pub fn set_max_size(&mut self, size: usize) -> Result<(), Error> {
        if size > SETTINGS_MAX_TABLE_CAPACITY_MAX {
            return Err(Error::MaximumTableSizeTooLarge);
        }

        if size >= self.max_size {
            self.max_size = size;
            return Ok(());
        }

        let required = self.max_size - size;

        match self.can_free(required)? {
            Some(to_evict) => self.evict(to_evict)?,
            // 腾不出来就不接受这次缩容：表里留着超容的条目，后续按绝对索引查表
            // 会和已经按新容量驱逐过的对端错开（RFC 9204 §3.2.3 要求表大小始终
            // 不超过当前容量）。调用方看到错误应当放弃缩容、保留旧容量。
            None => return Err(Error::CannotEvict(size)),
        }

        self.max_size = size;
        Ok(())
    }

    pub(super) fn put(&mut self, field: HeaderField) -> Result<(), Error> {
        let index = match self.insert(field.clone())? {
            Some(index) => index,
            None => return Ok(()),
        };

        self.field_map
            .entry(field.clone())
            .and_modify(|e| *e = index)
            .or_insert(index);

        if StaticTable::find_name(&field.name).is_some() {
            return Ok(());
        }

        self.name_map
            .entry(field.name.clone())
            .and_modify(|e| *e = index)
            .or_insert(index);
        Ok(())
    }

    pub(super) fn get_relative(&self, index: usize) -> Result<&HeaderField, Error> {
        let real_index = self.vas.relative(index)?;
        self.fields
            .get(real_index)
            .ok_or(Error::BadIndex(real_index))
    }

    pub(super) fn total_inserted(&self) -> usize {
        self.vas.total_inserted()
    }

    pub(super) fn untrack_block(&mut self, stream_id: u64) -> Result<(), Error> {
        let mut entry = self.track_blocks.entry(stream_id);
        let block = match entry {
            Entry::Occupied(ref mut blocks) if blocks.get().len() > 1 => {
                blocks.get_mut().pop_front()
            }
            Entry::Occupied(blocks) => blocks.remove().pop_front(),
            Entry::Vacant { .. } => return Err(Error::UnknownStreamId(stream_id)),
        };

        if let Some(b) = block {
            self.track_cancel(b.iter().map(|(x, y)| (*x, *y)))?;
        }
        Ok(())
    }

    fn insert(&mut self, field: HeaderField) -> Result<Option<usize>, Error> {
        if self.max_size == 0 {
            return Ok(None);
        }

        match self.can_free(field.mem_size())? {
            None => return Ok(None),
            Some(to_evict) => {
                self.evict(to_evict)?;
            }
        }

        self.curr_size += field.mem_size();
        self.fields.push_back(field);
        let absolute = self.vas.add();

        Ok(Some(absolute))
    }

    fn evict(&mut self, to_evict: usize) -> Result<(), Error> {
        for _ in 0..to_evict {
            // `to_evict` 只来自 `can_free` 数出来的可驱逐条数，不会超过当前表长；
            // 真取空了说明 `fields` 与 `vas.delta` 已经不一致，比驱逐失败更严重，
            // 所以这里沿用容量错误而不是新造一个「内部状态坏了」的变体。
            let field = self
                .fields
                .pop_front()
                .ok_or(Error::MaxTableSizeReached)?;
            self.curr_size -= field.mem_size();

            self.vas.drop();

            if let Entry::Occupied(e) = self.name_map.entry(field.name.clone()) {
                if self.vas.evicted(*e.get()) {
                    e.remove();
                }
            }

            if let Entry::Occupied(e) = self.field_map.entry(field) {
                if self.vas.evicted(*e.get()) {
                    e.remove();
                }
            }
        }
        Ok(())
    }

    fn can_free(&mut self, required: usize) -> Result<Option<usize>, Error> {
        if required > self.max_size {
            return Err(Error::MaxTableSizeReached);
        }

        if self.max_size - self.curr_size >= required {
            return Ok(Some(0));
        }
        let lower_bound = self.max_size - required;

        let mut hypothetic_mem_size = self.curr_size;
        let mut evictable = 0;

        for (idx, to_evict) in self.fields.iter().enumerate() {
            if hypothetic_mem_size <= lower_bound {
                break;
            }

            // `fields` 与 `vas` 同步增删（`insert` 里 push+add、`evict` 里 pop+drop），
            // 所以 `fields.len() == vas.delta`，`idx` 必定落在可见窗口内。
            if self.is_tracked(self.vas.index(idx).expect("fields 与 vas.delta 恒等")) {
                break;
            }

            evictable += 1;
            hypothetic_mem_size -= to_evict.mem_size();
        }

        if required <= self.max_size - hypothetic_mem_size {
            Ok(Some(evictable))
        } else {
            Ok(None)
        }
    }

    fn track_ref(&mut self, reference: usize) {
        self.track_map
            .entry(reference)
            .and_modify(|c| *c += 1)
            .or_insert(1);
    }

    fn is_tracked(&self, reference: usize) -> bool {
        matches!(self.track_map.get(&reference), Some(count) if *count > 0)
    }

    fn track_block(&mut self, stream_id: u64, refs: HashMap<usize, usize>) {
        match self.track_blocks.entry(stream_id) {
            Entry::Occupied(mut e) => {
                e.get_mut().push_back(refs);
            }
            Entry::Vacant(e) => {
                let mut blocks = VecDeque::with_capacity(2);
                blocks.push_back(refs);
                e.insert(blocks);
            }
        }
    }

    fn track_cancel<T>(&mut self, refs: T) -> Result<(), Error>
    where
        T: IntoIterator<Item = (usize, usize)>,
    {
        for (reference, count) in refs {
            match self.track_map.entry(reference) {
                BTEntry::Occupied(mut e) => {
                    use std::cmp::Ordering;
                    match e.get().cmp(&count) {
                        Ordering::Less => {
                            return Err(Error::InvalidTrackingCount);
                        }
                        Ordering::Equal => {
                            // 计数正好还清就删条目。留个 0 也行（`is_tracked` 判 `> 0`），
                            // 但删掉能让 `track_map` 随表收缩，查询也少一次比较。
                            e.remove();
                        }
                        _ => *e.get_mut() -= count,
                    }
                }
                BTEntry::Vacant(_) => return Err(Error::InvalidTrackingCount),
            }
        }
        Ok(())
    }

    fn register_blocked(&mut self, largest: usize) {
        if largest <= self.largest_known_received {
            return;
        }

        self.blocked_count += 1;

        match self.blocked_streams.entry(largest) {
            BTEntry::Occupied(mut e) => {
                let entry = e.get_mut();
                *entry += 1;
            }
            BTEntry::Vacant(e) => {
                e.insert(1);
            }
        }
    }

    pub fn update_largest_received(&mut self, increment: usize) {
        self.largest_known_received += increment;

        if self.blocked_count == 0 {
            return;
        }

        let blocked = self
            .blocked_streams
            .split_off(&(self.largest_known_received + 1));
        let acked = std::mem::replace(&mut self.blocked_streams, blocked);

        if !acked.is_empty() {
            let total_acked = acked.iter().fold(0usize, |t, (_, v)| t + v);
            self.blocked_count -= total_acked;
        }
    }

    pub(super) fn max_mem_size(&self) -> usize {
        self.max_size
    }
}

impl From<vas::Error> for Error {
    fn from(e: vas::Error) -> Self {
        match e {
            vas::Error::RelativeIndex(e) => Error::BadRelativeIndex(e),
            vas::Error::PostbaseIndex(e) => Error::BadPostbaseIndex(e),
            vas::Error::Index(e) => Error::BadIndex(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, value: &str) -> HeaderField {
        HeaderField::new(name.as_bytes().to_vec(), value.as_bytes().to_vec())
    }

    fn table(max_size: usize) -> DynamicTable {
        let mut t = DynamicTable::new();
        t.set_max_size(max_size).unwrap();
        // `blocked_max` 默认 0，编码器会直接拒绝插入（`blocked_count >= blocked_max`），
        // 所以走编码器的测试都得先放开这个上限。
        t.set_max_blocked(100).unwrap();
        t
    }

    #[test]
    fn new_table_is_empty_and_stores_nothing() {
        // 默认 max_size = 0：`put` 不报错但也不占空间（RFC 9204 §3.2.2 允许容量为 0）。
        let mut t = DynamicTable::new();
        t.put(field("x-a", "1")).unwrap();
        assert_eq!(t.fields.len(), 0);
        assert_eq!(t.vas.total_inserted(), 0);
        assert_eq!(t.vas.largest_ref(), 0);
        assert_eq!(t.curr_size, 0);
    }

    #[test]
    fn relative_index_counts_back_from_largest() {
        let mut t = table(4096);
        let a = field("x-a", "1");
        let b = field("x-b", "2");
        t.put(a.clone()).unwrap();
        t.put(b.clone()).unwrap();

        let d = t.decoder(t.vas.largest_ref());
        assert_eq!(d.get_relative(0).unwrap(), &b);
        assert_eq!(d.get_relative(1).unwrap(), &a);
        assert!(matches!(d.get_relative(2), Err(Error::BadRelativeIndex(2))));
    }

    #[test]
    fn post_base_index_points_after_base() {
        let mut t = table(4096);
        let a = field("x-a", "1");
        let b = field("x-b", "2");
        t.put(a.clone()).unwrap();
        t.put(b.clone()).unwrap();

        // base = 1 时，absolute 1 是「相对 0」，absolute 2 是「后基 0」。
        let d = t.decoder(1);
        assert_eq!(d.get_relative(0).unwrap(), &a);
        assert_eq!(d.get_postbase(0).unwrap(), &b);
        assert!(matches!(d.get_postbase(1), Err(Error::BadPostbaseIndex(1))));
    }

    #[test]
    fn oldest_field_is_evicted_when_full() {
        // 每个字段 mem_size = 1 + 1 + 32 = 34，两格正好 68。
        let mut t = table(68);
        t.put(field("a", "1")).unwrap();
        t.put(field("b", "2")).unwrap();
        t.put(field("c", "3")).unwrap();

        assert_eq!(t.fields.len(), 2);
        assert_eq!(t.vas.total_inserted(), 3);
        assert_eq!(t.curr_size, 68);

        let d = t.decoder(t.vas.largest_ref());
        assert_eq!(d.get_relative(0).unwrap().name.as_ref(), b"c");
        assert_eq!(d.get_relative(1).unwrap().name.as_ref(), b"b");
        assert!(d.get_relative(2).is_err());
    }

    #[test]
    fn shrinking_max_size_evicts_down_to_new_capacity() {
        let mut t = table(4096);
        for name in ["a", "b", "c", "d", "e"] {
            t.put(field(name, "1")).unwrap();
        }
        assert_eq!(t.fields.len(), 5);

        t.set_max_size(68).unwrap();
        assert_eq!(t.fields.len(), 2);
        assert_eq!(t.curr_size, 68);
        assert_eq!(t.vas.total_inserted(), 5);
        assert_eq!(t.max_size, 68);

        // 放大不会再找回旧字段。
        t.set_max_size(4096).unwrap();
        assert_eq!(t.fields.len(), 2);
    }

    #[test]
    fn untracking_unknown_block_is_an_error() {
        let mut t = table(4096);
        assert_eq!(t.untrack_block(7), Err(Error::UnknownStreamId(7)));
    }

    #[test]
    fn commit_registers_blocked_and_ack_releases_it() {
        let mut t = table(4096);
        t.set_max_blocked(10).unwrap();

        let absolute = {
            let mut e = t.encoder(4);
            let r = e.insert(&field("x-y", "2")).unwrap();
            let absolute = match r {
                DynamicInsertionResult::Inserted { absolute, .. } => absolute,
                other => panic!("期望首次插入，实际 {other:?}"),
            };
            e.commit(absolute);
            absolute
        };

        // 块的最大引用还没被 ack，登记成一条阻塞流。
        assert_eq!(t.blocked_count, 1);
        assert_eq!(t.blocked_streams.get(&absolute), Some(&1));

        t.update_largest_received(absolute);
        assert_eq!(t.blocked_count, 0);
        assert!(t.blocked_streams.is_empty());
    }

    #[test]
    fn uncommitted_encoder_returns_references_on_drop() {
        let mut t = table(4096);
        {
            let mut e = t.encoder(2);
            e.insert(&field("x-y", "2")).unwrap();
            assert_eq!(e.base, 0);
            // 不 commit 直接析构：引用计数要还回去，条目才能被驱逐。
        }
        assert!(t.track_map.is_empty(), "drop 后不该留引用计数");

        // 还回去之后，缩容能把这条驱逐掉。
        t.set_max_size(0).unwrap();
        assert_eq!(t.fields.len(), 0);
    }

    #[test]
    fn tracked_field_blocks_eviction() {
        // 一条字段被未 commit 的块引用着，缩容就腾不出空间：必须报错而不是静默超容。
        let mut t = table(4096);
        t.put(field("a", "1")).unwrap();

        let mut e = t.encoder(1);
        // 引用表中已有的第一条（absolute 1）。编码器活着时 `t` 被独占借用，
        // 缩容只能从 `e.table` 这一侧做，等价于另一个任务调 `set_max_size`。
        e.track_ref(1);
        assert!(matches!(
            e.table.set_max_size(0),
            Err(Error::CannotEvict(0))
        ));
        // 缩容失败时旧容量必须留着，不能出现「容量 0、表里还有东西」。
        assert_eq!(e.table.max_size, 4096);
        assert_eq!(e.table.fields.len(), 1);
        drop(e);
    }

    #[test]
    fn largest_ref_is_latest_absolute_after_eviction() {
        // 驱逐过之后 `largest_ref` 仍要指向最新一条，而不是「现存条数」。
        let mut t = table(68);
        for name in ["a", "b", "c"] {
            t.put(field(name, "1")).unwrap();
        }
        assert_eq!(t.vas.total_inserted(), 3);
        assert_eq!(t.vas.largest_ref(), 3);

        let d = t.decoder(t.vas.largest_ref());
        assert_eq!(d.get_relative(0).unwrap().name.as_ref(), b"c");
        assert_eq!(d.get_relative(1).unwrap().name.as_ref(), b"b");
    }

    #[test]
    fn encoder_base_matches_decoder_after_eviction() {
        // 表里驱逐过一条之后再编码一个新块：encoder 写入的 post-base 索引
        // 必须能被拿着同一个 base 的 decoder 解回同一条字段。
        let mut t = table(68);
        for name in ["a", "b", "c"] {
            t.put(field(name, "1")).unwrap();
        }

        let base = t.vas.largest_ref();
        let inserted = {
            let mut e = t.encoder(8);
            assert_eq!(e.base, base);
            match e.insert(&field("d", "4")).unwrap() {
                DynamicInsertionResult::Inserted { postbase, absolute } => {
                    // base 是 c 的绝对索引，紧跟其后的 d 应该是 post-base 0。
                    assert_eq!(postbase, 0);
                    absolute
                }
                other => panic!("期望首次插入，实际 {other:?}"),
            }
        };

        let d = t.decoder(base);
        let decoded = d.get_postbase(0).unwrap();
        assert_eq!(decoded.name.as_ref(), b"d");
        assert_eq!(inserted, 4);
    }

    #[test]
    fn over_releasing_tracking_count_is_an_error() {
        let mut t = table(4096);
        t.track_ref(3);
        assert_eq!(t.track_cancel([(3, 2)]), Err(Error::InvalidTrackingCount));
        assert_eq!(t.track_cancel([(4, 1)]), Err(Error::InvalidTrackingCount));
        assert_eq!(t.track_cancel([(3, 1)]), Ok(()));
        assert!(t.track_map.is_empty());
    }
}
