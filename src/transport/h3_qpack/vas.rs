/**
 * https://www.rfc-editor.org/rfc/rfc9204.html#name-absolute-indexing
 * https://www.rfc-editor.org/rfc/rfc9204.html#name-relative-indexing
 * https://www.rfc-editor.org/rfc/rfc9204.html#name-post-base-indexing
 */
/*
 *  # Virtually infinite address space mapper.
 *
 *  It can be described as an infinitive growable list, with a visibility
 *  window that can only move in the direction of insertion.
 *
 *  Origin          Visible window
 *  /\         /===========^===========\
 *  ++++-------+ - + - + - + - + - + - +
 *  ||||       |   |   |   |   |   |   |  ==> Grow direction
 *  ++++-------+ - + - + - + - + - + - +
 *  \================v==================/
 *           Full Virtual Space
 *
 *
 *  QPACK indexing is 1-based for absolute index, and 0-based for relative's.
 *  Container (ex: list) indexing is 0-based.
 *
 *
 *  # Basics
 *
 *  inserted: number of insertion
 *  dropped : number of drop
 *  delta   : count of available elements
 *
 *  abs: absolute index
 *  rel: relative index
 *  pos: real index in memory container
 *  pst: post-base relative index (only with base index)
 *
 *    first      oldest              latest
 *    element    insertion           insertion
 *    (not       available           available
 *    available) |                   |
 *    |          |                   |
 *    v          v                   v
 *  + - +------+ - + - + - + - + - + - +  inserted: 21
 *  | a |      | p | q | r | s | t | u |  dropped: 15
 *  + - +------+ - + - + - + - + - + - +  delta: 21 - 15: 6
 *    ^          ^                   ^
 *    |          |                   |
 * abs:-      abs:16              abs:21
 * rel:-      rel:5               rel:0
 * pos:-      pos:0               pos:6
 *
 *
 * # Base index
 * A base index can arbitrary shift the relative index.
 * The base index itself is an absolute index.
 *
 *                       base index: 17
 *                       |
 *                       v
 *  + - +------+ - + - + - + - + - + - +  inserted: 21
 *  | a |      | p | q | r | s | t | u |  dropped: 15
 *  + - +------+ - + - + - + - + - + - +  delta: 21 - 15: 6
 *    ^          ^       ^           ^
 *    |          |       |           |
 * abs:-      abs:16  abs:18      abs:21
 * rel:-      rel:2   rel:0       rel:-
 * pst:-      pst:-   pst:-       pst:2
 * pos:-      pos:0   pos:2       pos:6
 */
pub type RelativeIndex = usize;
pub type AbsoluteIndex = usize;

#[derive(Debug, PartialEq)]
pub enum Error {
    RelativeIndex(usize),
    PostbaseIndex(usize),
    Index(usize),
}

#[derive(Debug, Default)]
pub struct VirtualAddressSpace {
    inserted: usize,
    dropped: usize,
    delta: usize,
}

impl VirtualAddressSpace {
    pub fn add(&mut self) -> AbsoluteIndex {
        self.inserted += 1;
        self.delta += 1;
        self.inserted
    }

    pub fn drop(&mut self) {
        self.dropped += 1;
        self.delta -= 1;
    }

    pub fn relative(&self, index: RelativeIndex) -> Result<usize, Error> {
        if self.inserted < index || self.delta == 0 || self.inserted - index <= self.dropped {
            Err(Error::RelativeIndex(index))
        } else {
            Ok(self.inserted - self.dropped - index - 1)
        }
    }

    pub fn evicted(&self, index: AbsoluteIndex) -> bool {
        index != 0 && index <= self.dropped
    }

    pub fn relative_base(&self, base: usize, index: RelativeIndex) -> Result<usize, Error> {
        if self.delta == 0 || index > base || base - index <= self.dropped {
            Err(Error::RelativeIndex(index))
        } else {
            Ok(base - self.dropped - index - 1)
        }
    }

    pub fn post_base(&self, base: usize, index: RelativeIndex) -> Result<usize, Error> {
        if self.delta == 0 || base + index >= self.inserted || base + index < self.dropped {
            Err(Error::PostbaseIndex(index))
        } else {
            Ok(base + index - self.dropped)
        }
    }

    pub fn index(&self, index: usize) -> Result<usize, Error> {
        if index >= self.delta {
            Err(Error::Index(index))
        } else {
            Ok(index + self.dropped + 1)
        }
    }

    /// 现存最新一条的绝对索引（1 起算；空表为 0）。
    ///
    /// 不能用 `inserted - dropped`：那算出来的是「现存条数」，在发生过驱逐之后
    /// 会比最新一条的绝对索引小、指向前一条，encoder 拿它当 base 就会把最后一条
    /// 当成 post-base 0 —— 换算自洽但 base 语义已经不是「最后确认的位置」。
    pub fn largest_ref(&self) -> usize {
        self.inserted
    }

    pub fn total_inserted(&self) -> usize {
        self.inserted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 按 RFC 9204 示例构造：inserted=21、dropped=15、现存 6 条（abs 16..=21）。
    fn sample() -> VirtualAddressSpace {
        let mut vas = VirtualAddressSpace::default();
        for _ in 0..21 {
            vas.add();
        }
        for _ in 0..15 {
            vas.drop();
        }
        vas
    }

    #[test]
    fn add_tracks_inserted_and_returns_absolute_index() {
        let mut vas = VirtualAddressSpace::default();
        assert_eq!(vas.add(), 1);
        assert_eq!(vas.add(), 2);
        assert_eq!(vas.total_inserted(), 2);
        assert_eq!(vas.largest_ref(), 2);
    }

    #[test]
    fn drop_decrements_visible_window() {
        let mut vas = VirtualAddressSpace::default();
        for _ in 0..5 {
            vas.add();
        }
        vas.drop();
        vas.drop();
        assert_eq!(vas.total_inserted(), 5);
        // 现存 3 条：index(0) 映射到最旧现存 abs=3（dropped=2 → 0+2+1）。
        assert_eq!(vas.index(0).unwrap(), 3);
    }

    #[test]
    fn relative_index_maps_to_container_position() {
        // inserted=21/dropped=15：rel 0 → 最新 abs21 → pos 5；rel 5 → abs16 → pos 0。
        let vas = sample();
        assert_eq!(vas.relative(0).unwrap(), 5);
        assert_eq!(vas.relative(5).unwrap(), 0);
    }

    #[test]
    fn relative_rejects_empty_and_evicted() {
        let empty = VirtualAddressSpace::default();
        assert!(matches!(empty.relative(0), Err(Error::RelativeIndex(0))));

        // 只有 3 条现存（inserted=3/dropped=0），rel=3 越界（最大 rel=2）。
        let mut vas = VirtualAddressSpace::default();
        for _ in 0..3 {
            vas.add();
        }
        assert!(matches!(vas.relative(3), Err(Error::RelativeIndex(3))));

        // 驱逐后：inserted=5/dropped=3，rel=2 指向 abs3（已被驱逐），应拒绝。
        let mut vas = VirtualAddressSpace::default();
        for _ in 0..5 {
            vas.add();
        }
        for _ in 0..3 {
            vas.drop();
        }
        assert!(matches!(vas.relative(2), Err(Error::RelativeIndex(2))));
    }

    #[test]
    fn relative_base_maps_against_base() {
        // 无驱逐：inserted=3、dropped=0，容器 pos 与 abs 差 1。
        // base=3（最新）：rel0→abs3→pos2，rel1→abs2→pos1，rel2→abs1→pos0。
        let mut vas = VirtualAddressSpace::default();
        for _ in 0..3 {
            vas.add();
        }
        assert_eq!(vas.relative_base(3, 0).unwrap(), 2);
        assert_eq!(vas.relative_base(3, 1).unwrap(), 1);
        assert_eq!(vas.relative_base(3, 2).unwrap(), 0);
    }

    #[test]
    fn relative_base_rejects_index_beyond_base_and_evicted() {
        let vas = sample();
        // rel > base 非法。
        assert!(matches!(
            vas.relative_base(17, 18),
            Err(Error::RelativeIndex(18))
        ));
        // base=16（最旧现存），rel=1 指向已驱逐的 abs15。
        assert!(matches!(
            vas.relative_base(16, 1),
            Err(Error::RelativeIndex(1))
        ));
        // 空表。
        let empty = VirtualAddressSpace::default();
        assert!(matches!(
            empty.relative_base(0, 0),
            Err(Error::RelativeIndex(0))
        ));
    }

    #[test]
    fn post_base_maps_after_base() {
        // 无驱逐：inserted=2、dropped=0。base=1 时 post-base 0 指向 base+1=abs2 → pos1。
        let mut vas = VirtualAddressSpace::default();
        vas.add();
        vas.add();
        assert_eq!(vas.post_base(1, 0).unwrap(), 1);
        // index=1 → abs3 >= inserted(2)，越界拒绝。
        assert!(matches!(vas.post_base(1, 1), Err(Error::PostbaseIndex(1))));
    }

    #[test]
    fn post_base_rejects_out_of_window() {
        let vas = sample();
        // base+index >= inserted（21）：index=5 → 22 越界。
        assert!(matches!(vas.post_base(17, 5), Err(Error::PostbaseIndex(5))));
        // base+index < dropped（15）：base=16、index=0 → abs16 合法（>=15）；
        // base=15 且 index=0 → abs15 已驱逐（< dropped=15 不成立，15<15 false，
        // 但 abs15 是 dropped 边界，实际 evicted 判定 index<=dropped；这里用 base=14）。
        assert!(matches!(vas.post_base(14, 0), Err(Error::PostbaseIndex(0))));
        // 空表。
        let empty = VirtualAddressSpace::default();
        assert!(matches!(
            empty.post_base(0, 0),
            Err(Error::PostbaseIndex(0))
        ));
    }

    #[test]
    fn index_maps_visible_position_to_absolute() {
        // inserted=21/dropped=15，delta=6：index(0)→abs16（pos0），index(5)→abs21。
        let vas = sample();
        assert_eq!(vas.index(0).unwrap(), 16);
        assert_eq!(vas.index(5).unwrap(), 21);
        // index >= delta 越界。
        assert!(matches!(vas.index(6), Err(Error::Index(6))));
    }

    #[test]
    fn evicted_distinguishes_zero_and_dropped() {
        let vas = sample();
        // abs 1..=15 已驱逐（index <= dropped）；abs16 起现存；0 是哨兵不算驱逐。
        assert!(!vas.evicted(0));
        assert!(vas.evicted(1));
        assert!(vas.evicted(15));
        assert!(!vas.evicted(16));
        assert!(!vas.evicted(21));
    }

    #[test]
    fn largest_ref_is_latest_inserted_not_visible_count() {
        // 回归：驱逐后 largest_ref 必须是 inserted（最新绝对索引），
        // 不能是 inserted-dropped（现存条数），否则 encoder base 语义错位。
        let vas = sample();
        assert_eq!(vas.largest_ref(), 21);
        assert_eq!(vas.total_inserted(), 21);
        assert_eq!(vas.inserted - vas.dropped, 6); // 现存条数仅作对照
    }

    #[test]
    fn fresh_table_all_indexes_fail() {
        let vas = VirtualAddressSpace::default();
        assert!(matches!(vas.relative(0), Err(Error::RelativeIndex(0))));
        assert!(matches!(
            vas.relative_base(0, 0),
            Err(Error::RelativeIndex(0))
        ));
        assert!(matches!(vas.post_base(0, 0), Err(Error::PostbaseIndex(0))));
        assert!(matches!(vas.index(0), Err(Error::Index(0))));
        assert!(!vas.evicted(0));
        assert_eq!(vas.largest_ref(), 0);
    }
}
