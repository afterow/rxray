//! 官方 `transport/internet/finalmask/sudoku` 的 UDP 侧移植。
//!
//! 语义：每个 UDP 包按「4 字节提示元组」编码。字节流里每个明文 byte 变成 4 个提示字符
//! （顺序随机），字符落在布局的「提示位」上；其余随机 padding 字符落在非提示位上，
//! 接收端只挑提示字符、凑满 4 个后排序查表还原。表由密码派生的 288 个 4x4 数独网格
//! （每个字节一张 hint 表）构成，`decode` 键为排序后的 4 字符。
//!
//! UDP 侧每个 datagram 的编码都从表 0 重新开始（官方注释：`UDP decoding restarts at
//! table 0 for every datagram`），所以 decode 状态必须是「每包一个 codec」。

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::sync::Arc;

use crate::go_rand::GoRand;

/// 4x4 数独网格数（official `generateAllGrids` 的输出条数）。
const GRID_COUNT: usize = 288;

/// 编码时提示字符的排列顺序（官方 `perm4`，24 种全排列）。
pub(crate) const PERM4: [[u8; 4]; 24] = [
    [0, 1, 2, 3],
    [0, 1, 3, 2],
    [0, 2, 1, 3],
    [0, 2, 3, 1],
    [0, 3, 1, 2],
    [0, 3, 2, 1],
    [1, 0, 2, 3],
    [1, 0, 3, 2],
    [1, 2, 0, 3],
    [1, 2, 3, 0],
    [1, 3, 0, 2],
    [1, 3, 2, 0],
    [2, 0, 1, 3],
    [2, 0, 3, 1],
    [2, 1, 0, 3],
    [2, 1, 3, 0],
    [2, 3, 0, 1],
    [2, 3, 1, 0],
    [3, 0, 1, 2],
    [3, 0, 2, 1],
    [3, 1, 0, 2],
    [3, 1, 2, 0],
    [3, 2, 0, 1],
    [3, 2, 1, 0],
];

// ------------------------------------------------------------------ 布局

/// 字符布局：决定提示位掩码、padding 池、以及「组值(6 bit) → wire byte」的换算。
#[derive(Clone, Debug)]
pub enum Layout {
    /// `ascii` / `prefer_ascii`：`0x40 | group`，`0x7f` 换成 `\n`。
    Ascii,
    /// 默认（熵布局）：`((v & 0x30) << 1) | (v & 0x0f)`。
    Entropy,
    /// 自定义 8 字符模板（`x` 提示位 / `p` 值位 / `v` 位置位）。
    Custom(CustomLayout),
}

#[derive(Clone, Debug)]
pub struct CustomLayout {
    x_mask: u8,
    x_bits: Vec<u8>,
    p_bits: Vec<u8>,
    v_bits: Vec<u8>,
    padding: Vec<u8>,
}

impl Layout {
    pub fn padding_pool(&self) -> &[u8] {
        match self {
            Layout::Ascii => {
                // 0x20..=0x3f
                static POOL: [u8; 32] = {
                    let mut p = [0u8; 32];
                    let mut i = 0;
                    while i < 32 {
                        p[i] = 0x20 + i as u8;
                        i += 1;
                    }
                    p
                };
                &POOL
            }
            Layout::Entropy => {
                static POOL: [u8; 16] = {
                    let mut p = [0u8; 16];
                    let mut i = 0;
                    while i < 8 {
                        p[i * 2] = 0x80 + i as u8;
                        p[i * 2 + 1] = 0x10 + i as u8;
                        i += 1;
                    }
                    p
                };
                &POOL
            }
            Layout::Custom(c) => &c.padding,
        }
    }

    /// 官方 `byteLayout.padMarker`：packed 模式下用来标记「组边界重置」。
    pub fn pad_marker(&self) -> u8 {
        match self {
            Layout::Ascii => 0x3f,
            Layout::Entropy => 0x80,
            Layout::Custom(c) => c.padding[0],
        }
    }

    pub fn is_hint(&self, b: u8) -> bool {
        match self {
            Layout::Ascii => (b & 0x40) == 0x40 || b == b'\n',
            Layout::Entropy => (b & 0x90) == 0,
            Layout::Custom(c) => (b & c.x_mask) == c.x_mask,
        }
    }

    pub fn encode_group(&self, group: u8) -> u8 {
        match self {
            Layout::Ascii => {
                let b = 0x40 | (group & 0x3f);
                if b == 0x7f {
                    b'\n'
                } else {
                    b
                }
            }
            Layout::Entropy => {
                let v = group & 0x3f;
                ((v & 0x30) << 1) | (v & 0x0f)
            }
            Layout::Custom(c) => c.encode_group_with_drop_x(group, None),
        }
    }

    pub fn decode_group(&self, b: u8) -> Option<u8> {
        match self {
            Layout::Ascii => {
                if b == b'\n' {
                    return Some(0x3f);
                }
                if (b & 0x40) == 0 {
                    return None;
                }
                Some(b & 0x3f)
            }
            Layout::Entropy => {
                if (b & 0x90) != 0 {
                    return None;
                }
                Some(((b >> 1) & 0x30) | (b & 0x0f))
            }
            Layout::Custom(c) => c.decode_group(b),
        }
    }
}

impl CustomLayout {
    fn encode_group_with_drop_x(&self, group: u8, drop_x: Option<usize>) -> u8 {
        let mut out = self.x_mask;
        if let Some(i) = drop_x {
            out &= !(1 << self.x_bits[i]);
        }
        let val = (group >> 4) & 0x03;
        let pos = group & 0x0f;
        if (val & 0x02) != 0 {
            out |= 1 << self.p_bits[0];
        }
        if (val & 0x01) != 0 {
            out |= 1 << self.p_bits[1];
        }
        for (i, bit) in self.v_bits.iter().enumerate() {
            if (pos >> (3 - i as u8)) & 0x01 == 1 {
                out |= 1 << bit;
            }
        }
        out
    }

    fn decode_group(&self, b: u8) -> Option<u8> {
        if (b & self.x_mask) != self.x_mask {
            return None;
        }
        let mut val = 0u8;
        if b & (1 << self.p_bits[0]) != 0 {
            val |= 0x02;
        }
        if b & (1 << self.p_bits[1]) != 0 {
            val |= 0x01;
        }
        let mut pos = 0u8;
        for (i, bit) in self.v_bits.iter().enumerate() {
            if b & (1 << bit) != 0 {
                pos |= 1 << (3 - i as u8);
            }
        }
        Some(((val & 0x03) << 4) | (pos & 0x0f))
    }
}

// ------------------------------------------------------------------ 配置解析

/// 官方 `Sudoku.Build()` 之后的运行期配置（UDP 侧）。
#[derive(Clone, Debug, Default)]
pub struct SudokuMask {
    pub password: String,
    /// `ascii` 字段（`normalizeASCII` 之前）。
    pub ascii: String,
    pub custom_table: String,
    pub custom_tables: Vec<String>,
    pub padding_min: u32,
    pub padding_max: u32,
}

fn normalize_ascii(mode: &str) -> Result<&'static str, String> {
    match mode.trim().to_lowercase().as_str() {
        "" | "entropy" | "prefer_entropy" => Ok("prefer_entropy"),
        "ascii" | "prefer_ascii" => Ok("prefer_ascii"),
        other => Err(format!("invalid sudoku ascii mode: {}", other)),
    }
}

fn normalize_custom_table(pattern: &str) -> Result<String, String> {
    let cleaned: String = pattern
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| *c != ' ')
        .collect();
    if cleaned.chars().count() != 8 {
        return Err(format!(
            "customTable must be 8 chars, got {}",
            cleaned.chars().count()
        ));
    }
    let (mut x, mut p, mut v) = (0, 0, 0);
    for ch in cleaned.chars() {
        match ch {
            'x' => x += 1,
            'p' => p += 1,
            'v' => v += 1,
            other => return Err(format!("customTable has invalid char {:?}", other)),
        }
    }
    if x != 2 || p != 2 || v != 4 {
        return Err("customTable must contain exactly 2 x, 2 p and 4 v".into());
    }
    Ok(cleaned)
}

impl SudokuMask {
    fn resolved_patterns(&self) -> Result<Vec<String>, String> {
        let mode = normalize_ascii(&self.ascii)?;
        if mode == "prefer_ascii" {
            return Ok(vec![String::new()]);
        }
        let raw: Vec<String> = if !self.custom_tables.is_empty() {
            self.custom_tables.clone()
        } else {
            vec![self.custom_table.clone()]
        };
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in raw {
            let pat = if r.trim().is_empty() {
                String::new()
            } else {
                normalize_custom_table(&r)?
            };
            if seen.insert(pat.clone()) {
                out.push(pat);
            }
        }
        if out.is_empty() {
            out.push(String::new());
        }
        Ok(out)
    }

    fn layout_for(&self, mode: &str, pattern: &str) -> Result<Layout, String> {
        if mode == "prefer_ascii" {
            return Ok(Layout::Ascii);
        }
        if !pattern.is_empty() {
            return build_custom_layout(pattern);
        }
        Ok(Layout::Entropy)
    }

    /// 官方 `normalizedPadding`。
    pub fn padding(&self) -> (u8, u8) {
        let mut pmin = self.padding_min.min(100);
        let mut pmax = self.padding_max.min(100);
        if pmax < pmin {
            pmax = pmin;
        }
        if pmin > 100 {
            pmin = 100;
        }
        (pmin as u8, pmax as u8)
    }

    /// 同一份配置的表只建一次（288×1820 的构建对 TCP 的出站/入站都是每进程一次的开销）。
    pub fn tables_cached(&self) -> Result<std::sync::Arc<Vec<Table>>, String> {
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex, OnceLock};
        static CACHE: OnceLock<Mutex<HashMap<String, Arc<Vec<Table>>>>> = OnceLock::new();
        let key = format!(
            "{}|{}|{}|{:?}",
            self.password, self.ascii, self.custom_table, self.custom_tables
        );
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(t) = cache.lock_ok().get(&key) {
            return Ok(t.clone());
        }
        let built = Arc::new(self.build_tables()?);
        cache.lock_ok().insert(key, built.clone());
        Ok(built)
    }

    pub fn build_tables(&self) -> Result<Vec<Table>, String> {
        let mode = normalize_ascii(&self.ascii)?;
        let patterns = self.resolved_patterns()?;
        let mut out = Vec::new();
        for p in patterns {
            let layout = self.layout_for(mode, &p)?;
            out.push(build_table(&self.password, layout));
        }
        Ok(out)
    }
}

impl SudokuMask {
    /// 官方 `infra/conf.Sudoku.Build()`：只做字段合并（新旧命名二选一），不做任何校验。
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<Self, String> {
        let Some(v) = settings else {
            return Ok(Self::default());
        };
        let obj = v
            .as_object()
            .ok_or_else(|| "sudoku settings must be an object".to_string())?;
        let s = |k: &str| -> String {
            obj.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let u = |k: &str| -> u32 {
            obj.get(k)
                .and_then(|x| x.as_u64())
                .map(|x| x as u32)
                .unwrap_or(0)
        };
        let mut custom_table = s("customTable");
        if custom_table.is_empty() {
            custom_table = s("custom_table");
        }
        let mut custom_tables: Vec<String> = obj
            .get("customTables")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if custom_tables.is_empty() {
            custom_tables = obj
                .get("custom_tables")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
        }
        let mut padding_min = u("paddingMin");
        if padding_min == 0 {
            padding_min = u("padding_min");
        }
        let mut padding_max = u("paddingMax");
        if padding_max == 0 {
            padding_max = u("padding_max");
        }
        Ok(Self {
            password: s("password"),
            ascii: s("ascii"),
            custom_table,
            custom_tables,
            padding_min,
            padding_max,
        })
    }
}

/// 从 udp mask 链里取 sudoku（返回配置与 Success；解析失败由配置期校验负责报错）。
pub fn from_mask_chain(chain: &[crate::config::MaskEntry]) -> Option<SudokuMask> {
    chain
        .iter()
        .find(|e| e.kind == "sudoku")
        .and_then(|e| SudokuMask::from_settings(e.settings.as_ref()).ok())
}

fn build_custom_layout(pattern: &str) -> Result<Layout, String> {
    let pattern = normalize_custom_table(pattern)?;
    let mut x_bits = Vec::new();
    let mut p_bits = Vec::new();
    let mut v_bits = Vec::new();
    for (i, c) in pattern.chars().enumerate() {
        let bit = 7 - i as u8;
        match c {
            'x' => x_bits.push(bit),
            'p' => p_bits.push(bit),
            'v' => v_bits.push(bit),
            _ => {}
        }
    }
    let mut x_mask = 0u8;
    for b in &x_bits {
        x_mask |= 1 << b;
    }
    let c = CustomLayout {
        x_mask,
        x_bits,
        p_bits,
        v_bits,
        padding: Vec::new(),
    };
    // padding 池：枚举 dropX × val × pos，取 popcount>=5 的组字节（去重后升序）。
    let mut padding = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for drop in 0..c.x_bits.len() {
        for val in 0u8..4 {
            for pos in 0u8..16 {
                let group = (val << 4) | pos;
                let b = c.encode_group_with_drop_x(group, Some(drop));
                if b.count_ones() >= 5 && seen.insert(b) {
                    padding.push(b);
                }
            }
        }
    }
    padding.sort_unstable();
    if padding.is_empty() {
        return Err("customTable produced empty padding pool".into());
    }
    let mut c = c;
    c.padding = padding;
    Ok(Layout::Custom(c))
}

// ------------------------------------------------------------------ 表

pub struct Table {
    encode: [Vec<[u8; 4]>; 256],
    decode: HashMap<u32, u8>,
    layout: Layout,
}

impl Table {
    pub(crate) fn layout(&self) -> &Layout {
        &self.layout
    }

    pub(crate) fn encode_candidates(&self, b: u8) -> &[[u8; 4]] {
        &self.encode[b as usize]
    }

    pub(crate) fn decode_hints(&self, hints: [u8; 4]) -> Option<u8> {
        self.decode.get(&pack_key(sort4(hints))).copied()
    }
}

pub(crate) fn pack_key(v: [u8; 4]) -> u32 {
    (v[0] as u32) << 24 | (v[1] as u32) << 16 | (v[2] as u32) << 8 | v[3] as u32
}

/// 官方 `sort4`：两两插入排序（与普通排序结果相同，照抄以保持一致）。
pub(crate) fn sort4(mut v: [u8; 4]) -> [u8; 4] {
    if v[0] > v[1] {
        v.swap(0, 1);
    }
    if v[2] > v[3] {
        v.swap(2, 3);
    }
    if v[0] > v[2] {
        v.swap(0, 2);
    }
    if v[1] > v[3] {
        v.swap(1, 3);
    }
    if v[1] > v[2] {
        v.swap(1, 2);
    }
    v
}

fn clue_group(g: &[u8; 16], pos: u8) -> u8 {
    ((g[pos as usize] - 1) << 4) | (pos & 0x0f)
}

/// 官方 `generateAllGrids`：所有 4x4 数独终盘（按行/列/2x2 宫约束 DFS）。
fn generate_all_grids() -> Vec<[u8; 16]> {
    fn dfs(g: &mut [u8; 16], idx: usize, out: &mut Vec<[u8; 16]>) {
        if idx == 16 {
            out.push(*g);
            return;
        }
        let row = idx / 4;
        let col = idx % 4;
        let box_row = (row / 2) * 2;
        let box_col = (col / 2) * 2;
        for num in 1u8..=4 {
            let mut valid = true;
            for i in 0..4 {
                if g[row * 4 + i] == num || g[i * 4 + col] == num {
                    valid = false;
                    break;
                }
            }
            if !valid {
                continue;
            }
            for r in 0..2 {
                for c in 0..2 {
                    if g[(box_row + r) * 4 + (box_col + c)] == num {
                        valid = false;
                        break;
                    }
                }
                if !valid {
                    break;
                }
            }
            if !valid {
                continue;
            }
            g[idx] = num;
            dfs(g, idx + 1, out);
            g[idx] = 0;
        }
    }

    let mut out = Vec::with_capacity(GRID_COUNT);
    let mut g = [0u8; 16];
    dfs(&mut g, 0, &mut out);
    out
}

/// 官方 `hintPositions`：C(16,4)=1820 个提示位置组合。
fn hint_positions() -> Vec<[u8; 4]> {
    let mut out = Vec::with_capacity(1820);
    for a in 0..13u8 {
        for b in (a + 1)..14 {
            for c in (b + 1)..15 {
                for d in (c + 1)..16 {
                    out.push([a, b, c, d]);
                }
            }
        }
    }
    out
}

/// 每个网格在所有提示位置里「四元组唯一」的集合（官方 `buildBasePatterns`）。
fn base_patterns() -> Arc<Vec<Vec<[u8; 4]>>> {
    static ONCE: std::sync::OnceLock<Arc<Vec<Vec<[u8; 4]>>>> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        let grids = generate_all_grids();
        let positions = hint_positions();
        let mut patterns: Vec<Vec<[u8; 4]>> = vec![Vec::new(); grids.len()];
        for ps in &positions {
            let mut counts: HashMap<u32, u16> = HashMap::new();
            let mut keys = Vec::with_capacity(grids.len());
            let mut groups_by_grid = Vec::with_capacity(grids.len());
            for g in &grids {
                let mut groups = [
                    clue_group(g, ps[0]),
                    clue_group(g, ps[1]),
                    clue_group(g, ps[2]),
                    clue_group(g, ps[3]),
                ];
                groups = sort4(groups);
                keys.push(pack_key(groups));
                counts.insert(pack_key(groups), 0);
                groups_by_grid.push(groups);
            }
            // 先统计再筛选（官方两趟）。
            for k in &keys {
                *counts.get_mut(k).unwrap() += 1;
            }
            for (gi, k) in keys.iter().enumerate() {
                if counts[k] == 1 {
                    patterns[gi].push(groups_by_grid[gi]);
                }
            }
        }
        Arc::new(patterns)
    })
    .clone()
}

fn build_table(password: &str, layout: Layout) -> Table {
    use sha2::{Digest, Sha256};
    let patterns = base_patterns();
    let mut order: Vec<usize> = (0..patterns.len()).collect();
    let hash = Sha256::digest(password.as_bytes());
    let seed = i64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    GoRand::new(seed).shuffle(order.len(), |i, j| order.swap(i, j));

    let mut decode: HashMap<u32, u8> = HashMap::with_capacity(1 << 16);
    let mut encode: [Vec<[u8; 4]>; 256] = std::array::from_fn(|_| Vec::new());
    for (b, slot) in encode.iter_mut().enumerate() {
        for groups in &patterns[order[b]] {
            let hints = [
                layout.encode_group(groups[0]),
                layout.encode_group(groups[1]),
                layout.encode_group(groups[2]),
                layout.encode_group(groups[3]),
            ];
            let key = pack_key(sort4(hints));
            decode.insert(key, b as u8);
            slot.push(hints);
        }
    }
    Table {
        encode,
        decode,
        layout,
    }
}

// ------------------------------------------------------------------ 编解码

/// 每包一个 codec：官方 `newCodec(tables, pMin, pMax)` 的对应物。
struct Codec<'a> {
    tables: &'a [Table],
    rng: std::cell::RefCell<rand::rngs::ThreadRng>,
    padding_chance: u8,
    table_index: usize,
}

impl<'a> Codec<'a> {
    fn new(tables: &'a [Table], pmin: u8, pmax: u8) -> Self {
        let mut rng = rand::thread_rng();
        let chance = pick_padding_chance(&mut rng, pmin, pmax);
        Self {
            tables,
            rng: std::cell::RefCell::new(rng),
            padding_chance: chance,
            table_index: 0,
        }
    }

    fn current_table(&self) -> Option<&Table> {
        if self.tables.is_empty() {
            return None;
        }
        Some(&self.tables[self.table_index % self.tables.len()])
    }

    fn should_pad(&self) -> bool {
        if self.padding_chance == 0 {
            return false;
        }
        if self.padding_chance >= 100 {
            return true;
        }
        use rand::Rng as _;
        self.rng.borrow_mut().gen_range(0..100) < self.padding_chance as i32
    }

    fn random_padding(&self, t: &Table) -> u8 {
        use rand::Rng as _;
        let pool = t.layout.padding_pool();
        pool[self.rng.borrow_mut().gen_range(0..pool.len())]
    }

    fn encode(&mut self, input: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(input.len() * 6 + 8);
        for &b in input {
            let Some(t) = self.current_table() else {
                return Err("sudoku table set missing".into());
            };
            if self.should_pad() {
                let p = self.random_padding(t);
                out.push(p);
            }
            let enc = &t.encode[b as usize];
            if enc.is_empty() {
                return Err(format!("sudoku encode table missing for byte {}", b));
            }
            use rand::Rng as _;
            let mut rng = self.rng.borrow_mut();
            let hints = enc[rng.gen_range(0..enc.len())];
            let perm = PERM4[rng.gen_range(0..PERM4.len())];
            drop(rng);
            for idx in perm {
                if self.should_pad() {
                    let p = self.random_padding(t);
                    out.push(p);
                }
                out.push(hints[idx as usize]);
            }
            self.table_index += 1;
        }
        if self.should_pad() {
            if let Some(t) = self.current_table() {
                let p = self.random_padding(t);
                out.push(p);
            }
        }
        Ok(out)
    }
}

fn pick_padding_chance(rng: &mut impl rand::Rng, pmin: u8, pmax: u8) -> u8 {
    if pmax <= pmin {
        return pmin;
    }
    rng.gen_range(pmin..=pmax)
}

/// 一个 datagram 的编码（每个包重置 `tableIndex`）。
pub fn encode_datagram(
    tables: &[Table],
    padding: (u8, u8),
    input: &[u8],
) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    Codec::new(tables, padding.0, padding.1).encode(input)
}

/// 一个 datagram 的解码；`None` 表示该包应丢弃（残片不足 4、非法元组）。
pub fn decode_datagram(tables: &[Table], input: &[u8]) -> Option<Vec<u8>> {
    if tables.is_empty() {
        return None;
    }
    let mut table_index = 0usize;
    let mut hints: Vec<u8> = Vec::with_capacity(4);
    let mut out: Vec<u8> = Vec::with_capacity(input.len() / 4 + 1);
    for &b in input {
        let t = &tables[table_index % tables.len()];
        if !t.layout.is_hint(b) {
            continue;
        }
        hints.push(b);
        if hints.len() < 4 {
            continue;
        }
        let key = pack_key(sort4([hints[0], hints[1], hints[2], hints[3]]));
        let decoded = *t.decode.get(&key)?;
        out.push(decoded);
        hints.clear();
        table_index += 1;
    }
    if !hints.is_empty() {
        // 官方：`len(hints) != 0` 一律丢弃整包。
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tables(password: &str, ascii: &str) -> Vec<Table> {
        SudokuMask {
            password: password.into(),
            ascii: ascii.into(),
            ..Default::default()
        }
        .build_tables()
        .unwrap()
    }

    #[test]
    fn grid_count_matches_official() {
        assert_eq!(generate_all_grids().len(), GRID_COUNT);
        assert_eq!(hint_positions().len(), 1820);
        let patterns = base_patterns();
        assert_eq!(patterns.len(), GRID_COUNT);
        assert!(patterns.iter().all(|p| !p.is_empty()));
    }

    #[test]
    fn round_trip_ascii_and_entropy() {
        for ascii in ["", "ascii"] {
            let t = tables("sekret", ascii);
            for payload in [
                vec![0u8; 1],
                (0..=255u8).collect::<Vec<_>>(),
                vec![0x16, 0x03, 0x01],
            ] {
                let enc = encode_datagram(&t, (0, 0), &payload).unwrap();
                let dec = decode_datagram(&t, &enc).expect("decode");
                assert_eq!(dec, payload, "ascii={ascii}");
            }
        }
    }

    #[test]
    fn round_trip_with_padding() {
        let t = tables("sekret", "");
        let payload: Vec<u8> = (0..=255u8).collect();
        let enc = encode_datagram(&t, (30, 60), &payload).unwrap();
        assert!(enc.len() > payload.len() * 4);
        assert_eq!(decode_datagram(&t, &enc).unwrap(), payload);
    }

    #[test]
    fn wrong_password_does_not_decode() {
        let a = tables("a", "");
        let b = tables("b", "");
        let enc = encode_datagram(&a, (0, 0), b"hello").unwrap();
        // 错密码可能撞到别的 byte，但几乎不可能还原出原文。
        assert_ne!(decode_datagram(&b, &enc), Some(b"hello".to_vec()));
    }

    #[test]
    fn custom_layout_round_trip() {
        let t = SudokuMask {
            password: "p".into(),
            custom_table: "XXPPVVVV".into(),
            ..Default::default()
        }
        .build_tables()
        .unwrap();
        let payload: Vec<u8> = (0..=255u8).collect();
        let enc = encode_datagram(&t, (0, 0), &payload).unwrap();
        assert_eq!(decode_datagram(&t, &enc).unwrap(), payload);
    }

    #[test]
    fn config_validation_messages() {
        assert_eq!(
            normalize_ascii("bogus").unwrap_err(),
            "invalid sudoku ascii mode: bogus"
        );
        assert_eq!(
            normalize_custom_table("xppv").unwrap_err(),
            "customTable must be 8 chars, got 4"
        );
        assert_eq!(
            normalize_custom_table("xpvvvvvv").unwrap_err(),
            "customTable must contain exactly 2 x, 2 p and 4 v"
        );
        assert_eq!(
            normalize_custom_table("xxppvvvz").unwrap_err(),
            "customTable has invalid char 'z'"
        );
        assert_eq!(normalize_custom_table(" XX PP VVVV ").unwrap(), "xxppvvvv");
    }

    /// 官方（Go）编码产物：`sqo encode sekret1 ...` 的输出。Rust 必须原样解出明文，
    /// 这条同时验证了「表洗牌顺序与 Go 逐位一致」（否则 decode 键全部错位）。
    #[test]
    fn decodes_go_reference_vectors() {
        let ent = tables("sekret1", "");
        let cases: &[(&str, &[u8])] = &[
            (
                "2a492560004826436740680f2a67094668420e4d",
                b"hello",
            ),
            (
                "632547092369400b43012a684a66012d6b60410c0d22650763042a4d67002b4c002d4723264c6b03482f6201042b0d6248002e66244e02086d406b26206e430d08652f42600f29460f69412b462e690162250b4805276e4d010a496f43652c0906402a6c0e6225690e26486046646b0902644a2c41270e6806272d6b4c670a68",
                &(0..32u8).collect::<Vec<_>>(),
            ),
        ];
        for (hex, plain) in cases {
            let wire = hex_decode(hex);
            assert_eq!(decode_datagram(&ent, &wire).as_deref(), Some(*plain));
        }
        let asc = tables("sekret1", "ascii");
        let wire = hex_decode("6976414e5c74476e426d775a5a42716b5c534778");
        assert_eq!(
            decode_datagram(&asc, &wire).as_deref(),
            Some(b"hello".as_slice())
        );
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn padding_bounds_are_clamped() {
        let m = SudokuMask {
            padding_min: 120,
            padding_max: 10,
            ..Default::default()
        };
        assert_eq!(m.padding(), (100, 100));
        let m = SudokuMask {
            padding_min: 10,
            padding_max: 200,
            ..Default::default()
        };
        assert_eq!(m.padding(), (10, 100));
    }

    fn sudoku_entry(kind: &str, settings: Option<serde_json::Value>) -> crate::config::MaskEntry {
        crate::config::MaskEntry {
            kind: kind.to_string(),
            settings,
        }
    }

    #[test]
    fn smc_no_sudoku_returns_none() {
        assert!(from_mask_chain(&[]).is_none());
        let chain = [
            sudoku_entry("tcp", Some(serde_json::json!({}))),
            sudoku_entry("Sudoku", Some(serde_json::json!({"password": "p"}))),
        ];
        // kind 精确匹配，大写 Sudoku 不算。
        assert!(from_mask_chain(&chain).is_none());
    }

    #[test]
    fn smc_none_and_empty_object_yield_default() {
        // settings=None：from_settings(None) 返回 Ok(default)，与 fragment 不同。
        let cfg = from_mask_chain(&[sudoku_entry("sudoku", None)]).expect("None 应得到默认配置");
        assert!(cfg.password.is_empty());
        assert!(cfg.ascii.is_empty());
        assert!(cfg.custom_table.is_empty());
        assert!(cfg.custom_tables.is_empty());
        assert_eq!(cfg.padding_min, 0);
        assert_eq!(cfg.padding_max, 0);

        // 空对象同样走默认（from_settings 不做内容校验）。
        let cfg2 = from_mask_chain(&[sudoku_entry("sudoku", Some(serde_json::json!({})))])
            .expect("空对象应得到默认配置");
        assert!(cfg2.password.is_empty());
        assert_eq!(cfg2.padding_max, 0);
    }

    #[test]
    fn smc_non_object_settings_returns_none() {
        let chain = [sudoku_entry(
            "sudoku",
            Some(serde_json::json!("not-an-object")),
        )];
        assert!(from_mask_chain(&chain).is_none());
    }

    #[test]
    fn smc_valid_fields_passthrough() {
        let chain = [sudoku_entry(
            "sudoku",
            Some(serde_json::json!({
                "password": "secret",
                "ascii": "prefer_ascii",
                "paddingMin": 3,
                "paddingMax": 9
            })),
        )];
        let cfg = from_mask_chain(&chain).unwrap();
        assert_eq!(cfg.password, "secret");
        assert_eq!(cfg.ascii, "prefer_ascii");
        assert_eq!(cfg.padding_min, 3);
        assert_eq!(cfg.padding_max, 9);
    }

    #[test]
    fn smc_takes_first_sudoku_and_does_not_fallback() {
        let chain = [
            sudoku_entry("tcp", None),
            sudoku_entry("sudoku", Some(serde_json::json!({"password": "first"}))),
            sudoku_entry("sudoku", Some(serde_json::json!({"password": "second"}))),
        ];
        let cfg = from_mask_chain(&chain).unwrap();
        assert_eq!(cfg.password, "first");

        // 首个 sudoku settings 非法（非对象）→ None，不回退到后续合法项。
        let chain2 = [
            sudoku_entry("sudoku", Some(serde_json::json!(123))),
            sudoku_entry("sudoku", Some(serde_json::json!({"password": "second"}))),
        ];
        assert!(from_mask_chain(&chain2).is_none());
    }
}

#[cfg(test)]
mod sudoku_helpers_tests {
    use super::*;

    #[test]
    fn ascii_mode_normalization() {
        // 空串与 entropy 系列落到 prefer_entropy。
        for m in ["", "  ", "entropy", "Entropy", " prefer_entropy "] {
            assert_eq!(normalize_ascii(m).unwrap(), "prefer_entropy", "{m:?}");
        }
        for m in ["ascii", "ASCII", "Prefer_ASCII"] {
            assert_eq!(normalize_ascii(m).unwrap(), "prefer_ascii", "{m:?}");
        }
        // 未知值报小写化后的原文。
        assert_eq!(
            normalize_ascii("Binary").unwrap_err(),
            "invalid sudoku ascii mode: binary"
        );
    }

    #[test]
    fn custom_table_normalization_and_validation() {
        // 大小写、首尾空白、内部空格都被归一。
        assert_eq!(
            normalize_custom_table("  XpVvXpVV ").unwrap(),
            "xpvvxpvv".to_string()
        );
        assert_eq!(
            normalize_custom_table("xxxxvvvv").unwrap_err(),
            "customTable must contain exactly 2 x, 2 p and 4 v"
        );
        assert_eq!(
            normalize_custom_table("xpvvxpv").unwrap_err(),
            "customTable must be 8 chars, got 7"
        );
        let err = normalize_custom_table("xpvvxpvz").unwrap_err();
        assert!(err.starts_with("customTable has invalid char"), "{err}");
    }

    #[test]
    fn pack_key_is_big_endian_fold() {
        assert_eq!(pack_key([0, 0, 0, 0]), 0);
        assert_eq!(pack_key([1, 0, 0, 0]), 0x0100_0000);
        assert_eq!(pack_key([0, 0, 0, 1]), 1);
        assert_eq!(pack_key([0x12, 0x34, 0x56, 0x78]), 0x1234_5678);
        // 全 0xFF 不溢出（4 字节恰满 u32）。
        assert_eq!(pack_key([0xFF; 4]), u32::MAX);
    }

    #[test]
    fn sort4_matches_full_sort() {
        let cases: [[u8; 4]; 8] = [
            [0, 0, 0, 0],
            [4, 3, 2, 1],
            [1, 2, 3, 4],
            [2, 1, 4, 3],
            [9, 1, 9, 1],
            [255, 0, 128, 7],
            [3, 3, 1, 1],
            [0, 255, 0, 255],
        ];
        for c in cases {
            let mut want = c;
            want.sort_unstable();
            assert_eq!(sort4(c), want, "{c:?}");
        }
    }

    #[test]
    fn clue_group_packs_row_and_position() {
        // 值从 1 起编号，所以 1 → 行 0；位置取低 4 位。
        let mut g = [1u8; 16];
        g[3] = 4;
        assert_eq!(clue_group(&g, 0), 0x00);
        assert_eq!(clue_group(&g, 3), 0x33);
        g[15] = 2;
        assert_eq!(clue_group(&g, 15), 0x1F);
    }
}
