//! 握手后的启动填充（照抄官方 `xmc/padding.go` + `padding_preset.go`）。
//!
//! 双方按同一张 schedule 交替「本地发送 / 本地读取」：发送方随机选长度并写成
//! `varint 长度 + 随机字节`，接收方只校验长度落在该 turn 的允许区间（或命中某个 variant 总长）。

use rand::Rng;
use std::future::Future;
use tokio::time::Duration;

/// 填充期只需要「读满一段、写出一段」，由调用方（`XmcIo`）负责加解密层。
pub trait PaddingIo {
    fn pad_read_exact(&mut self, buf: &mut [u8]) -> impl Future<Output = Result<(), String>>;
    fn pad_write_all(&mut self, buf: &[u8]) -> impl Future<Output = Result<(), String>>;
}

pub const PADDING_BUFFER_LENGTH: usize = 16 * 1024;
/// 官方 `DefaultPaddingChannel`：padding 帧走自己的通道，业务数据走 `xmc:data`。
pub const PADDING_CHANNEL: &str = "xmc:pad";
/// 单个 padding 帧最大数据体（官方 `maxPaddingFrameDataLength`）。
pub const MAX_PADDING_FRAME_DATA_LENGTH: usize = 32 * 1024;
pub const MAX_PADDING_CHUNK_LENGTH: usize = 48 * 1024;
pub const MAX_PADDING_TURN_LENGTH: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, Copy, Debug)]
pub struct DelayRange {
    pub min_ms: u64,
    pub max_ms: u64,
}

impl DelayRange {
    pub const fn ms(min: u64, max: u64) -> Self {
        Self {
            min_ms: min,
            max_ms: max,
        }
    }
    const ZERO: DelayRange = Self {
        min_ms: 0,
        max_ms: 0,
    };

    fn pick(&self) -> Result<Duration, String> {
        if self.max_ms < self.min_ms {
            return Err(format!(
                "invalid range: {:?}-{:?}",
                self.min_ms, self.max_ms
            ));
        }
        if self.min_ms == self.max_ms {
            return Ok(Duration::from_millis(self.min_ms));
        }
        let mut rng = rand::thread_rng();
        Ok(Duration::from_millis(
            rng.gen_range(self.min_ms..=self.max_ms),
        ))
    }
}

#[derive(Clone, Debug)]
pub struct PaddingVariant {
    pub chunks: Vec<usize>,
    pub delays: Vec<DelayRange>,
}

impl PaddingVariant {
    pub fn total(&self) -> usize {
        self.chunks.iter().sum()
    }
}

#[derive(Clone, Debug)]
pub struct PaddingTurn {
    pub direction: Direction,
    pub min_length: usize,
    pub max_length: usize,
    pub variants: Vec<PaddingVariant>,
    /// 进入本轮的轮间延迟：发送方按区间采样，对端只花下界（官方 `paddingTurn.delay`）。
    pub delay: DelayRange,
    pub start_delay: DelayRange,
    pub chunk_delay: DelayRange,
    pub write_chunk_min_length: usize,
    pub write_chunk_length: usize,
    pub send_min_length: usize,
    pub send_max_length: usize,
    pub send_variants: Vec<usize>,
}

impl Default for PaddingTurn {
    fn default() -> Self {
        Self {
            direction: Direction::ClientToServer,
            min_length: 0,
            max_length: 0,
            variants: Vec::new(),
            delay: DelayRange::ZERO,
            start_delay: DelayRange::ZERO,
            chunk_delay: DelayRange::ZERO,
            write_chunk_min_length: 0,
            write_chunk_length: 0,
            send_min_length: 0,
            send_max_length: 0,
            send_variants: Vec::new(),
        }
    }
}

fn variant_from_chunks(chunks: &[usize]) -> PaddingVariant {
    PaddingVariant {
        chunks: chunks.to_vec(),
        delays: Vec::new(),
    }
}

fn paced_variant(chunks: &[usize], pauses: &[(usize, DelayRange)]) -> PaddingVariant {
    let mut delays = vec![DelayRange::ZERO; chunks.len()];
    for (idx, range) in pauses {
        delays[*idx] = *range;
    }
    PaddingVariant {
        chunks: chunks.to_vec(),
        delays,
    }
}

fn play_start_variant(chunks: &[usize]) -> PaddingVariant {
    let mid = chunks.len() / 2;
    let last = chunks.len() - 1;
    paced_variant(
        chunks,
        &[(mid, DelayRange::ms(1, 5)), (last, DelayRange::ms(9, 20))],
    )
}

fn registry_variant() -> PaddingVariant {
    const CHUNKS: [usize; 30] = [
        1590, 226, 329, 229, 186, 151, 78, 81, 79, 235, 67, 67, 78, 71, 82, 74, 982, 117, 1118,
        1038, 970, 400, 239, 49, 50, 95, 65, 104, 32320, 2,
    ];
    paced_variant(
        &CHUNKS,
        &[(28, DelayRange::ms(1, 4)), (29, DelayRange::ms(44, 61))],
    )
}

fn startup_schedule() -> Vec<PaddingTurn> {
    vec![
        PaddingTurn {
            direction: Direction::ClientToServer,
            variants: vec![variant_from_chunks(&[2, 26, 16])],
            ..Default::default()
        },
        PaddingTurn {
            direction: Direction::ServerToClient,
            variants: vec![variant_from_chunks(&[26, 21, 25])],
            start_delay: DelayRange::ms(0, 20),
            ..Default::default()
        },
        PaddingTurn {
            direction: Direction::ClientToServer,
            variants: vec![variant_from_chunks(&[25])],
            start_delay: DelayRange::ms(2, 22),
            ..Default::default()
        },
        PaddingTurn {
            direction: Direction::ServerToClient,
            variants: vec![registry_variant()],
            start_delay: DelayRange::ms(20, 50),
            ..Default::default()
        },
        PaddingTurn {
            direction: Direction::ClientToServer,
            variants: vec![variant_from_chunks(&[2])],
            start_delay: DelayRange::ms(10, 35),
            ..Default::default()
        },
        PaddingTurn {
            direction: Direction::ServerToClient,
            variants: vec![
                play_start_variant(&[4941, 252, 259, 267, 268, 251, 303, 259, 264, 54, 346]),
                play_start_variant(&[
                    4941, 262, 284, 272, 260, 260, 313, 264, 151, 224, 207, 215, 224, 390,
                ]),
                play_start_variant(&[
                    4941, 257, 272, 275, 260, 260, 313, 283, 274, 226, 207, 230, 215, 204, 221, 352,
                ]),
                play_start_variant(&[
                    4941, 259, 272, 288, 260, 260, 311, 270, 70, 236, 223, 201, 210, 352,
                ]),
                play_start_variant(&[4941, 255, 269, 277, 263, 260, 136, 207, 210, 232, 325]),
                play_start_variant(&[4941, 259, 270, 274, 263, 258, 327, 170, 210, 375]),
                play_start_variant(&[
                    4941, 257, 275, 291, 260, 260, 325, 269, 70, 230, 226, 207, 221, 352,
                ]),
                play_start_variant(&[4941, 252, 273, 262, 252, 254, 306, 93]),
                play_start_variant(&[4941, 273, 270, 269, 258, 256, 322, 221, 207, 215, 438]),
                play_start_variant(&[
                    4941, 259, 275, 274, 250, 258, 308, 267, 154, 233, 209, 207, 213, 393,
                ]),
                play_start_variant(&[
                    4941, 254, 267, 272, 260, 253, 311, 167, 204, 232, 207, 481, 8,
                ]),
                play_start_variant(&[4941, 259, 269, 272, 261, 313, 207, 213, 500, 19]),
                play_start_variant(&[
                    4941, 262, 269, 274, 263, 274, 311, 270, 242, 210, 229, 221, 210, 431,
                ]),
                play_start_variant(&[
                    4941, 259, 265, 277, 263, 277, 316, 269, 156, 204, 210, 226, 207, 413,
                ]),
                play_start_variant(&[4941, 215, 251, 249, 317, 260, 270, 249, 52]),
                play_start_variant(&[
                    4941, 224, 263, 277, 316, 267, 272, 260, 138, 230, 226, 207, 204, 352,
                ]),
                play_start_variant(&[
                    4941, 221, 258, 263, 319, 269, 288, 263, 136, 204, 210, 220, 207, 378,
                ]),
                play_start_variant(&[
                    4941, 221, 258, 260, 316, 273, 291, 226, 204, 229, 213, 489, 8,
                ]),
                play_start_variant(&[
                    4941, 238, 260, 261, 306, 272, 277, 260, 224, 241, 212, 207, 204, 393,
                ]),
                play_start_variant(&[
                    4941, 224, 260, 260, 309, 272, 277, 277, 138, 207, 207, 212, 241, 352,
                ]),
            ],
            start_delay: DelayRange::ms(35, 50),
            ..Default::default()
        },
    ]
}

fn client_play_turn(minimum: usize, maximum: usize) -> PaddingTurn {
    PaddingTurn {
        direction: Direction::ClientToServer,
        min_length: minimum,
        max_length: maximum,
        start_delay: DelayRange::ms(1, 30),
        write_chunk_length: 1024,
        ..Default::default()
    }
}

fn server_play_turn(minimum: usize, maximum: usize) -> PaddingTurn {
    PaddingTurn {
        direction: Direction::ServerToClient,
        min_length: minimum,
        max_length: maximum,
        start_delay: DelayRange::ms(1, 45),
        chunk_delay: DelayRange::ms(1, 4),
        write_chunk_min_length: 32 * 1024,
        write_chunk_length: MAX_PADDING_CHUNK_LENGTH,
        ..Default::default()
    }
}

struct PlayBurst {
    play_index: usize,
    regular: (usize, usize),
    burst: (usize, usize),
}

const CLIENT_PLAY_BURSTS: [PlayBurst; 3] = [
    PlayBurst {
        play_index: 0,
        regular: (6, 44),
        burst: (877, 883),
    },
    PlayBurst {
        play_index: 2,
        regular: (6, 45),
        burst: (884, 887),
    },
    PlayBurst {
        play_index: 10,
        regular: (2, 19),
        burst: (851, 851),
    },
];

const CLIENT_PLAY_BURST_CHOICES: [usize; 20] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2];

fn play_join_schedule() -> Vec<PaddingTurn> {
    vec![
        client_play_turn(6, 883),
        server_play_turn(346, 58638),
        client_play_turn(6, 887),
        server_play_turn(388, 61077),
        client_play_turn(2, 50),
        server_play_turn(575, 65584),
        client_play_turn(6, 45),
        server_play_turn(86, 63563),
        client_play_turn(2, 44),
        server_play_turn(42, 51983),
        client_play_turn(2, 851),
        server_play_turn(309, 25083),
        client_play_turn(2, 19),
        server_play_turn(74, 63885),
        client_play_turn(8, 24),
        server_play_turn(30, 66128),
        client_play_turn(2, 19),
        server_play_turn(26, 35818),
        client_play_turn(6, 19),
        server_play_turn(35, 59407),
        client_play_turn(6, 19),
        server_play_turn(37, 65328),
        client_play_turn(2, 19),
        server_play_turn(26, 60622),
        client_play_turn(6, 19),
        server_play_turn(11, 60808),
        client_play_turn(8, 43),
        server_play_turn(55, 62027),
        client_play_turn(2, 19),
        server_play_turn(427, 65622),
        client_play_turn(5, 19),
        server_play_turn(35, 59401),
        client_play_turn(6, 19),
    ]
}

struct ServerPlayBranches {
    small: (usize, usize),
    large: (usize, usize),
}

const SERVER_PLAY_BRANCHES: [ServerPlayBranches; 16] = [
    ServerPlayBranches {
        small: (346, 18812),
        large: (51702, 58638),
    },
    ServerPlayBranches {
        small: (388, 20689),
        large: (51445, 61077),
    },
    ServerPlayBranches {
        small: (575, 20915),
        large: (41428, 65584),
    },
    ServerPlayBranches {
        small: (86, 2772),
        large: (41428, 63563),
    },
    ServerPlayBranches {
        small: (42, 26813),
        large: (51983, 51983),
    },
    ServerPlayBranches {
        small: (309, 19484),
        large: (24837, 25083),
    },
    ServerPlayBranches {
        small: (74, 40686),
        large: (63885, 63885),
    },
    ServerPlayBranches {
        small: (30, 44114),
        large: (66128, 66128),
    },
    ServerPlayBranches {
        small: (26, 1464),
        large: (9941, 35818),
    },
    ServerPlayBranches {
        small: (35, 42885),
        large: (52194, 59407),
    },
    ServerPlayBranches {
        small: (37, 47553),
        large: (61765, 65328),
    },
    ServerPlayBranches {
        small: (26, 1121),
        large: (16162, 60622),
    },
    ServerPlayBranches {
        small: (11, 45629),
        large: (60808, 60808),
    },
    ServerPlayBranches {
        small: (55, 10035),
        large: (30237, 62027),
    },
    ServerPlayBranches {
        small: (427, 52536),
        large: (64014, 65622),
    },
    ServerPlayBranches {
        small: (35, 22708),
        large: (38987, 59401),
    },
];

const SERVER_PLAY_BRANCH_MASKS: [u32; 20] = [
    0x011c, 0x090a, 0x0821, 0xe921, 0x2102, 0x0844, 0xa101, 0x1106, 0x2e00, 0xab01, 0xe900, 0xac01,
    0xab01, 0x8b80, 0x0808, 0x2001, 0x0901, 0x000a, 0x2c01, 0x0801,
];

fn full_schedule() -> Vec<PaddingTurn> {
    let mut schedule = startup_schedule();
    schedule.extend(play_join_schedule());
    schedule
}

fn startup_len() -> usize {
    6
}

fn random_index(len: usize) -> Result<usize, String> {
    if len < 1 {
        return Err("select from empty padding choices".into());
    }
    if len == 1 {
        return Ok(0);
    }
    let mut rng = rand::thread_rng();
    Ok(rng.gen_range(0..len))
}

/// 客户端 schedule：在 3 个 burst 里随机挑一个位置放大长度。
pub fn client_schedule() -> Result<Vec<PaddingTurn>, String> {
    let choice = random_index(CLIENT_PLAY_BURST_CHOICES.len())?;
    let selected = CLIENT_PLAY_BURST_CHOICES[choice];
    let mut schedule = full_schedule();
    for (i, burst) in CLIENT_PLAY_BURSTS.iter().enumerate() {
        let length_range = if i == selected {
            burst.burst
        } else {
            burst.regular
        };
        let turn = &mut schedule[startup_len() + burst.play_index];
        turn.send_min_length = length_range.0;
        turn.send_max_length = length_range.1;
    }
    Ok(schedule)
}

/// 服务端 schedule：用 20 个 mask 里的一个决定 16 个 turn 走 small 还是 large 分支。
pub fn server_schedule() -> Result<Vec<PaddingTurn>, String> {
    let mut schedule = full_schedule();
    let profile_index = random_index(SERVER_PLAY_BRANCH_MASKS.len())?;
    let profile = SERVER_PLAY_BRANCH_MASKS[profile_index];
    for (i, branches) in SERVER_PLAY_BRANCHES.iter().enumerate() {
        let length_range = if profile & (1 << i) != 0 {
            branches.large
        } else {
            branches.small
        };
        let turn = &mut schedule[startup_len() + 1 + i * 2];
        turn.send_min_length = length_range.0;
        turn.send_max_length = length_range.1;
    }
    Ok(schedule)
}

fn turn_bounds(turn: &PaddingTurn) -> Result<(usize, usize), String> {
    if turn.variants.is_empty() {
        if turn.min_length < 1
            || turn.max_length < turn.min_length
            || turn.max_length > MAX_PADDING_TURN_LENGTH
        {
            return Err(format!(
                "invalid range: {}-{}",
                turn.min_length, turn.max_length
            ));
        }
        return Ok((turn.min_length, turn.max_length));
    }
    if turn.min_length != 0 || turn.max_length != 0 {
        return Err("variants cannot be combined with a length range".into());
    }
    let mut min_length = MAX_PADDING_TURN_LENGTH + 1;
    let mut max_length = 0usize;
    for (i, variant) in turn.variants.iter().enumerate() {
        if variant.chunks.is_empty() {
            return Err(format!("variant {i} has no chunks"));
        }
        if !variant.delays.is_empty() && variant.delays.len() != variant.chunks.len() {
            return Err(format!(
                "variant {i} has {} chunks and {} delays",
                variant.chunks.len(),
                variant.delays.len()
            ));
        }
        for (j, chunk) in variant.chunks.iter().enumerate() {
            if *chunk < 1 || *chunk > MAX_PADDING_CHUNK_LENGTH {
                return Err(format!("variant {i} chunk {j} has invalid length: {chunk}"));
            }
            if !variant.delays.is_empty() && variant.delays[j].max_ms < variant.delays[j].min_ms {
                return Err(format!(
                    "variant {i} chunk {j} has an invalid delay: {:?}-{:?}",
                    variant.delays[j].min_ms, variant.delays[j].max_ms
                ));
            }
        }
        let length = variant.total();
        if length > MAX_PADDING_TURN_LENGTH {
            return Err(format!("variant {i} is too long: {length}"));
        }
        min_length = min_length.min(length);
        max_length = max_length.max(length);
    }
    for index in &turn.send_variants {
        if *index >= turn.variants.len() {
            return Err(format!("invalid send variant index: {index}"));
        }
    }
    Ok((min_length, max_length))
}

fn validate_schedule(
    schedule: &[PaddingTurn],
    first_turn_prefix_length: usize,
) -> Result<(), String> {
    if schedule.is_empty() {
        return Err("empty padding schedule".into());
    }
    if first_turn_prefix_length > 0 && schedule[0].direction != Direction::ClientToServer {
        return Err("first prefixed padding turn is not client-to-server".into());
    }
    for (i, turn) in schedule.iter().enumerate() {
        if turn.start_delay.max_ms < turn.start_delay.min_ms {
            return Err(format!("padding turn {i} has an invalid start delay"));
        }
        if turn.delay.max_ms < turn.delay.min_ms {
            return Err(format!("padding turn {i} has an invalid inter-turn delay"));
        }
        if turn.chunk_delay.max_ms < turn.chunk_delay.min_ms {
            return Err(format!("padding turn {i} has an invalid chunk delay"));
        }
        if turn.write_chunk_length != 0
            && (turn.write_chunk_length < turn.write_chunk_min_length
                || turn.write_chunk_length > MAX_PADDING_CHUNK_LENGTH)
        {
            return Err(format!(
                "padding turn {i} has an invalid write chunk range: {}-{}",
                turn.write_chunk_min_length, turn.write_chunk_length
            ));
        }
        if !turn.variants.is_empty() && turn.write_chunk_length != 0 {
            return Err(format!(
                "padding turn {i} combines variants with generated write chunks"
            ));
        }
        let (min_length, max_length) =
            turn_bounds(turn).map_err(|e| format!("padding turn {i}: {e}"))?;
        let has_send_range = turn.send_min_length != 0 || turn.send_max_length != 0;
        if has_send_range {
            if !turn.variants.is_empty() {
                return Err(format!(
                    "padding turn {i} combines variants with a send range"
                ));
            }
            if turn.send_min_length < min_length
                || turn.send_max_length < turn.send_min_length
                || turn.send_max_length > max_length
            {
                return Err(format!(
                    "padding turn {i} has an invalid send range: {}-{}",
                    turn.send_min_length, turn.send_max_length
                ));
            }
        }
        if i == 0 && min_length < first_turn_prefix_length + 1 {
            return Err(format!(
                "padding turn 0 is too short for {first_turn_prefix_length} prefix bytes"
            ));
        }
        if i == 0 && !turn.variants.is_empty() {
            for (j, variant) in turn.variants.iter().enumerate() {
                trim_prefix(variant, first_turn_prefix_length)
                    .map_err(|e| format!("padding turn 0 variant {j}: {e}"))?;
            }
        }
        if i > 0 && turn.direction == schedule[i - 1].direction {
            return Err(format!(
                "padding turns {} and {} have the same direction",
                i - 1,
                i
            ));
        }
    }
    Ok(())
}

fn trim_prefix(
    variant: &PaddingVariant,
    prefix_length: usize,
) -> Result<(Vec<usize>, Vec<DelayRange>), String> {
    let mut remaining = prefix_length;
    let mut first_chunk = 0;
    while first_chunk < variant.chunks.len() && remaining > 0 {
        let chunk = variant.chunks[first_chunk];
        if remaining < chunk {
            return Err(format!(
                "prefix length {prefix_length} splits chunk {first_chunk}"
            ));
        }
        remaining -= chunk;
        first_chunk += 1;
    }
    if remaining != 0 || first_chunk == variant.chunks.len() {
        return Err(format!(
            "prefix length {prefix_length} leaves no padding record"
        ));
    }
    let chunks = variant.chunks[first_chunk..].to_vec();
    let mut delays = vec![DelayRange::ZERO; chunks.len()];
    if !variant.delays.is_empty() {
        delays.copy_from_slice(&variant.delays[first_chunk..]);
    }
    Ok((chunks, delays))
}

fn select_variant(
    turn: &PaddingTurn,
    prefix_length: usize,
) -> Result<(usize, Vec<usize>, Vec<DelayRange>), String> {
    if turn.variants.is_empty() {
        let (mut minimum, mut maximum) = (turn.min_length, turn.max_length);
        if turn.send_min_length != 0 || turn.send_max_length != 0 {
            minimum = turn.send_min_length;
            maximum = turn.send_max_length;
        }
        let target = random_target(minimum, maximum)?;
        return Ok((target, Vec::new(), Vec::new()));
    }
    let indices: Vec<usize> = if turn.send_variants.is_empty() {
        (0..turn.variants.len()).collect()
    } else {
        turn.send_variants.clone()
    };
    let selected = random_index(indices.len())?;
    let variant_index = indices[selected];
    let variant = &turn.variants[variant_index];
    let target = variant.total();
    let (chunks, delays) = trim_prefix(variant, prefix_length)?;
    Ok((target, chunks, delays))
}

fn random_target(minimum: usize, maximum: usize) -> Result<usize, String> {
    if minimum == maximum {
        return Ok(minimum);
    }
    let mut rng = rand::thread_rng();
    Ok(rng.gen_range(minimum..=maximum))
}

fn default_chunks(record_length: usize, write_chunk_length: usize) -> Vec<usize> {
    let mut chunks = Vec::new();
    let mut remaining = record_length;
    while remaining > 0 {
        let chunk = remaining.min(write_chunk_length);
        chunks.push(chunk);
        remaining -= chunk;
    }
    chunks
}

/// 官方 `paddingFraming`：只有帧化是「原生」的，载荷仍是零字节。
fn frame_overhead() -> usize {
    1 + 1 + 1 + PADDING_CHANNEL.len()
}

/// 官方 `frameLength`：载荷体 `data_length` 字节时整帧的线宽。
fn frame_length(data_length: usize) -> usize {
    let body = 1 + 1 + PADDING_CHANNEL.len() + data_length;
    crate::xmc_protocol::varint_size(body as i32) + body
}

/// 官方 `frameDataLength`：找出让整帧恰好 `frame_length` 字节的载荷体长度。
/// 长度 varint 跨档会造成一些帧长不可达，所以要试三个 overhead 候选。
fn frame_data_length(frame_len: usize) -> Option<usize> {
    let overhead = frame_overhead();
    for extra in 0..=2 {
        let candidate = frame_len.checked_sub(overhead + extra)?;
        if candidate <= MAX_PADDING_FRAME_DATA_LENGTH && frame_length(candidate) == frame_len {
            return Some(candidate);
        }
    }
    None
}

/// 官方 `plan`：把 `length` 字节切成可达的帧长；小于最小帧（2 字节轮次）时向上取整。
fn plan_frames(length: usize) -> Result<Vec<usize>, String> {
    if length == 0 {
        return Ok(Vec::new());
    }
    let overhead = frame_overhead();
    if length < overhead {
        return Ok(vec![overhead]);
    }
    let max_frame_length = frame_length(MAX_PADDING_FRAME_DATA_LENGTH);
    let mut frames = Vec::new();
    let mut remaining = length;
    while remaining > 0 {
        let mut candidate = remaining.min(max_frame_length);
        let mut picked = 0usize;
        while candidate >= overhead {
            if frame_data_length(candidate).is_none() {
                candidate -= 1;
                continue;
            }
            let rest = remaining - candidate;
            if rest > 0 && rest < overhead {
                candidate -= 1;
                continue;
            }
            picked = candidate;
            break;
        }
        if picked == 0 {
            return Err(format!("cannot frame {length} padding bytes"));
        }
        frames.push(picked);
        remaining -= picked;
    }
    Ok(frames)
}

async fn write_turn<W: PaddingIo + Unpin>(
    w: &mut W,
    turn: &PaddingTurn,
    is_client: bool,
) -> Result<(), String> {
    let start_delay = turn.start_delay.pick()?;
    if !start_delay.is_zero() {
        tokio::time::sleep(start_delay).await;
    }
    let (target_length, mut chunks, mut delays) = select_variant(turn, 0)?;
    if chunks.is_empty() {
        let mut write_chunk_length = turn.write_chunk_length;
        if write_chunk_length == 0 {
            write_chunk_length = PADDING_BUFFER_LENGTH;
        } else if turn.write_chunk_min_length > 0 {
            write_chunk_length = random_target(turn.write_chunk_min_length, write_chunk_length)?;
        }
        chunks = default_chunks(target_length, write_chunk_length);
        delays = vec![DelayRange::ZERO; chunks.len()];
        for d in delays.iter_mut().skip(1) {
            *d = turn.chunk_delay;
        }
    }
    let packet_id = if is_client {
        crate::xmc_stream::CUSTOM_PAYLOAD_SERVERBOUND
    } else {
        crate::xmc_stream::CUSTOM_PAYLOAD_CLIENTBOUND
    };
    for (i, chunk_length) in chunks.iter().enumerate() {
        if i < delays.len() {
            let delay = delays[i].pick()?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        if *chunk_length < 1 || *chunk_length > MAX_PADDING_CHUNK_LENGTH {
            return Err(format!("invalid padding chunk length: {chunk_length}"));
        }
        // 官方 `plan` 把一块切成合法的 custom payload 帧；载荷仍是零字节。
        let frames = plan_frames(*chunk_length)?;
        for frame_len in frames {
            let data_length = frame_data_length(frame_len)
                .ok_or_else(|| format!("unframed padding length {frame_len}"))?;
            // 通道是带长度前缀的字符串，载荷体是**裸** RestBytes（不加长度前缀）。
            let mut rest = crate::xmc_protocol::field_string(PADDING_CHANNEL);
            rest.extend_from_slice(&vec![0u8; data_length]);
            let frame = crate::xmc_protocol::encode_packet(packet_id, &[rest])
                .map_err(|e| format!("encode padding frame: {e}"))?;
            if frame.len() != frame_len {
                return Err(format!(
                    "padding frame length {} != planned {frame_len}",
                    frame.len()
                ));
            }
            w.pad_write_all(&frame)
                .await
                .map_err(|e| format!("write padding frame {i}: {e}"))?;
        }
    }
    Ok(())
}

/// 跑完整张 schedule（本地是 client 还是 server 由 `is_client` 决定）。
pub async fn run_schedule<S: PaddingIo + Unpin>(
    stream: &mut S,
    is_client: bool,
    first_turn_prefix_length: usize,
    schedule: &[PaddingTurn],
) -> Result<(), String> {
    validate_schedule(schedule, first_turn_prefix_length)?;
    for (i, turn) in schedule.iter().enumerate() {
        let local_sends = is_client == (turn.direction == Direction::ClientToServer);
        // 官方 `runPaddingSchedule`：对方方向的轮次只按该轮 delay 下界睡一下，从不读；
        // 读取靠「按通道丢弃」而不是按 schedule 校验（见 `padding_reader.go`）。
        let result = if local_sends {
            let turn_delay = turn.delay.pick()?;
            if !turn_delay.is_zero() {
                tokio::time::sleep(turn_delay).await;
            }
            write_turn(stream, turn, is_client).await
        } else {
            let turn_delay = std::time::Duration::from_millis(turn.delay.min_ms);
            if !turn_delay.is_zero() {
                tokio::time::sleep(turn_delay).await;
            }
            Ok(())
        };
        result.map_err(|e| {
            if local_sends {
                format!("write padding turn {i}: {e}")
            } else {
                format!("read padding turn {i}: {e}")
            }
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_have_alternating_directions() {
        let s = client_schedule().unwrap();
        assert_eq!(s.len(), 6 + 33);
        for i in 1..s.len() {
            assert_ne!(s[i].direction, s[i - 1].direction);
        }
        let s = server_schedule().unwrap();
        assert_eq!(s.len(), 6 + 33);
        // 第 0 个 turn 的 variant 总长 = 44，login ack 前缀 9 字节时仍可放下。

        assert_eq!(s[0].variants[0].total(), 44);
    }

    fn turn_with(variants: Vec<PaddingVariant>, min: usize, max: usize) -> PaddingTurn {
        PaddingTurn {
            variants,
            min_length: min,
            max_length: max,
            ..Default::default()
        }
    }

    #[test]
    fn delay_range_ms_and_pick() {
        let d = DelayRange::ms(3, 7);
        assert_eq!(d.min_ms, 3);
        assert_eq!(d.max_ms, 7);
        // 相等区间走确定性分支，不触随机。
        assert_eq!(DelayRange::ms(5, 5).pick().unwrap().as_millis(), 5);
        // 倒置区间报错。
        assert!(DelayRange::ms(9, 1)
            .pick()
            .unwrap_err()
            .contains("invalid range"));
        // 正常区间采样落在闭区间内。
        for _ in 0..50 {
            let ms = DelayRange::ms(10, 20).pick().unwrap().as_millis();
            assert!((10..=20).contains(&ms));
        }
    }

    #[test]
    fn variant_total_and_constructors() {
        let v = variant_from_chunks(&[2, 26, 16]);
        assert_eq!(v.total(), 44);
        assert!(v.delays.is_empty());
        assert_eq!(
            PaddingVariant {
                chunks: vec![],
                delays: vec![]
            }
            .total(),
            0
        );

        let p = paced_variant(&[10, 20, 30], &[(1, DelayRange::ms(1, 5))]);
        assert_eq!(p.chunks, vec![10, 20, 30]);
        assert_eq!(p.delays.len(), 3);
        assert_eq!(p.delays[0].min_ms, 0);
        assert_eq!(p.delays[1].min_ms, 1);
        assert_eq!(p.delays[1].max_ms, 5);
        assert_eq!(p.delays[2].max_ms, 0);

        let ps = play_start_variant(&[100, 200, 300, 400]);
        assert_eq!(ps.chunks, vec![100, 200, 300, 400]);
        assert_eq!(ps.delays.len(), 4);
        assert_eq!(ps.delays[2].min_ms, 1);
        assert_eq!(ps.delays[2].max_ms, 5); // mid = 4/2 = 2
        assert_eq!(ps.delays[3].min_ms, 9);
        assert_eq!(ps.delays[3].max_ms, 20); // last

        let reg = registry_variant();
        assert_eq!(reg.chunks.len(), 30);
        assert_eq!(reg.delays.len(), 30);
        assert_eq!(reg.delays[28].min_ms, 1);
        assert_eq!(reg.delays[28].max_ms, 4);
        assert_eq!(reg.delays[29].min_ms, 44);
        assert_eq!(reg.delays[29].max_ms, 61);
    }

    #[test]
    fn schedules_structure() {
        let startup = startup_schedule();
        assert_eq!(startup.len(), 6);
        assert_eq!(startup[0].direction, Direction::ClientToServer);
        for i in 1..startup.len() {
            assert_ne!(startup[i].direction, startup[i - 1].direction);
        }
        assert_eq!(startup[0].variants[0].total(), 44);
        assert_eq!(startup[3].variants[0].chunks.len(), 30); // registry

        let play = play_join_schedule();
        assert_eq!(play.len(), 33);
        assert_eq!(play[0].direction, Direction::ClientToServer);
        for i in 1..play.len() {
            assert_ne!(play[i].direction, play[i - 1].direction);
        }
        assert_eq!(full_schedule().len(), 39);
        assert_eq!(startup_len(), 6);
    }

    #[test]
    fn play_turns_fields() {
        let c = client_play_turn(6, 883);
        assert_eq!(c.direction, Direction::ClientToServer);
        assert_eq!(c.min_length, 6);
        assert_eq!(c.max_length, 883);
        assert_eq!(c.start_delay.min_ms, 1);
        assert_eq!(c.start_delay.max_ms, 30);
        assert_eq!(c.write_chunk_length, 1024);

        let s = server_play_turn(346, 58638);
        assert_eq!(s.direction, Direction::ServerToClient);
        assert_eq!(s.min_length, 346);
        assert_eq!(s.max_length, 58638);
        assert_eq!(s.chunk_delay.min_ms, 1);
        assert_eq!(s.chunk_delay.max_ms, 4);
        assert_eq!(s.write_chunk_min_length, 32 * 1024);
        assert_eq!(s.write_chunk_length, MAX_PADDING_CHUNK_LENGTH);
    }

    #[test]
    fn random_index_bounds() {
        assert!(random_index(0).is_err());
        assert_eq!(random_index(1).unwrap(), 0);
        for _ in 0..100 {
            assert!(random_index(20).unwrap() < 20);
        }
    }

    #[test]
    fn client_schedule_sets_burst_ranges() {
        let expected: [[(usize, usize); 2]; 3] = [
            [(6, 44), (877, 883)],
            [(6, 45), (884, 887)],
            [(2, 19), (851, 851)],
        ];
        for _ in 0..40 {
            let s = client_schedule().unwrap();
            assert_eq!(s.len(), 39);
            for (k, turn_idx) in [6usize, 8, 16].iter().enumerate() {
                let t = &s[*turn_idx];
                let pair = (t.send_min_length, t.send_max_length);
                assert!(
                    expected[k].contains(&pair),
                    "turn {turn_idx} send 范围 {pair:?} 不在预设集合"
                );
                assert!(t.send_min_length <= t.send_max_length);
            }
        }
    }

    #[test]
    fn server_schedule_sets_branch_ranges() {
        for _ in 0..40 {
            let s = server_schedule().unwrap();
            assert_eq!(s.len(), 39);
            for (i, b) in SERVER_PLAY_BRANCHES.iter().enumerate() {
                let turn_idx = startup_len() + 1 + i * 2; // 7,9,...,37
                let t = &s[turn_idx];
                let pair = (t.send_min_length, t.send_max_length);
                assert!(
                    pair == b.small || pair == b.large,
                    "turn {turn_idx} send 范围 {pair:?} 不在 small/large 分支"
                );
                assert!(t.send_min_length <= t.send_max_length);
            }
        }
    }

    #[test]
    fn turn_bounds_plain_range() {
        assert_eq!(turn_bounds(&turn_with(vec![], 10, 20)).unwrap(), (10, 20));
        assert!(turn_bounds(&turn_with(vec![], 0, 20)).is_err());
        assert!(turn_bounds(&turn_with(vec![], 20, 10)).is_err());
        assert!(turn_bounds(&turn_with(vec![], 10, MAX_PADDING_TURN_LENGTH + 1)).is_err());
    }

    #[test]
    fn turn_bounds_variants() {
        let v1 = variant_from_chunks(&[10, 20]); // total 30
        let v2 = variant_from_chunks(&[5]); // total 5
        assert_eq!(
            turn_bounds(&turn_with(vec![v1.clone(), v2.clone()], 0, 0)).unwrap(),
            (5, 30)
        );
        // variants 与长度区间互斥。
        assert!(turn_bounds(&turn_with(vec![v1.clone()], 10, 20))
            .unwrap_err()
            .contains("cannot be combined"));
        // 空 chunks。
        assert!(turn_bounds(&turn_with(
            vec![PaddingVariant {
                chunks: vec![],
                delays: vec![]
            }],
            0,
            0
        ))
        .unwrap_err()
        .contains("no chunks"));
        // delays 数量不匹配。
        let bad_delay = PaddingVariant {
            chunks: vec![10, 20],
            delays: vec![DelayRange::ZERO],
        };
        assert!(turn_bounds(&turn_with(vec![bad_delay], 0, 0))
            .unwrap_err()
            .contains("chunks and 1 delays"));
        // chunk 长度非法。
        assert!(
            turn_bounds(&turn_with(vec![variant_from_chunks(&[0])], 0, 0))
                .unwrap_err()
                .contains("invalid length")
        );
        assert!(turn_bounds(&turn_with(
            vec![variant_from_chunks(&[MAX_PADDING_CHUNK_LENGTH + 1])],
            0,
            0
        ))
        .is_err());
        // delay 倒置。
        let bad_d = PaddingVariant {
            chunks: vec![10],
            delays: vec![DelayRange::ms(5, 1)],
        };
        assert!(turn_bounds(&turn_with(vec![bad_d], 0, 0))
            .unwrap_err()
            .contains("invalid delay"));
        // 单 variant 总长度超 turn 上限（每块合法但总和超大）。
        let huge = variant_from_chunks(&vec![MAX_PADDING_CHUNK_LENGTH; 200]);
        assert!(turn_bounds(&turn_with(vec![huge], 0, 0))
            .unwrap_err()
            .contains("too long"));
        // send_variants 越界 / 合法。
        let mut t = turn_with(vec![v1], 0, 0);
        t.send_variants = vec![1];
        assert!(turn_bounds(&t)
            .unwrap_err()
            .contains("invalid send variant index"));
        let mut t2 = turn_with(vec![v2], 0, 0);
        t2.send_variants = vec![0];
        assert!(turn_bounds(&t2).is_ok());
    }

    #[test]
    fn validate_rejects_empty_and_bad_first_direction() {
        assert!(validate_schedule(&[], 0)
            .unwrap_err()
            .contains("empty padding schedule"));
        let wrong_first = vec![PaddingTurn {
            direction: Direction::ServerToClient,
            ..Default::default()
        }];
        assert!(validate_schedule(&wrong_first, 1)
            .unwrap_err()
            .contains("not client-to-server"));
    }

    #[test]
    fn validate_rejects_bad_delays_and_chunks() {
        let base = || PaddingTurn {
            direction: Direction::ClientToServer,
            min_length: 10,
            max_length: 20,
            ..Default::default()
        };
        let mut t = base();
        t.start_delay = DelayRange::ms(5, 1);
        assert!(validate_schedule(&[t], 0)
            .unwrap_err()
            .contains("invalid start delay"));

        let mut t = base();
        t.chunk_delay = DelayRange::ms(5, 1);
        assert!(validate_schedule(&[t], 0)
            .unwrap_err()
            .contains("invalid chunk delay"));

        let mut t = base();
        t.write_chunk_length = 100;
        t.write_chunk_min_length = 200;
        assert!(validate_schedule(&[t], 0)
            .unwrap_err()
            .contains("invalid write chunk range"));

        // variants 与生成 write chunks 互斥。
        let mut t = base();
        t.variants = vec![variant_from_chunks(&[10])];
        t.write_chunk_length = 1024;
        assert!(validate_schedule(&[t], 0)
            .unwrap_err()
            .contains("combines variants with generated write chunks"));
    }

    #[test]
    fn validate_rejects_send_range_and_direction() {
        // send range 与 variants 互斥。
        let mut t = PaddingTurn {
            direction: Direction::ClientToServer,
            // variants 模式下 min/max 必须为 0，否则 turn_bounds 先报互斥。
            variants: vec![variant_from_chunks(&[10])],
            ..Default::default()
        };
        t.send_min_length = 1;
        t.send_max_length = 10;
        assert!(validate_schedule(&[t], 0)
            .unwrap_err()
            .contains("combines variants with a send range"));

        // send 范围越界。
        let mut t = PaddingTurn {
            direction: Direction::ClientToServer,
            min_length: 10,
            max_length: 20,
            ..Default::default()
        };
        t.send_min_length = 5;
        t.send_max_length = 20;
        assert!(validate_schedule(&[t], 0)
            .unwrap_err()
            .contains("invalid send range"));

        // 相邻 turn 同方向。
        let a = PaddingTurn {
            direction: Direction::ClientToServer,
            min_length: 10,
            max_length: 20,
            ..Default::default()
        };
        let b = a.clone();
        assert!(validate_schedule(&[a, b], 0)
            .unwrap_err()
            .contains("same direction"));
    }

    #[test]
    fn validate_first_turn_prefix_and_trim() {
        // 首 turn 太短。
        let t = PaddingTurn {
            direction: Direction::ClientToServer,
            min_length: 5,
            max_length: 10,
            ..Default::default()
        };
        assert!(validate_schedule(&[t], 9)
            .unwrap_err()
            .contains("too short for 9 prefix bytes"));

        // 首 turn variants 无法容纳前缀（切到 chunk 内部）。
        let t = PaddingTurn {
            direction: Direction::ClientToServer,
            variants: vec![variant_from_chunks(&[2, 26, 16])],
            ..Default::default()
        };
        assert!(validate_schedule(&[t], 9)
            .unwrap_err()
            .contains("splits chunk"));

        // 合法前缀 2 恰好跳过首个 chunk。
        let t = PaddingTurn {
            direction: Direction::ClientToServer,
            variants: vec![variant_from_chunks(&[2, 26, 16])],
            ..Default::default()
        };
        assert!(validate_schedule(&[t], 2).is_ok());
    }

    #[test]
    fn validate_accepts_built_schedules() {
        assert!(validate_schedule(&client_schedule().unwrap(), 0).is_ok());
        assert!(validate_schedule(&server_schedule().unwrap(), 0).is_ok());
    }

    #[test]
    fn trim_prefix_skips_whole_chunks() {
        let v = variant_from_chunks(&[2, 26, 16]);
        let (chunks, delays) = trim_prefix(&v, 0).unwrap();
        assert_eq!(chunks, vec![2, 26, 16]);
        assert_eq!(delays.len(), 3); // 无 delays 时补全 ZERO

        let (chunks, _) = trim_prefix(&v, 2).unwrap();
        assert_eq!(chunks, vec![26, 16]);
        let (chunks, _) = trim_prefix(&v, 28).unwrap();
        assert_eq!(chunks, vec![16]);

        // 落在 chunk 内部、等于或超过总和都报错。
        assert!(trim_prefix(&v, 3).unwrap_err().contains("splits chunk"));
        assert!(trim_prefix(&v, 44)
            .unwrap_err()
            .contains("no padding record"));
        assert!(trim_prefix(&v, 100)
            .unwrap_err()
            .contains("no padding record"));
    }

    #[test]
    fn trim_prefix_slices_delays() {
        let v = PaddingVariant {
            chunks: vec![2, 26, 16],
            delays: vec![
                DelayRange::ms(1, 1),
                DelayRange::ms(2, 2),
                DelayRange::ms(3, 3),
            ],
        };
        let (chunks, delays) = trim_prefix(&v, 2).unwrap();
        assert_eq!(chunks, vec![26, 16]);
        assert_eq!(delays.len(), 2);
        assert_eq!(delays[0].min_ms, 2);
        assert_eq!(delays[1].max_ms, 3);
    }

    #[test]
    fn select_variant_plain_and_indexed() {
        // 无 variants、min==max 走确定性 target。
        let t = turn_with(vec![], 100, 100);
        let (target, chunks, delays) = select_variant(&t, 0).unwrap();
        assert_eq!(target, 100);
        assert!(chunks.is_empty() && delays.is_empty());

        // 无 variants 但有 send 范围：改用 send 区间，采样合法。
        let mut t = turn_with(vec![], 10, 100);
        t.send_min_length = 50;
        t.send_max_length = 60;
        for _ in 0..20 {
            let (target, _, _) = select_variant(&t, 0).unwrap();
            assert!((50..=60).contains(&target));
        }

        // 单 variant：random_index(1)=0，target=total，prefix=0 返回全部 chunks。
        let v = variant_from_chunks(&[10, 20]);
        let t = turn_with(vec![v.clone()], 0, 0);
        let (target, chunks, _) = select_variant(&t, 0).unwrap();
        assert_eq!(target, 30);
        assert_eq!(chunks, vec![10, 20]);

        // send_variants 指定索引。
        let v0 = variant_from_chunks(&[10]);
        let v1 = variant_from_chunks(&[20, 5]);
        let mut t = turn_with(vec![v0, v1], 0, 0);
        t.send_variants = vec![1];
        let (target, chunks, _) = select_variant(&t, 0).unwrap();
        assert_eq!(target, 25);
        assert_eq!(chunks, vec![20, 5]);

        // prefix 使 trim 失败。
        let t = turn_with(vec![variant_from_chunks(&[2, 26])], 0, 0);
        assert!(select_variant(&t, 3).is_err());
    }

    #[test]
    fn random_target_equal_and_range() {
        assert_eq!(random_target(7, 7).unwrap(), 7);
        for _ in 0..100 {
            let n = random_target(1, 100).unwrap();
            assert!((1..=100).contains(&n));
        }
    }

    #[test]
    fn default_chunks_splits_record() {
        assert_eq!(default_chunks(100, 30), vec![30, 30, 30, 10]);
        assert_eq!(default_chunks(30, 30), vec![30]);
        assert_eq!(default_chunks(0, 30), Vec::<usize>::new());
        assert_eq!(default_chunks(10, 30), vec![10]);
        assert_eq!(default_chunks(120, 40), vec![40, 40, 40]);
        for (record, chunk) in [(1000usize, 128usize), (1, 48000), (48000, 48000)] {
            let chunks = default_chunks(record, chunk);
            assert_eq!(chunks.iter().sum::<usize>(), record);
            assert!(chunks.iter().all(|c| *c <= chunk));
        }
    }
}

#[cfg(test)]
mod xmc_padding_framing_tests {
    use super::*;

    #[test]
    fn frame_length_and_data_length_are_inverse() {
        for data in [
            0usize,
            1,
            10,
            127,
            128,
            200,
            1024,
            MAX_PADDING_FRAME_DATA_LENGTH,
        ] {
            let len = frame_length(data);
            assert_eq!(frame_data_length(len), Some(data), "data={data}");
        }
        // 小于 overhead 的帧长无人可达。
        assert_eq!(frame_data_length(frame_overhead() - 1), None);
    }

    #[test]
    fn plan_splits_exactly_and_rounds_tiny_turns() {
        // 官方注释里的 2 字节轮次会被抬到最小帧。
        assert_eq!(plan_frames(2).unwrap(), vec![frame_overhead()]);
        for target in [3usize, 26, 21, 25, 44, 861, 4941, 48000] {
            let frames = plan_frames(target).unwrap();
            // `plan_frames` 的长度口径是**帧长**（含 varint 长度头 + overhead），
            // 写入端按帧长逐帧落盘，所以这里直接求和帧长。
            let total: usize = frames.iter().sum();
            assert!(
                total == target || frames == vec![frame_overhead()],
                "target={target} frames={frames:?} total={total}"
            );
            for f in frames {
                assert!(frame_data_length(f).is_some(), "unreachable frame {f}");
            }
        }
    }
}

#[cfg(test)]
mod xmc_padding_turn_bounds_tests {
    use super::*;

    fn turn(min: usize, max: usize, variants: Vec<PaddingVariant>) -> PaddingTurn {
        PaddingTurn {
            direction: Direction::ClientToServer,
            min_length: min,
            max_length: max,
            variants,
            delay: DelayRange::ms(0, 0),
            start_delay: DelayRange::ms(0, 0),
            chunk_delay: DelayRange::ms(0, 0),
            write_chunk_min_length: 0,
            write_chunk_length: 0,
            send_min_length: 0,
            send_max_length: 0,
            send_variants: Vec::new(),
        }
    }

    fn variant(chunks: Vec<usize>, delays: Vec<DelayRange>) -> PaddingVariant {
        PaddingVariant { chunks, delays }
    }

    #[test]
    fn plain_range_checks_bounds() {
        assert_eq!(turn_bounds(&turn(1, 100, vec![])).unwrap(), (1, 100));
        assert_eq!(
            turn_bounds(&turn(0, 100, vec![])).unwrap_err(),
            "invalid range: 0-100"
        );
        assert_eq!(
            turn_bounds(&turn(10, 5, vec![])).unwrap_err(),
            "invalid range: 10-5"
        );
        let too_big = MAX_PADDING_TURN_LENGTH + 1;
        assert_eq!(
            turn_bounds(&turn(1, too_big, vec![])).unwrap_err(),
            format!("invalid range: 1-{too_big}")
        );
        // 边界值合法。
        assert_eq!(
            turn_bounds(&turn(1, MAX_PADDING_TURN_LENGTH, vec![])).unwrap(),
            (1, MAX_PADDING_TURN_LENGTH)
        );
    }

    #[test]
    fn variants_cannot_mix_with_range() {
        let v = variant(vec![10], vec![]);
        assert_eq!(
            turn_bounds(&turn(1, 0, vec![v])).unwrap_err(),
            "variants cannot be combined with a length range"
        );
    }

    #[test]
    fn variant_chunk_and_delay_shape_errors() {
        assert_eq!(
            turn_bounds(&turn(0, 0, vec![variant(vec![], vec![])])).unwrap_err(),
            "variant 0 has no chunks"
        );
        assert_eq!(
            turn_bounds(&turn(
                0,
                0,
                vec![variant(vec![1, 2], vec![DelayRange::ms(0, 0)])]
            ))
            .unwrap_err(),
            "variant 0 has 2 chunks and 1 delays"
        );
        assert_eq!(
            turn_bounds(&turn(0, 0, vec![variant(vec![1, 0], vec![]),])).unwrap_err(),
            "variant 0 chunk 1 has invalid length: 0"
        );
        let too_long = MAX_PADDING_CHUNK_LENGTH + 1;
        assert_eq!(
            turn_bounds(&turn(0, 0, vec![variant(vec![1, too_long], vec![])])).unwrap_err(),
            format!("variant 0 chunk 1 has invalid length: {too_long}")
        );
        assert_eq!(
            turn_bounds(&turn(
                0,
                0,
                vec![variant(vec![1], vec![DelayRange::ms(5, 1)])]
            ))
            .unwrap_err(),
            "variant 0 chunk 0 has an invalid delay: 5-1"
        );
    }

    #[test]
    fn variant_totals_drive_min_and_max() {
        let vs = vec![
            variant(vec![10, 20], vec![]),
            variant(vec![5], vec![]),
            variant(vec![100], vec![]),
        ];
        assert_eq!(turn_bounds(&turn(0, 0, vs)).unwrap(), (5, 100));
        // 单个 variant 总长越过 8MB 上界时报错：每块都合法（≤48KB）但块数多。
        let many = vec![MAX_PADDING_CHUNK_LENGTH; 171];
        let total: usize = many.iter().sum();
        assert!(total > MAX_PADDING_TURN_LENGTH);
        assert_eq!(
            turn_bounds(&turn(0, 0, vec![variant(many, vec![])])).unwrap_err(),
            format!("variant 0 is too long: {total}")
        );
    }

    #[test]
    fn send_variant_index_is_checked() {
        let vs = vec![variant(vec![10], vec![])];
        let mut t = turn(0, 0, vs.clone());
        t.send_variants = vec![0];
        assert_eq!(turn_bounds(&t).unwrap(), (10, 10));
        t.send_variants = vec![1];
        assert_eq!(
            turn_bounds(&t).unwrap_err(),
            "invalid send variant index: 1"
        );
    }

    #[test]
    fn built_in_schedules_keep_shape() {
        // 客户端 3 个 burst 只挑一个放大，其余走 regular。
        let sched = client_schedule().expect("客户端 schedule");
        assert_eq!(sched.len(), full_schedule().len());
        let base = full_schedule();
        let touched: Vec<(usize, (usize, usize))> = CLIENT_PLAY_BURSTS
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    i,
                    (
                        sched[startup_len() + b.play_index].send_min_length,
                        sched[startup_len() + b.play_index].send_max_length,
                    ),
                )
            })
            .collect();
        let mut burst_hits = 0;
        for (i, got) in &touched {
            let b = &CLIENT_PLAY_BURSTS[*i];
            if *got == b.burst {
                burst_hits += 1;
            } else {
                assert_eq!(*got, b.regular, "burst {i} 既不是 burst 也不是 regular");
            }
        }
        assert_eq!(burst_hits, 1, "恰好一个 burst 被放大");
        // 其它 turn 的 send 区间保持原样。
        for (i, turn) in sched.iter().enumerate() {
            if i < startup_len() {
                assert_eq!(
                    (turn.send_min_length, turn.send_max_length),
                    (base[i].send_min_length, base[i].send_max_length)
                );
            }
        }
    }

    #[test]
    fn server_schedule_picks_one_branch_per_mask_bit() {
        let sched = server_schedule().expect("服务端 schedule");
        assert_eq!(sched.len(), full_schedule().len());
        for (i, branches) in SERVER_PLAY_BRANCHES.iter().enumerate() {
            let t = &sched[startup_len() + 1 + i * 2];
            let got = (t.send_min_length, t.send_max_length);
            assert!(
                got == branches.small || got == branches.large,
                "第 {i} 组既不是 small 也不是 large: {got:?}"
            );
        }
    }
}
