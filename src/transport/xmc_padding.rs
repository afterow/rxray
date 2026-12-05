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

async fn write_turn<W: PaddingIo + Unpin>(
    w: &mut W,
    turn: &PaddingTurn,
    prefix_length: usize,
) -> Result<(), String> {
    let start_delay = turn.start_delay.pick()?;
    if !start_delay.is_zero() {
        tokio::time::sleep(start_delay).await;
    }
    let (target_length, mut chunks, mut delays) = select_variant(turn, prefix_length)?;
    let record_length = target_length
        .checked_sub(prefix_length)
        .ok_or_else(|| format!("target length {target_length} leaves an invalid record length"))?;
    if record_length < 1 {
        return Err(format!(
            "target length {target_length} leaves an invalid record length {record_length}"
        ));
    }
    let mut header = Vec::new();
    crate::xmc_protocol::write_varint(&mut header, record_length as i32);
    if chunks.is_empty() {
        let mut write_chunk_length = turn.write_chunk_length;
        if write_chunk_length == 0 {
            write_chunk_length = PADDING_BUFFER_LENGTH;
        } else if turn.write_chunk_min_length > 0 {
            write_chunk_length = random_target(turn.write_chunk_min_length, write_chunk_length)?;
        }
        chunks = default_chunks(record_length, write_chunk_length);
        delays = vec![DelayRange::ZERO; chunks.len()];
        for d in delays.iter_mut().skip(1) {
            *d = turn.chunk_delay;
        }
    }
    if chunks[0] < header.len() {
        return Err(format!(
            "first padding chunk {} is shorter than header {}",
            chunks[0],
            header.len()
        ));
    }
    for chunk in &chunks {
        if *chunk < 1 || *chunk > MAX_PADDING_CHUNK_LENGTH {
            return Err(format!("invalid padding chunk length: {chunk}"));
        }
    }
    let mut written = 0usize;
    let mut header_written = false;
    for (i, chunk_length) in chunks.iter().enumerate() {
        if i < delays.len() {
            let delay = delays[i].pick()?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        // 第一块带上长度头，其余块是纯随机字节；内容本身对端只按长度消费。
        let mut buf = vec![0u8; *chunk_length];
        if !header_written {
            buf[..header.len()].copy_from_slice(&header);
            header_written = true;
        }
        w.pad_write_all(&buf)
            .await
            .map_err(|e| format!("write padding chunk {i}: {e}"))?;
        written += chunk_length;
    }
    if written != record_length {
        return Err(format!(
            "padding chunks total {written}, want {record_length}"
        ));
    }
    Ok(())
}

fn accepts_length(turn: &PaddingTurn, length: usize) -> bool {
    if turn.variants.is_empty() {
        return length >= turn.min_length && length <= turn.max_length;
    }
    turn.variants.iter().any(|v| v.total() == length)
}

async fn read_turn<R: PaddingIo + Unpin>(
    r: &mut R,
    turn: &PaddingTurn,
    prefix_length: usize,
) -> Result<(), String> {
    // 长度头逐字节读（检查非规范编码），与官方 `readVarintWithLength` 一致。
    let mut head = Vec::new();
    let (encoded, header_length) = loop {
        let mut byte = [0u8; 1];
        r.pad_read_exact(&mut byte)
            .await
            .map_err(|e| format!("read padding header: read varint: {e}"))?;
        head.push(byte[0]);
        if head.len() > 5 {
            return Err("read padding header: read varint: too large".into());
        }
        if let Ok((value, _)) = crate::xmc_protocol::read_varint_bytes(&head) {
            break (value, head.len());
        }
        if byte[0] & 0x80 == 0 {
            return Err("read padding header: read varint: non-canonical encoding".into());
        }
    };
    let record_length = encoded as isize;
    if record_length < header_length as isize || record_length as usize > MAX_PADDING_TURN_LENGTH {
        return Err(format!("invalid padding record length: {record_length}"));
    }
    let total_length = prefix_length + record_length as usize;
    if !accepts_length(turn, total_length) {
        if !turn.variants.is_empty() {
            return Err(format!(
                "padding turn length {total_length} is not an allowed variant"
            ));
        }
        return Err(format!(
            "padding turn length {total_length} is outside {}-{}",
            turn.min_length, turn.max_length
        ));
    }
    let mut remaining = record_length as usize - header_length;
    let mut buf = vec![0u8; PADDING_BUFFER_LENGTH.min(remaining.max(1))];
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        r.pad_read_exact(&mut buf[..chunk])
            .await
            .map_err(|e| format!("read padding body: {e}"))?;
        remaining -= chunk;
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
        let prefix_length = if i == 0 { first_turn_prefix_length } else { 0 };
        let local_sends = is_client == (turn.direction == Direction::ClientToServer);
        let result = if local_sends {
            write_turn(stream, turn, prefix_length).await
        } else {
            read_turn(stream, turn, prefix_length).await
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
}
