//! 官方 `common/drain`：vmess 明文 TCP 入站在请求头认证失败时，先读掉一段
//! 由 `behaviorSeed` 决定的字节数再关连接（`BehaviorSeedLimitedDrainer`），
//! 目的不是传输而是让主动探测者看到的读取模式不可预测。
//!
//! 官方 `NewBehaviorSeedLimitedDrainer(seed, 16+38, 3266, 64)`：
//! `DrainSize = 54 + detRoll(3266) + Roll(Roll(64)+1)`，随后按已读字节
//! `AcknowledgeReceive` 扣减；`Drain` 读满返回 `drained connection`，
//! 读不满（对端关闭）返回 `unable to drain connection > <err>`。

use std::time::{SystemTime, UNIX_EPOCH};

/// 进程级 `behaviorSeed` 的替代品：官方是 `dice.RollUint64()`，这里取系统时间纳秒。
/// 具体数值不可观测（只影响读掉多少字节），用法与官方一致：同一进程内固定。
fn behavior_seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    nanos | 1
}

thread_local! {
    static SEED: u64 = behavior_seed();
}

/// 确定性的 `detRoll(n)`：同一 seed 下结果固定（官方 `DeterministicDice.Roll`）。
fn det_roll(n: i64) -> i64 {
    if n <= 1 {
        return 0;
    }
    let seed = SEED.with(|s| *s);
    // xorshift64* 后的取模，只要稳定即可；数值本身不可观测。
    let mut x = seed;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    (x % n as u64) as i64
}

fn roll(n: i64) -> i64 {
    if n <= 1 {
        return 0;
    }
    (behavior_seed() % n as u64) as i64
}

/// 官方 `NewBehaviorSeedLimitedDrainer(seed, foundation, maxBaseDrainSize, maxRandDrain)` 的 DrainSize。
pub fn drain_size(foundation: i64, max_base: i64, max_rand: i64) -> i64 {
    let base = det_roll(max_base);
    let rand_max = det_roll(max_rand) + 1;
    foundation + base + roll(rand_max)
}

pub struct Drainer {
    remaining: i64,
}

impl Drainer {
    /// `already_read` 是 `AcknowledgeReceive` 的已读字节（官方 vmess 是 auth 头长度）。
    pub fn new(already_read: usize) -> Self {
        Drainer {
            remaining: drain_size(16 + 38, 3266, 64) - already_read as i64,
        }
    }

    /// 读掉剩余字节：读满返回 `Ok(())`，对端提前关闭返回官方内层错误文本。
    pub async fn drain<S: tokio::io::AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> Result<(), String> {
        use tokio::io::AsyncReadExt as _;
        if self.remaining <= 0 {
            return Ok(());
        }
        let mut buf = vec![0u8; 4096];
        let mut left = self.remaining as usize;
        while left > 0 {
            let want = left.min(buf.len());
            match stream.read(&mut buf[..want]).await {
                Ok(0) => return Err("EOF".to_string()),
                Ok(n) => left -= n,
                Err(e) => return Err(e.to_string()),
            }
        }
        self.remaining = 0;
        Ok(())
    }
}

/// 官方 `drain.WithError`：`errors.New(drainErr).Base(err)` 让 drain 自己的 caller
/// （`common/drain`）重复出现两次，内层再拼原错误。
pub fn with_error(drain: Result<(), String>, inner: &str) -> String {
    match drain {
        Ok(()) => format!("common/drain: common/drain: drained connection > {inner}"),
        Err(e) => format!("common/drain: common/drain: unable to drain connection > {e} > {inner}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch408_drain_size_and_texts_follow_official() {
        // 官方区间：54 + [0,3266) + [1,65) → 55..=3384。
        for _ in 0..20 {
            let n = drain_size(16 + 38, 3266, 64);
            assert!((55..=3384).contains(&n), "size={n}");
        }
        assert_eq!(
            with_error(Ok(()), "proxy/vmess/encoding: invalid user > user do not exist"),
            "common/drain: common/drain: drained connection > proxy/vmess/encoding: invalid user > user do not exist"
        );
        assert_eq!(
            with_error(Err("EOF".into()), "proxy/vmess/encoding: invalid user > user do not exist"),
            "common/drain: common/drain: unable to drain connection > EOF > proxy/vmess/encoding: invalid user > user do not exist"
        );
    }

    #[tokio::test]
    async fn batch408_drain_reads_until_bytes_or_eof() {
        use tokio::io::AsyncWriteExt as _;
        let mut d = Drainer { remaining: 4 };
        let (mut a, mut b) = tokio::io::duplex(16);
        a.write_all(b"abcd").await.unwrap();
        assert_eq!(d.drain(&mut b).await, Ok(()));

        let mut d = Drainer { remaining: 8 };
        let (mut a, mut b) = tokio::io::duplex(16);
        a.write_all(b"ab").await.unwrap();
        drop(a);
        assert_eq!(d.drain(&mut b).await, Err("EOF".to_string()));
    }
}
