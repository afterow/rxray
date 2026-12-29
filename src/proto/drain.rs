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

tokio::task_local! {
    /// 当前入站连接是否是「未被 finalmask 包裹的明文 TCP」。
    /// 官方 `isDrain` 判的是交给 vmess 处理器的 conn 类型（`*net.TCPConn`），
    /// 一旦被 `finalmask.tcp` 包过就不再是它，于是不 drain；
    /// 包一层之后再靠 `TypeId` 对比 `TcpStream` 就会误判，所以在入站入口把结论传进来。
    pub static PLAIN_TCP: bool;
}

/// 是否明文 TCP：优先看入站入口登记的结论，没有（单测、TLS 路径）则退回按类型比较。
pub fn plain_tcp<S: 'static>() -> bool {
    PLAIN_TCP.try_with(|v| *v).unwrap_or_else(|_| {
        std::any::TypeId::of::<S>() == std::any::TypeId::of::<std::net::TcpStream>()
    })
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

    #[test]
    fn det_roll_zero_and_one_are_zero() {
        assert_eq!(det_roll(0), 0);
        assert_eq!(det_roll(1), 0);
        assert_eq!(det_roll(-7), 0);
        assert_eq!(roll(0), 0);
        assert_eq!(roll(1), 0);
        assert_eq!(roll(-3), 0);
    }

    #[test]
    fn det_roll_is_deterministic_and_bounded() {
        for n in [2i64, 64, 3266] {
            let first = det_roll(n);
            for _ in 0..50 {
                assert_eq!(det_roll(n), first, "同一 seed 下 n={n} 应稳定");
            }
            assert!((0..n).contains(&first), "det_roll({n})={first} 超出 [0,n)");
        }
    }

    #[test]
    fn roll_is_bounded() {
        for n in [2i64, 64, 3266] {
            for _ in 0..50 {
                let v = roll(n);
                assert!((0..n).contains(&v), "roll({n})={v} 超出 [0,n)");
            }
        }
        // n=2 只能取 0/1。
        for _ in 0..50 {
            assert!(roll(2) < 2);
        }
    }

    #[test]
    fn drain_size_minimal_case() {
        // max_base/max_rand <= 1 时两项都归零，只剩 foundation。
        assert_eq!(drain_size(54, 0, 0), 54);
        assert_eq!(drain_size(54, 1, 1), 54);
        assert_eq!(drain_size(0, 1, 1), 0);
    }

    #[test]
    fn drain_size_bounds_follow_formula() {
        // det_roll(max_base) ∈ [0,max_base)，det_roll(max_rand)+1 ∈ [1,max_rand]，
        // roll(rand_max) ∈ [0,rand_max)，故总和 ∈ [foundation+1, foundation+max_base+max_rand-2]。
        let (foundation, max_base, max_rand) = (54i64, 3266i64, 64i64);
        let low = foundation + 1;
        let high = foundation + max_base + max_rand - 2;
        for _ in 0..200 {
            let n = drain_size(foundation, max_base, max_rand);
            assert!((low..=high).contains(&n), "size={n} 超出 {low}..={high}");
        }
    }

    #[test]
    fn new_subtracts_already_read() {
        // 注意：`roll` 每次取当前时间，`drain_size` 不是跨调用稳定的，
        // 所以只能断言区间，不能和另一次 `drain_size` 的结果比对。
        let d = Drainer::new(0);
        assert!(
            (55..=3382).contains(&d.remaining),
            "remaining={}",
            d.remaining
        );
        // 已读超过总长时剩余为负，drain 直接成功、不读流。
        let d = Drainer::new(usize::MAX / 2);
        assert!(d.remaining < 0);
    }

    #[tokio::test]
    async fn drain_with_non_positive_remaining_is_noop() {
        let mut d = Drainer { remaining: 0 };
        let (a, mut b) = tokio::io::duplex(8);
        // 不清空写入端，确保不会真的等待读取。
        assert_eq!(d.drain(&mut b).await, Ok(()));
        drop(a);

        let mut d = Drainer { remaining: -5 };
        let (a, mut b) = tokio::io::duplex(8);
        assert_eq!(d.drain(&mut b).await, Ok(()));
        drop(a);
    }

    #[tokio::test]
    async fn drain_crosses_buffer_boundary_and_zeroes_remaining() {
        use tokio::io::AsyncWriteExt as _;
        // 超过内部 4096 缓冲，验证分块累加。
        let total = 4096 + 100;
        let mut d = Drainer {
            remaining: total as i64,
        };
        let (mut a, mut b) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            let chunk = vec![7u8; 1024];
            for _ in 0..((total + 1023) / 1024) {
                if a.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });
        assert_eq!(d.drain(&mut b).await, Ok(()));
        assert_eq!(d.remaining, 0);
        writer.await.unwrap();
    }
}
