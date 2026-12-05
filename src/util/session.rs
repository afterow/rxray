//! session id：官方 `common/session.NewID()`（`rand.Uint32()`，保证非 0）用错误日志的
//! `[<id>]` 前缀，用来把同一条连接的多行 info 串起来（批次 387）。

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// 进程级随机种子（批次 b468）。
///
/// 官方是 `rand.Uint32()`：每次进程启动的序列起点都不同，所以两条不同进程的会话 id
/// 不会撞。此前 `NEXT` 从 0 起、只做固定步进，导致同一「第 N 个 id」在每个进程里都
/// 完全一样（实测 rxray 两个进程的首个 UDP 会话 id 都是 1358964346，官方分别是
/// 2764097390 / 893589516），日志里的 id 失去跨进程唯一性。
fn seed() -> u32 {
    static SEED: OnceLock<u32> = OnceLock::new();
    *SEED.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        let mut x = nanos ^ pid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 33;
        x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        x ^= x >> 29;
        // 非 0，且与步进常量错开，避免首轮 xorshift 退化。
        (x as u32) | 1
    })
}

/// 非 0 的 32 位 id，进程级随机起点 + 连续分配并用 xorshift 打散，避免日志里出现连号。
pub fn new_id() -> u32 {
    let mut x = NEXT
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(seed());
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    if x == 0 {
        1
    } else {
        x
    }
}

/// 官方 errors 打印 `[<id>] message`。
pub fn log_info(id: u32, message: &str) {
    crate::log_line(
        crate::LogLevel::Info,
        &format!("[{id}] {message}"),
    );
}

/// 官方 errors 的 Warning 行同样带 `[<id>]` 前缀（批次 444）。
pub fn log_warning(id: u32, message: &str) {
    crate::log_line(
        crate::LogLevel::Warning,
        &format!("[{id}] {message}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch387_session_ids_are_nonzero_and_spread() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
    }
}
