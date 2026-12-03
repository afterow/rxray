//! session id：官方 `common/session.NewID()`（`rand.Uint32()`，保证非 0）用错误日志的
//! `[<id>]` 前缀，用来把同一条连接的多行 info 串起来（批次 387）。

use std::sync::atomic::{AtomicU32, Ordering};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// 非 0 的 32 位 id，连续分配并用 xorshift 打散，避免日志里出现连号。
pub fn new_id() -> u32 {
    let mut x = NEXT
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(0x9E37_79B9);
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
