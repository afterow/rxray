//! 锁中毒容错（`Mutex::lock()` 的失败不放大成进程退出）。
//!
//! `std::sync::Mutex` 的语义是：某线程持锁期间 panic，锁就被标记为「中毒」，之后
//! 所有 `lock().unwrap()` 都会 panic。对代理进程来说这意味着**一条连接上的单点故障
//! 变成整个进程退出**——剩下的连接、其它监听口、控制面全跟着没了。
//!
//! 这里用到的锁保护的都是 NAT 表、流表、会话表、计数器和日志句柄这类数据：中毒后
//! 继续用，最坏是丢掉某一次更新（影响面一条连接或一行统计），而进程退出影响全部。
//! 所以拿不到「干净」的锁时，直接取出里面的数据继续用。
//!
//! 用法：`self.table.lock_ok()` → `self.table.lock_ok()`。
//! 注意这**不能**用在「持锁期间必须完成一段不可分割的写」的场景——那种地方中毒后
//! 的数据本来就不完整，应当走显式的错误分支，而不是这里。

use std::sync::{Mutex, MutexGuard};

pub(crate) trait LockOk<T> {
    /// 取锁；中毒（持锁线程 panic 过）时取回内部数据而不是继续 panic。
    fn lock_ok(&self) -> MutexGuard<'_, T>;
}

impl<T> LockOk<T> for Mutex<T> {
    fn lock_ok(&self) -> MutexGuard<'_, T> {
        self.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn poisoned_lock_still_returns_data() {
        let m = Arc::new(Mutex::new(vec![1u8, 2]));
        let m2 = Arc::clone(&m);
        // 持锁期间 panic，把这把锁打成中毒状态。
        let _ = std::thread::spawn(move || {
            let _g = m2.lock_ok();
            panic!("故意在持锁时 panic");
        })
        .join();
        assert!(m.lock().is_err(), "锁应当已中毒");
        // `lock_ok` 拿得到数据，`lock().unwrap()` 会崩。
        assert_eq!(*m.lock_ok(), vec![1u8, 2]);
        m.lock_ok().push(3);
        assert_eq!(*m.lock_ok(), vec![1u8, 2, 3]);
    }
}
