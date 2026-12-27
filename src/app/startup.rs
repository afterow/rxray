//! 启动就绪门闸：`core: Xray <ver> started` 的打印时机。
//!
//! 官方 `core.Start` 先 `Start()` 全部 feature（入站在这一步真的 bind 并打
//! `transport/internet…: listening …`），最后才打 `[Warning] core: Xray … started`；
//! rxray 原先在入站还没起来时就打了这一行，日志顺序与官方相反。
//!
//! 门闸的用法：`run()` 先 `expect(代理入站数)`，代理入站各自 bind 成功（打完 listen 行）后
//! `mark_listening()`，`run()` 在 `wait_started()` 返回后再打 started 行。
//! 非代理入站（socks/http/dokodemo…）由 `spawn_inbound_listeners` 同步 bind，调用方
//! 在那一轮循环之后才等门闸，天然满足顺序，不需要 mark。
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

static EXPECT: AtomicUsize = AtomicUsize::new(0);
/// 已落盘的 `listening …` 行数（异步任务里 bind 完才打，可能在 mark 之后）。
static LISTEN_LINES: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicUsize = AtomicUsize::new(0);
static NOTIFY: Notify = Notify::const_new();

/// 登记本轮启动需要等待的监听数（代理入站个数）。
pub(crate) fn expect(n: usize) {
    EXPECT.store(n, Ordering::SeqCst);
    DONE.store(0, Ordering::SeqCst);
}

/// 一个监听已经 bind 完成（listen 行已打）。
pub(crate) fn mark_listening() {
    DONE.fetch_add(1, Ordering::SeqCst);
    NOTIFY.notify_waiters();
}

/// 等到登记的监听全部就绪；异常路径（bind 失败、协议不需要监听）最多等 500ms 兜底，
/// 不让 started 行永久卡住。
pub(crate) async fn wait_started() {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while DONE.load(Ordering::SeqCst) < EXPECT.load(Ordering::SeqCst) {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return;
        }
        let _ = tokio::time::timeout(left.min(Duration::from_millis(10)), NOTIFY.notified()).await;
    }
}

/// 每打一行 `…: listening …` 就记一次（`log_tcp_listening` / `log_udp_listening` 调用）。
pub(crate) fn note_listen_line() {
    LISTEN_LINES.fetch_add(1, Ordering::SeqCst);
    NOTIFY.notify_waiters();
}

/// 等代理入站 mark 齐之后，再等「监听行数量稳定」：有些入站（如 shadowsocks 的 UDP 侧）
/// 的 bind 与 `listening UDP on` 发生在派生任务里，mark 可能先于该行落盘。
/// 稳定判据是连续 3 次 15ms 轮询数量不变（最多 500ms 兜底），保证 started 行排在
/// 所有 listening 行之后，与官方 `core.Start` 的顺序一致。
pub(crate) async fn wait_listen_lines_settled(expected: usize) {
    // 监听行已经全部落盘时直接返回：此时再让出 CPU 会把「刚 accept 到的第一条连接」
    // 的日志排到 started 之前，而官方是在同一 goroutine 里紧接 listen 行打 started。
    if LISTEN_LINES.load(Ordering::SeqCst) >= expected {
        return;
    }
    // 用 `yield_now` 让派生任务跑完第一次 poll（bind + 打日志都在里面），
    // 连续 3 次让出后计数不变即认为稳定；最多让出 100 次兜底。
    // 不睡墙钟：这段时间里不能有客户端请求插到 started 之前。
    let mut last = LISTEN_LINES.load(Ordering::SeqCst);
    let mut stable = 0;
    for _ in 0..100 {
        tokio::task::yield_now().await;
        let now = LISTEN_LINES.load(Ordering::SeqCst);
        if now == last {
            stable += 1;
            if stable >= 3 {
                return;
            }
        } else {
            last = now;
            stable = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 全局静态量在同一进程内共享，两个用例必须串行写在同一个 test 里，避免互相踩。
    #[tokio::test]
    async fn gate_waits_for_marks_then_times_out() {
        expect(2);
        mark_listening();
        // 未满足时不返回：用一个很短的 timeout 验证它确实还在等。
        assert!(
            tokio::time::timeout(Duration::from_millis(30), wait_started())
                .await
                .is_err()
        );
        mark_listening();
        wait_started().await;

        // 没有 mark 时最多等 500ms 兜底返回。
        expect(1);
        let t = std::time::Instant::now();
        wait_started().await;
        assert!(
            t.elapsed() >= Duration::from_millis(400),
            "{:?}",
            t.elapsed()
        );
    }
}
