//! 用户维度的连接取消（对齐官方 #7545「API: Close connections after removing user」）。
//!
//! 官方的做法是把连接的 `ctx` 绑到用户自己的 `ctx` 上，`rmu` / `rmi` 时取消用户 ctx，
//! 该用户正在跑的连接当场结束，不需要额外做连接跟踪。这里用等价但更省事的写法：
//!
//! - 每条入站在 accept 时建一个 [`ConnSlot`]，用 `tokio::task_local` 把整条
//!   `serve` future 包在 `SLOT.scope(...)` 里；
//! - 鉴权成功后 `serve` 调 [`bind_current`] 把 email 记到自己的 slot 上，slot 注册进全局表；
//! - `adu` 之外的 `rmu` / `rmi` 走 [`close_user`] / [`close_tag`]，notify 对应 slot；
//! - accept 那层的 `select!` 等到 cancel 就把连接丢掉（`serve` future 直接被 drop，
//!   与官方取消 ctx 的效果一致）。
//!
//! email 为空的用户不登记：官方也没有 email 可删，`rmu ""` 本来就被 API 层挡掉。

use crate::util::lockok::LockOk;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use tokio::sync::Notify;

/// 一条入站连接的取消占位。
#[derive(Debug)]
pub(crate) struct ConnSlot {
    tag: String,
    email: Mutex<Option<String>>,
    killed: AtomicBool,
    notify: Notify,
}

impl ConnSlot {
    pub(crate) fn new(tag: &str) -> Arc<Self> {
        Arc::new(ConnSlot {
            tag: tag.to_string(),
            email: Mutex::new(None),
            killed: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    pub(crate) fn tag(&self) -> &str {
        &self.tag
    }

    /// `serve` 那边的取消信号：被 `close_user` / `close_tag` 触发时返回。
    /// 已经处于取消状态时立即返回，不会漏掉「先删人、后进 select」的窗口。
    pub(crate) async fn killed(&self) {
        loop {
            if self.killed.load(Ordering::SeqCst) {
                return;
            }
            self.notify.notified().await;
            if self.killed.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    fn kill(&self) {
        self.killed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn matches_email(&self, email: &str) -> bool {
        self.email
            .lock()
            .unwrap()
            .as_deref()
            .map(|e| e.eq_ignore_ascii_case(email))
            .unwrap_or(false)
    }
}

type SlotTable = std::collections::HashMap<String, Vec<Weak<ConnSlot>>>;

/// 死 Weak 的摊销清理阈值。
///
/// 列表本来只在 `rmu` / `rmi` 时清理；绝大多数入站从不调用这两个 API，
/// 于是每条鉴权连接都会在表里留下一个永不删除的槽位，长跑进程内存无界增长。
const PRUNE_EVERY: usize = 1024;

fn registry() -> &'static Mutex<SlotTable> {
    static REG: OnceLock<Mutex<SlotTable>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(SlotTable::new()))
}

pub(crate) fn bind_arc(slot: &Arc<ConnSlot>, email: &str) {
    if email.is_empty() {
        return;
    }
    let mut guard = slot.email.lock_ok();
    if guard.is_some() {
        return;
    }
    *guard = Some(email.to_string());
    drop(guard);
    let mut table = registry().lock_ok();
    let list = table.entry(slot.tag.clone()).or_default();
    // 连接结束后 Weak 失效，但条目会留在表里；不定时清掉就会随累计连接数增长。
    if list.len() >= PRUNE_EVERY {
        list.retain(|w| w.strong_count() > 0);
    }
    list.push(Arc::downgrade(slot));
}

tokio::task_local! {
    /// 当前连接自己的取消占位：accept 层 `SLOT.scope(slot, ...)` 包住整条 serve future。
    pub(crate) static SLOT: Arc<ConnSlot>;
}

/// `serve` 里鉴权成功后调用：把 email 绑到当前连接的 slot 上。
pub(crate) fn bind_current(email: &str) {
    let _ = SLOT.try_with(|slot| bind_arc(slot, email));
}

/// `rmu`：把这个入站里该 email 的连接全部取消。
pub(crate) fn close_user(tag: &str, email: &str) {
    if email.is_empty() {
        return;
    }

    let mut table = registry().lock_ok();
    if let Some(list) = table.get_mut(tag) {
        list.retain(|w| {
            if let Some(slot) = w.upgrade() {
                if slot.matches_email(email) {
                    slot.kill();
                }
                true
            } else {
                false
            }
        });
    }
}

/// `rmi`：这个入站的所有连接全部取消（官方 `RemoveInbound` 同样是取消入站 ctx）。
pub(crate) fn close_tag(tag: &str) {
    let mut table = registry().lock_ok();
    if let Some(list) = table.remove(tag) {
        for w in list {
            if let Some(slot) = w.upgrade() {
                slot.kill();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(tag: &str, email: &str) -> Arc<ConnSlot> {
        let s = ConnSlot::new(tag);
        bind_arc(&s, email);
        s
    }

    #[test]
    fn rmu_closes_only_the_matching_email() {
        let a = slot("in-vl", "a@x");
        let b = slot("in-vl", "b@x");
        close_user("in-vl", "A@X");
        assert!(a.killed.load(Ordering::SeqCst), "大小写不敏感");
        assert!(!b.killed.load(Ordering::SeqCst));
    }

    #[test]
    fn rmu_is_scoped_to_its_inbound() {
        let a = slot("in-vl", "a@x");
        close_user("in-tj", "a@x");
        assert!(
            !a.killed.load(Ordering::SeqCst),
            "别的入站的同名 email 不受影响"
        );
        close_user("in-vl", "a@x");
        assert!(a.killed.load(Ordering::SeqCst));
    }

    #[test]
    fn rmi_closes_every_connection_of_the_inbound() {
        let a = slot("in-tj", "a@x");
        let b = slot("in-tj", "b@x");
        let other = slot("in-vl", "a@x");
        close_tag("in-tj");
        assert!(a.killed.load(Ordering::SeqCst));
        assert!(b.killed.load(Ordering::SeqCst));
        assert!(!other.killed.load(Ordering::SeqCst));
    }

    #[test]
    fn empty_email_is_never_a_target() {
        let s = slot("in-vl", "");
        close_user("in-vl", "");
        assert!(!s.killed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn killed_returns_immediately_when_already_cancelled() {
        let s = slot("in-vl", "a@x");
        close_user("in-vl", "a@x");
        // 取消发生在进入 select 之前：不能挂住。
        tokio::time::timeout(std::time::Duration::from_millis(200), s.killed())
            .await
            .expect("已取消的 slot 必须立即返回");
    }

    #[test]
    fn dead_slots_are_pruned_on_bind() {
        // 长跑入站不调用 rmu/rmi：旧连接结束后必须靠摊销清理回收槽位，
        // 否则表长度随累计连接数无界增长。
        for _ in 0..PRUNE_EVERY {
            let s = ConnSlot::new("in-churn");
            bind_arc(&s, "a@x");
            // s 在此处 drop，Weak 立即失效。
        }
        let live = slot("in-churn", "a@x");
        let len = registry()
            .lock()
            .unwrap()
            .get("in-churn")
            .map(Vec::len)
            .unwrap_or(0);
        assert!(len <= 2, "死槽位应被压掉，实际保留 {len}");
        assert!(Arc::strong_count(&live) >= 1);
    }
}
