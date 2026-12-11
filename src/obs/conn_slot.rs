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
    auth: Mutex<AuthState>,
    killed: AtomicBool,
    notify: Notify,
}

#[derive(Debug, Default)]
struct AuthState {
    email: Option<String>,
    /// 连接尚未完成认证时发生过 `rmu`；绑定到这些 email 后仍必须取消。
    revoked_before_bind: std::collections::HashSet<String>,
}

impl ConnSlot {
    pub(crate) fn new(tag: &str) -> Arc<Self> {
        let slot = Arc::new(ConnSlot {
            tag: tag.to_string(),
            auth: Mutex::new(AuthState::default()),
            killed: AtomicBool::new(false),
            notify: Notify::new(),
        });
        let mut registry = registry().lock_ok();
        let list = registry.slots.entry(tag.to_string()).or_default();
        // 每次有新连接时顺手回收已结束连接，避免 Weak 随历史连接数无限累积。
        list.retain(|w| w.strong_count() > 0);
        // 从创建起就登记，尚未鉴权（没有 email）的连接也能被 rmi 取消。
        list.push(Arc::downgrade(&slot));
        if registry.closed_tags.contains(tag) {
            slot.kill();
        }
        slot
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

    /// 返回是否应立即取消。尚未认证时先记下撤销，等 `bind_arc` 时再判定，
    /// 覆盖「用户表旧快照通过认证」与 `rmu` 并发的窗口。
    fn revoke_email(&self, email: &str) -> bool {
        let mut auth = self.auth.lock_ok();
        match auth.email.as_deref() {
            Some(bound) => bound.eq_ignore_ascii_case(email),
            None => {
                auth.revoked_before_bind.insert(email.to_ascii_lowercase());
                false
            }
        }
    }
}

struct Registry {
    slots: SlotTable,
    /// `rmi` 与 accept 并发时，`close_tag` 之后才创建的 slot 也必须立即取消。
    /// 同名入站通过 `adi` 重启时由 `open_tag` 清除。
    closed_tags: std::collections::HashSet<String>,
}

type SlotTable = std::collections::HashMap<String, Vec<Weak<ConnSlot>>>;

fn registry() -> &'static Mutex<Registry> {
    static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
    REG.get_or_init(|| {
        Mutex::new(Registry {
            slots: SlotTable::new(),
            closed_tags: std::collections::HashSet::new(),
        })
    })
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut registry = registry().lock_ok();
        if let Some(list) = registry.slots.get_mut(&self.tag) {
            list.retain(|w| w.strong_count() > 0);
            if list.is_empty() {
                registry.slots.remove(&self.tag);
            }
        }
    }
}

/// 同名动态入站通过 `adi` 重新开始监听时，开启新的连接 generation。
pub(crate) fn open_tag(tag: &str) {
    registry().lock_ok().closed_tags.remove(tag);
}

pub(crate) fn bind_arc(slot: &Arc<ConnSlot>, email: &str) {
    if email.is_empty() {
        return;
    }
    // 连接在 `new` 时就已登记进表，这里只做 email 绑定与「绑定时补判撤销」。
    let revoked = {
        let mut auth = slot.auth.lock_ok();
        if auth.email.is_some() {
            return;
        }
        auth.email = Some(email.to_string());
        auth.revoked_before_bind
            .contains(&email.to_ascii_lowercase())
    };
    if revoked {
        slot.kill();
    }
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
    // 锁内只整理 Weak；upgrade 放到锁外，避免最后一个 Arc 在此析构时重入 Drop。
    let live: Vec<Weak<ConnSlot>> = {
        let mut registry = registry().lock_ok();
        let Some(list) = registry.slots.get_mut(tag) else {
            return;
        };
        list.retain(|w| w.strong_count() > 0);
        list.to_vec()
    };
    for weak in live {
        if let Some(slot) = weak.upgrade() {
            if slot.revoke_email(email) {
                slot.kill();
            }
        }
    }
}

/// `rmi`：这个入站的所有连接全部取消（官方 `RemoveInbound` 同样是取消入站 ctx）。
pub(crate) fn close_tag(tag: &str) {
    let slots = {
        let mut registry = registry().lock_ok();
        registry.closed_tags.insert(tag.to_string());
        registry.slots.remove(tag).unwrap_or_default()
    };
    for weak in slots {
        if let Some(slot) = weak.upgrade() {
            slot.kill();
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
    fn dead_slots_are_pruned_on_new() {
        // 长跑入站不调用 rmu/rmi：旧连接结束后必须靠下一次建连时回收槽位，
        // 否则表长度随累计连接数无界增长。
        for _ in 0..1024 {
            let s = ConnSlot::new("in-churn");
            bind_arc(&s, "a@x");
            // s 在此处 drop，Weak 立即失效。
        }
        let live = slot("in-churn", "a@x");
        let len = registry()
            .lock()
            .unwrap()
            .slots
            .get("in-churn")
            .map(Vec::len)
            .unwrap_or(0);
        assert!(len <= 2, "死槽位应被压掉，实际保留 {len}");
        assert!(Arc::strong_count(&live) >= 1);
    }

    #[test]
    fn rmi_cancels_connection_before_authentication() {
        let s = ConnSlot::new("in-preauth");
        close_tag("in-preauth");
        assert!(s.killed.load(Ordering::SeqCst));
    }

    #[test]
    fn rmu_before_bind_is_remembered_for_that_email_only() {
        let revoked = ConnSlot::new("in-race-a");
        let unaffected = ConnSlot::new("in-race-b");
        close_user("in-race-a", "A@X");
        close_user("in-race-b", "a@x");
        bind_arc(&revoked, "a@x");
        bind_arc(&unaffected, "b@x");
        assert!(revoked.killed.load(Ordering::SeqCst));
        assert!(!unaffected.killed.load(Ordering::SeqCst));
        close_tag("in-race-a");
        close_tag("in-race-b");
    }

    #[test]
    fn dropped_slots_are_reclaimed_on_next_insert() {
        let tag = "in-reclaim";
        {
            let old = ConnSlot::new(tag);
            bind_arc(&old, "old@x");
        }
        let live = ConnSlot::new(tag);
        let table = registry().lock().unwrap();
        assert_eq!(table.slots.get(tag).map(Vec::len), Some(1));
        assert!(table.slots.get(tag).unwrap()[0].strong_count() > 0);
        drop(table);
        close_tag(tag);
        assert!(live.killed.load(Ordering::SeqCst));
    }

    #[test]
    fn rmi_cancels_slot_created_after_close_until_reopen() {
        let tag = "in-late-after-rmi";
        close_tag(tag);
        let late = ConnSlot::new(tag);
        assert!(late.killed.load(Ordering::SeqCst));
        open_tag(tag);
        let reopened = ConnSlot::new(tag);
        assert!(!reopened.killed.load(Ordering::SeqCst));
        close_tag(tag);
    }
}
