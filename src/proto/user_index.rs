//! 入站用户表的公共骨架：对齐官方 `sync.Map` 那两张表。
//!
//! 官方 vless 的 `vless.MemoryValidator` 与 trojan 的 `trojan.Validator` 结构一样：
//!
//! - `users`（vless/vmess 的键是 `ProcessUUID(uuid)`，trojan 的键是口令的 sha224）
//!   只负责认证，写进去是覆盖语义 —— 同一个键上再写一个人，**后写的生效**；
//! - `email` 只是一张索引，键是小写 email，值是该 email 当初写入的那个人。
//!
//! 由此得到几条反直觉、但必须复刻的行为（26.11.9 官方二进制实测过）：
//!
//! 1. 同一个 UUID（或同一个 trojan 口令）挂两个 email：`GetAll` / `GetCount` 各有两条，
//!    但认证只会落在后写的那一条上；
//! 2. `Del(email)` 删的是「这个 email + 它对应的认证键」，所以删掉其中任意一个 email，
//!    同一个键上的另一个人**连带失效**；
//! 3. 连带失效的那个人并没有从 email 索引里消失：`inbounduser` 还能查到他、
//!    `inboundusercount` 还算他，只是登录不通（官方 `Del` 只删了 `email.Load(le)` 这一个 key）；
//! 4. email 为空的用户根本进不了索引，所以 `GetAll` 看不到、`GetCount` 不计数
//!    （官方实测：一个空 email 用户 + 一个带 email 用户，count 是 1）。
//!
//! vmess 的表是另一套：`inbound.Handler` 一边用 `usersByEmail` 挡 email 重复，一边把用户
//! append 进 `TimedUserValidator` 的**有序切片**（`GetUsers` / `GetCount` 读的是这条切片），
//! 所以空 email 的用户**照样出现**在 `inbounduser` 里、也照样计数；`Remove(email)` 只拿走
//! 第一条匹配的人，并把 uuid 派生的 cmdkey 从 AEAD 解码器里摘掉 —— 同 cmdkey 的另一个人
//! 于是连带失效。这些差异用 [`IndexPolicy::Append`] 表达。

use std::sync::{Arc, RwLock};

/// 入站用户必须能报出自己的 email（官方 `protocol.MemoryUser.Email`）。
pub(crate) trait HasEmail {
    fn email(&self) -> String;
}

/// 两种表结构的行为差异（vless/trojan 与 vmess 不同）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IndexPolicy {
    /// vless / trojan 的 `MemoryValidator`：email 非空且重复就报错，认证表同键覆盖，
    /// 空 email 不进索引。
    UniqueEmail,
    /// vmess 的 `TimedUserValidator`：空 email 也进列表（`GetUsers` 看得到、计数也带它），
    /// `Remove` 只拿走第一条匹配的人。
    Append,
}

/// 官方 `users` + `email` 两张表。
#[derive(Debug)]
pub(crate) struct UserIndex<U: Clone + HasEmail> {
    policy: IndexPolicy,
    /// 认证表（官方 `users sync.Map`）：`(键, 用户)`，同键后写覆盖。
    auth: Vec<(String, U)>,
    /// email 索引（官方 `email sync.Map`）：`(小写 email, 认证键, 用户)`。
    emails: Vec<(String, String, U)>,
}

/// 运行期可增删的用户表：`xray api adu/rmu` 改的就是这一份，
/// 监听循环每接一条连接取一次认证快照。
pub(crate) type UserTable<U> = Arc<RwLock<UserIndex<U>>>;

impl<U: Clone + HasEmail> Default for UserIndex<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: Clone + HasEmail> UserIndex<U> {
    pub(crate) fn new() -> Self {
        Self::with_policy(IndexPolicy::UniqueEmail)
    }

    pub(crate) fn with_policy(policy: IndexPolicy) -> Self {
        UserIndex {
            policy,
            auth: Vec::new(),
            emails: Vec::new(),
        }
    }

    /// 按启动配置装表：官方在 `infra/conf` 阶段逐个 `Add`，email 重复直接让入站起不来
    /// （`failed to initiate user > User <email> already exists.`）。
    pub(crate) fn from_users<I, F>(users: I, key_of: F) -> Result<Self, String>
    where
        I: IntoIterator<Item = U>,
        F: Fn(&U) -> String,
    {
        Self::from_users_with(IndexPolicy::UniqueEmail, users, key_of)
    }

    pub(crate) fn from_users_with<I, F>(
        policy: IndexPolicy,
        users: I,
        key_of: F,
    ) -> Result<Self, String>
    where
        I: IntoIterator<Item = U>,
        F: Fn(&U) -> String,
    {
        let mut index = Self::with_policy(policy);
        for user in users {
            let key = key_of(&user);
            index.add(user, key)?;
        }
        Ok(index)
    }

    /// 官方 `Validator.Add`：email 非空且已存在报 `User <email> already exists.`，
    /// 然后无条件写认证表（同键覆盖，不报错）。
    pub(crate) fn add(&mut self, user: U, key: String) -> Result<(), String> {
        let email = user.email();
        let lc = email.to_ascii_lowercase();
        // 两边都拦 email 重复（官方 vmess 的 `usersByEmail.Add` 同样报这句）。
        if !lc.is_empty() && self.emails.iter().any(|(e, _, _)| *e == lc) {
            return Err(format!("User {email} already exists."));
        }
        // vless/trojan 的空 email 不进索引；vmess 的切片里照样有一条（`GetUsers` 能看到、计数）。
        if !lc.is_empty() || self.policy == IndexPolicy::Append {
            self.emails.push((lc, key.clone(), user.clone()));
        }
        // 认证表：同键后写覆盖（官方 vmess 的 aead holder 也是按 cmdkey 覆盖）。
        match self.auth.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = user,
            None => self.auth.push((key, user)),
        }
        Ok(())
    }

    /// 官方 `Validator.Del`：email 空报 `Email must not be empty.`，索引里没有报
    /// `User <email> not found.`；删掉该 email 与它对应的认证键（同键的其它人连带失效，
    /// 但留在索引里）。vmess 的表是切片，`Remove` 同样只拿走第一条匹配的人，
    /// 顺带把同 cmdkey 的认证项清掉。
    pub(crate) fn remove(&mut self, email: &str) -> Result<(), String> {
        if email.is_empty() {
            return Err("Email must not be empty.".to_string());
        }
        let lc = email.to_ascii_lowercase();
        let pos = self
            .emails
            .iter()
            .position(|(e, _, _)| *e == lc)
            .ok_or_else(|| format!("User {email} not found."))?;
        // 官方 vmess 的切片删除是「拿最后一条填坑」，顺序会变（`GetUsers` 逐字可比的点）。
        // vless/trojan 读的是 Go map，顺序本来就随机，稳定删除即可。
        let (_, key, _) = if self.policy == IndexPolicy::Append {
            self.emails.swap_remove(pos)
        } else {
            self.emails.remove(pos)
        };
        self.auth.retain(|(k, _)| *k != key);
        Ok(())
    }

    /// 认证用的快照（官方 `users` 表）。
    pub(crate) fn auth(&self) -> Vec<U> {
        self.auth.iter().map(|(_, u)| u.clone()).collect()
    }

    /// `GetAll` 用的快照（官方遍历 `email` 索引，空 email 的用户不在里面）。
    pub(crate) fn all(&self) -> Vec<U> {
        self.emails.iter().map(|(_, _, u)| u.clone()).collect()
    }

    /// `GetUser(email)`：只查 email 索引，所以连带失效的人照样能查到。
    pub(crate) fn by_email(&self, email: &str) -> Option<U> {
        let lc = email.to_ascii_lowercase();
        self.emails
            .iter()
            .find(|(e, _, _)| *e == lc)
            .map(|(_, _, u)| u.clone())
    }

    /// `GetCount`：官方数的是 email 索引的条数，不是认证表的条数。
    pub(crate) fn count(&self) -> usize {
        self.emails.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    struct U {
        key: &'static str,
        email: &'static str,
        level: u32,
    }

    impl HasEmail for U {
        fn email(&self) -> String {
            self.email.to_string()
        }
    }

    fn mk(key: &'static str, email: &'static str, level: u32) -> U {
        U { key, email, level }
    }

    fn insert(index: &mut UserIndex<U>, u: U) -> Result<(), String> {
        let key = u.key.to_string();
        index.add(u, key)
    }

    #[test]
    fn same_key_overwrites_auth_but_keeps_both_emails() {
        // 官方：同键后写覆盖认证表，email 索引两条都留（GetCount = 2）。
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        insert(&mut index, mk("k1", "b", 1)).unwrap();
        assert_eq!(index.count(), 2);
        let auth = index.auth();
        assert_eq!(auth.len(), 1);
        assert_eq!(auth[0].email, "b", "认证必须落在后写的那条上");
        assert_eq!(auth[0].level, 1);
        assert_eq!(index.all().len(), 2);
    }

    #[test]
    fn removing_one_email_kills_the_whole_key() {
        // 官方 Del 删 key：同键的另一个 email 连带失效，但仍留在 email 索引里。
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        insert(&mut index, mk("k1", "b", 0)).unwrap();
        insert(&mut index, mk("k2", "c", 0)).unwrap();
        index.remove("A").unwrap();
        assert!(index.auth().iter().all(|u| u.key != "k1"));
        assert_eq!(index.auth().len(), 1);
        assert_eq!(index.count(), 2, "b 与 c 还在索引里");
        assert!(
            index.by_email("b").is_some(),
            "连带失效的人仍能被 GetUser 查到"
        );
        assert!(index.remove("a").is_err(), "email 已经删过一次");
    }

    #[test]
    fn empty_email_is_invisible_but_can_log_in() {
        // 官方：空 email 不进索引，GetAll/GetCount 都看不到，但认证表里有他。
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "", 0)).unwrap();
        insert(&mut index, mk("k2", "n", 0)).unwrap();
        assert_eq!(index.count(), 1);
        assert_eq!(index.all().len(), 1);
        assert_eq!(index.auth().len(), 2);
    }

    #[test]
    fn errors_match_official_wording() {
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        assert_eq!(
            insert(&mut index, mk("k2", "A", 0)).unwrap_err(),
            "User A already exists."
        );
        assert_eq!(index.remove("").unwrap_err(), "Email must not be empty.");
        assert_eq!(index.remove("zz").unwrap_err(), "User zz not found.");
    }

    #[test]
    fn vmess_counts_empty_email_and_kills_shared_key() {
        // 官方 vmess：空 email 的用户也在 `GetUsers` / `GetCount` 里；同 cmdkey 的两个人
        // 只覆盖认证，`Remove` 拿走一条后同键的另一条连带失效。
        let mut index = UserIndex::with_policy(IndexPolicy::Append);
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        insert(&mut index, mk("k2", "", 0)).unwrap();
        insert(&mut index, mk("k1", "b", 1)).unwrap();
        assert_eq!(index.count(), 3, "空 email 也算一条");
        assert_eq!(index.all().len(), 3);
        assert_eq!(index.auth().len(), 2, "同键覆盖，认证表只剩两条");
        assert_eq!(index.auth()[0].email, "b");
        index.remove("a").unwrap();
        assert_eq!(index.count(), 2);
        assert!(index.auth().iter().all(|u| u.key != "k1"));
        assert_eq!(index.auth().len(), 1);
        assert!(index.remove("a").is_err());
    }

    #[test]
    fn vmess_removal_swaps_in_the_last_entry() {
        // 官方 vmess `Remove` 用最后一条填坑：删第一条之后顺序是 c、b，不是 b、c。
        let mut index = UserIndex::with_policy(IndexPolicy::Append);
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        insert(&mut index, mk("k2", "b", 0)).unwrap();
        insert(&mut index, mk("k3", "c", 0)).unwrap();
        index.remove("a").unwrap();
        let emails: Vec<&str> = index.all().into_iter().map(|u| u.email).collect();
        assert_eq!(emails, vec!["c", "b"]);
    }

    #[test]
    fn from_users_rejects_duplicate_email() {
        let err = UserIndex::from_users(vec![mk("k1", "a", 0), mk("k2", "A", 0)], |u| {
            u.key.to_string()
        })
        .unwrap_err();
        assert_eq!(err, "User A already exists.");
    }

    #[test]
    fn default_and_policy_constructors() {
        let d = UserIndex::<U>::default();
        assert_eq!(d.policy, IndexPolicy::UniqueEmail);
        assert_eq!(d.count(), 0);
        assert!(d.auth().is_empty());
        assert!(d.all().is_empty());

        // new() 默认 UniqueEmail：空 email 不进索引。
        let mut unique = UserIndex::new();
        insert(&mut unique, mk("k1", "", 0)).unwrap();
        assert_eq!(unique.count(), 0);
        assert_eq!(unique.auth().len(), 1);

        // with_policy(Append)：空 email 也进索引。
        let mut append = UserIndex::with_policy(IndexPolicy::Append);
        insert(&mut append, mk("k1", "", 0)).unwrap();
        assert_eq!(append.count(), 1);
        assert_eq!(append.all().len(), 1);
    }

    #[test]
    fn from_users_success_maps_keys_and_lowercases_email() {
        let index = UserIndex::from_users(vec![mk("k1", "Alice", 1), mk("k2", "bob", 2)], |u| {
            u.key.to_string()
        })
        .unwrap();
        assert_eq!(index.count(), 2);
        let auth = index.auth();
        assert_eq!(auth.len(), 2);
        assert_eq!(auth[0].key, "k1");
        assert_eq!(auth[0].level, 1);
        assert_eq!(auth[1].key, "k2");
        // email 索引按小写存储，查询大小写不敏感。
        assert_eq!(index.by_email("ALICE").unwrap().key, "k1");
        assert_eq!(index.by_email("bob").unwrap().key, "k2");
        assert!(index.by_email("nobody").is_none());
    }

    #[test]
    fn from_users_with_append_keeps_multiple_empty_emails() {
        let index = UserIndex::from_users_with(
            IndexPolicy::Append,
            vec![mk("k1", "", 0), mk("k2", "", 0), mk("k3", "c", 0)],
            |u| u.key.to_string(),
        )
        .unwrap();
        // Append 下空 email 不参与重复拦截，两条空 email 都入索引。
        assert_eq!(index.count(), 3);
        assert_eq!(index.all().len(), 3);
        assert_eq!(index.auth().len(), 3);
    }

    #[test]
    fn duplicate_email_rejects_before_auth_write() {
        // UniqueEmail：重复 email 报错时，失败用户不得写入认证表。
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        let err = insert(&mut index, mk("k2", "A", 0)).unwrap_err();
        assert_eq!(err, "User A already exists.");
        assert_eq!(index.auth().len(), 1);
        assert_eq!(index.auth()[0].key, "k1");
        assert_eq!(index.count(), 1);

        // Append 策略同样拦截非空重复 email。
        let mut append = UserIndex::with_policy(IndexPolicy::Append);
        insert(&mut append, mk("k1", "a", 0)).unwrap();
        let err = insert(&mut append, mk("k2", "a", 0)).unwrap_err();
        assert_eq!(err, "User a already exists.");
        assert_eq!(append.auth().len(), 1);
        assert_eq!(append.count(), 1);
    }

    #[test]
    fn unique_email_remove_preserves_order_and_by_email() {
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        insert(&mut index, mk("k2", "b", 0)).unwrap();
        insert(&mut index, mk("k3", "c", 0)).unwrap();
        // UniqueEmail 用 remove 保持顺序（区别于 Append 的 swap_remove）。
        index.remove("b").unwrap();
        let emails: Vec<&str> = index.all().into_iter().map(|u| u.email).collect();
        assert_eq!(emails, vec!["a", "c"]);
        // 独立 key 的 email 被删后，索引与认证都移除。
        assert!(index.by_email("b").is_none());
        assert!(index.by_email("A").is_some());
        assert!(index.auth().iter().all(|u| u.key != "k2"));
        assert_eq!(index.auth().len(), 2);
    }

    #[test]
    fn remove_empty_email_rejected_in_both_policies() {
        // UniqueEmail：空 email 本就不进索引（count=0），remove("") 仍先报参数错误。
        let mut unique = UserIndex::new();
        insert(&mut unique, mk("k1", "", 0)).unwrap();
        assert_eq!(unique.count(), 0);
        assert_eq!(unique.remove("").unwrap_err(), "Email must not be empty.");
        assert_eq!(unique.count(), 0);

        // Append：空 email 在索引里，remove("") 报错且不删除。
        let mut append = UserIndex::with_policy(IndexPolicy::Append);
        insert(&mut append, mk("k1", "", 0)).unwrap();
        assert_eq!(append.count(), 1);
        assert_eq!(append.remove("").unwrap_err(), "Email must not be empty.");
        assert_eq!(append.count(), 1);
    }

    #[test]
    fn auth_snapshot_is_independent_clone() {
        let mut index = UserIndex::new();
        insert(&mut index, mk("k1", "a", 0)).unwrap();
        let mut snap = index.auth();
        assert_eq!(snap.len(), 1);
        snap[0].level = 99;
        // 修改返回的克隆不影响内部认证表。
        let again = index.auth();
        assert_eq!(again[0].level, 0);
    }
}
