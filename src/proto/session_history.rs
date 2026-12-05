//! VMess AEAD 防重放缓存（官方 `encoding.SessionHistory`）。
//!
//! 每个 AEAD 请求都带 `(user, requestBodyKey, requestBodyIV)`。官方
//! xray 会把该三元组记三分钟，重放同一三元组的第二个请求
//! 会被拒，从而挡住重放抓到的请求头。该缓存是全局的，
//! 因为所有 VMess 入站共用一份服务端视图。

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 官方窗口：`time.Minute * 3`。
pub const WINDOW: Duration = Duration::from_secs(180);

type SessionKey = [u8; 48];

fn cache() -> &'static Mutex<HashMap<SessionKey, Instant>> {
    static CACHE: OnceLock<Mutex<HashMap<SessionKey, Instant>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn key_of(user: &[u8; 16], body_key: &[u8; 16], body_iv: &[u8; 16]) -> SessionKey {
    let mut k = [0u8; 48];
    k[..16].copy_from_slice(user);
    k[16..32].copy_from_slice(body_key);
    k[32..].copy_from_slice(body_iv);
    k
}

/// 记录会话；若窗口内已出现过（即重放）则返回 `false`。
/// 每次调用都会清理过期条目，对 3 分钟窗口来说
/// 这与官方的周期性清理足够接近。
pub fn check_session(user: &[u8; 16], body_key: &[u8; 16], body_iv: &[u8; 16]) -> bool {
    check_at(key_of(user, body_key, body_iv), Instant::now(), WINDOW)
}

fn check_at(key: SessionKey, now: Instant, window: Duration) -> bool {
    let mut map = cache().lock().expect("session history poisoned");
    map.retain(|_, expires| *expires > now);
    if map.contains_key(&key) {
        return false;
    }
    map.insert(key, now + window);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_replay_within_window() {
        let user = [7u8; 16];
        let key = [8u8; 16];
        let iv = [9u8; 16];
        // 每次调用用唯一三元组，排掉其它测试留下的状态。
        assert!(check_session(&user, &key, &iv));
        assert!(
            !check_session(&user, &key, &iv),
            "second request must be rejected"
        );
        // body iv 不同即不同会话。
        assert!(check_session(&user, &key, &[10u8; 16]));
        // user 不同即不同会话。
        assert!(check_session(&[11u8; 16], &key, &iv));
    }

    #[test]
    fn expired_entry_is_accepted_again() {
        let key = key_of(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
        let now = Instant::now();
        assert!(check_at(key, now, WINDOW));
        assert!(!check_at(key, now + Duration::from_secs(1), WINDOW));
        // `now + 200s` 已过该条目过期时间，因此会被清掉并接受。
        assert!(check_at(key, now + Duration::from_secs(200), WINDOW));
    }
}
