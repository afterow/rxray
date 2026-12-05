//! VMess AEAD anti-replay cache (official `encoding.SessionHistory`).
//!
//! Each AEAD request carries `(user, requestBodyKey, requestBodyIV)`. Official
//! xray remembers that triple for three minutes and rejects a second request
//! that repeats it, which defeats replaying a captured request header. The
//! cache is global because all VMess inbounds share one server-side view.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Official window: `time.Minute * 3`.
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

/// Records the session, returning `false` when it was already seen inside the
/// window (i.e. a replay). Expired entries are dropped on every call, which
/// matches official's periodic cleanup closely enough for a 3 minute window.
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
        // Drain any state left by other tests by using a unique triple per call.
        assert!(check_session(&user, &key, &iv));
        assert!(
            !check_session(&user, &key, &iv),
            "second request must be rejected"
        );
        // A different body iv is a different session.
        assert!(check_session(&user, &key, &[10u8; 16]));
        // A different user is a different session.
        assert!(check_session(&[11u8; 16], &key, &iv));
    }

    #[test]
    fn expired_entry_is_accepted_again() {
        let key = key_of(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
        let now = Instant::now();
        assert!(check_at(key, now, WINDOW));
        assert!(!check_at(key, now + Duration::from_secs(1), WINDOW));
        // `now + 200s` is past the entry's expiry, so it is pruned and accepted.
        assert!(check_at(key, now + Duration::from_secs(200), WINDOW));
    }
}
