//! Traffic counters in xray's naming scheme
//! (`inbound>>>tag>>>traffic>>>uplink` / `outbound>>>tag>>>traffic>>>downlink`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// `policy.system.stats*` switches. Default on: rxray keeps counting unless a
/// config explicitly disables a direction (official only creates the counters
/// when `stats` is present, which every real config plus v2rayN does).
static IN_UP: AtomicBool = AtomicBool::new(true);
static IN_DOWN: AtomicBool = AtomicBool::new(true);
static OUT_UP: AtomicBool = AtomicBool::new(true);
static OUT_DOWN: AtomicBool = AtomicBool::new(true);

/// Apply `policy.system.{statsInbound,statsOutbound}{Uplink,Downlink}`.
pub fn configure(cfg: &crate::config::Config) {
    let sys = cfg.policy.as_ref().and_then(|p| p.system.as_ref());
    let flag = |v: Option<bool>| v.unwrap_or(true);
    IN_UP.store(flag(sys.and_then(|s| s.stats_inbound_uplink)), Ordering::Relaxed);
    IN_DOWN.store(flag(sys.and_then(|s| s.stats_inbound_downlink)), Ordering::Relaxed);
    OUT_UP.store(flag(sys.and_then(|s| s.stats_outbound_uplink)), Ordering::Relaxed);
    OUT_DOWN.store(flag(sys.and_then(|s| s.stats_outbound_downlink)), Ordering::Relaxed);
}

#[derive(Default)]
struct Counter {
    uplink: AtomicU64,
    downlink: AtomicU64,
}

static STATS: OnceLock<Mutex<HashMap<String, Counter>>> = OnceLock::new();

fn map() -> &'static Mutex<HashMap<String, Counter>> {
    STATS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn record(scope: &str, tag: &str, up: u64, down: u64) {
    let (allow_up, allow_down) = match scope {
        "inbound" => (IN_UP.load(Ordering::Relaxed), IN_DOWN.load(Ordering::Relaxed)),
        "outbound" => (OUT_UP.load(Ordering::Relaxed), OUT_DOWN.load(Ordering::Relaxed)),
        _ => (true, true),
    };
    if (up == 0 || !allow_up) && (down == 0 || !allow_down) {
        return;
    }
    let key = format!("{scope}>>>{tag}");
    let mut m = map().lock().unwrap();
    let c = m.entry(key).or_default();
    if up > 0 && allow_up {
        c.uplink.fetch_add(up, Ordering::Relaxed);
    }
    if down > 0 && allow_down {
        c.downlink.fetch_add(down, Ordering::Relaxed);
    }
}

pub fn add_inbound(tag: &str, up: u64, down: u64) {
    record("inbound", tag, up, down);
}

pub fn add_outbound(tag: &str, up: u64, down: u64) {
    record("outbound", tag, up, down);
}

/// `(name, value)` pairs matching a xray-style pattern; empty pattern matches all.
pub fn query(pattern: &str, reset: bool) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut m = map().lock().unwrap();
    for (key, c) in m.iter_mut() {
        let up_name = format!("{key}>>>traffic>>>uplink");
        let down_name = format!("{key}>>>traffic>>>downlink");
        if !pattern.is_empty() && !up_name.contains(pattern) {
            continue;
        }
        if reset {
            out.push((up_name, c.uplink.swap(0, Ordering::Relaxed)));
            out.push((down_name, c.downlink.swap(0, Ordering::Relaxed)));
        } else {
            out.push((up_name, c.uplink.load(Ordering::Relaxed)));
            out.push((down_name, c.downlink.load(Ordering::Relaxed)));
        }
    }
    out.sort();
    out
}

/// `(scope, tag, uplink, downlink)` for every counter, used by `/debug/vars`.
pub fn visit() -> Vec<(String, String, u64, u64)> {
    let m = map().lock().unwrap();
    let mut out = Vec::new();
    for (key, c) in m.iter() {
        let Some((scope, tag)) = key.split_once(">>>") else { continue };
        out.push((
            scope.to_string(),
            tag.to_string(),
            c.uplink.load(Ordering::Relaxed),
            c.downlink.load(Ordering::Relaxed),
        ));
    }
    out.sort();
    out
}

pub fn get(name: &str, reset: bool) -> Option<u64> {
    if name.is_empty() {
        return None;
    }
    let mut m = map().lock().unwrap();
    for (key, c) in m.iter_mut() {
        if name.contains("uplink") && name.starts_with(key.as_str()) {
            return Some(if reset { c.uplink.swap(0, Ordering::Relaxed) } else { c.uplink.load(Ordering::Relaxed) });
        }
        if name.contains("downlink") && name.starts_with(key.as_str()) {
            return Some(if reset {
                c.downlink.swap(0, Ordering::Relaxed)
            } else {
                c.downlink.load(Ordering::Relaxed)
            });
        }
    }
    Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_pattern() {
        add_inbound("stats-test-in", 10, 20);
        add_outbound("stats-test-out", 10, 20);
        let all = query("outbound>>>stats-test-out", false);
        assert!(all.iter().any(|(n, v)| n.ends_with("uplink") && *v == 10));
        assert!(query("nope", false).is_empty());
    }
}
