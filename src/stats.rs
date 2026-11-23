//! Traffic counters in xray's naming scheme
//! (`inbound>>>tag>>>traffic>>>uplink` / `outbound>>>tag>>>traffic>>>downlink`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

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
    let key = format!("{scope}>>>{tag}");
    let mut m = map().lock().unwrap();
    let c = m.entry(key).or_default();
    if up > 0 {
        c.uplink.fetch_add(up, Ordering::Relaxed);
    }
    if down > 0 {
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
        add_inbound("socks-in", 10, 20);
        add_outbound("proxy", 10, 20);
        let all = query("outbound>>>proxy", false);
        assert!(all.iter().any(|(n, v)| n.ends_with("uplink") && *v == 10));
        assert!(query("nope", false).is_empty());
    }
}
