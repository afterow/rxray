//! 官方 `xdns/frag.go`：服务端侧的分片重组（4s TTL、4096 组上限、总长 4096）。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const FRAG_TTL: Duration = Duration::from_secs(4);
pub const FRAG_SIZE: usize = 4096;
pub const FRAG_COUNT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FragKey {
    pub client_id: [u8; 8],
    pub frag_id: u8,
}

struct FragEntry {
    data: Vec<Option<Vec<u8>>>,
    size: usize,
    len: usize,
    total: u8,
    deadline: Instant,
}

#[derive(Default)]
pub struct FragManager {
    m: Mutex<HashMap<FragKey, FragEntry>>,
}

impl FragManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn gc_locked(map: &mut HashMap<FragKey, FragEntry>, now: Instant) {
        map.retain(|_, e| e.deadline > now);
    }

    /// 官方 `Feed`：喂入一片，集齐时返回拼接后的整包。
    pub fn feed(&self, key: FragKey, frag_idx: u8, frag_n: u8, data: &[u8]) -> Option<Vec<u8>> {
        if frag_n < 2 {
            return None;
        }
        let now = Instant::now();
        let mut map = self.m.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut map, now);
        let mut entry = match map.remove(&key) {
            Some(e) if e.deadline > now => e,
            _ => {
                if map.len() >= FRAG_COUNT {
                    // 官方 `tryRemove` 扔掉 deadline 最早的那组
                    if let Some(oldest) =
                        map.iter().min_by_key(|(_, e)| e.deadline).map(|(k, _)| *k)
                    {
                        map.remove(&oldest);
                    }
                }
                FragEntry {
                    data: vec![None; frag_n as usize],
                    size: 0,
                    len: 0,
                    total: frag_n,
                    deadline: now + FRAG_TTL,
                }
            }
        };

        if frag_n != entry.total || frag_idx >= entry.total {
            map.insert(key, entry);
            return None;
        }
        if entry.data[frag_idx as usize].is_some() {
            map.insert(key, entry);
            return None;
        }
        if entry.size + data.len() > FRAG_SIZE {
            map.insert(key, entry);
            return None;
        }

        entry.data[frag_idx as usize] = Some(data.to_vec());
        entry.size += data.len();
        entry.len += 1;
        entry.deadline = now + FRAG_TTL;

        if entry.len < entry.total as usize {
            map.insert(key, entry);
            return None;
        }
        let mut out = Vec::with_capacity(entry.size);
        for d in entry.data.iter().flatten() {
            out.extend_from_slice(d);
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_in_order_and_rejects_dups() {
        let m = FragManager::new();
        let key = FragKey {
            client_id: [0xAA; 8],
            frag_id: 7,
        };
        assert!(m.feed(key, 1, 2, b"world").is_none());
        assert_eq!(
            m.feed(key, 0, 2, b"hello").as_deref(),
            Some(&b"helloworld"[..])
        );
        // 片号越界 / 总数不一致直接丢弃
        assert!(m.feed(key, 5, 2, b"x").is_none());
        assert!(m.feed(key, 0, 3, b"x").is_none());
        // 重复片：第一次喂进去后重复同一片不再计入，但也不会破坏已收集的组
        assert!(m.feed(key, 0, 2, b"a").is_none());
        assert!(m.feed(key, 0, 2, b"a").is_none());
    }

    #[test]
    fn enforces_total_size() {
        let m = FragManager::new();
        let key = FragKey {
            client_id: [1; 8],
            frag_id: 1,
        };
        assert!(m.feed(key, 0, 2, &vec![0u8; 4096]).is_none());
        assert!(m.feed(key, 1, 2, b"x").is_none());
    }
}
