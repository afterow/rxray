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

    fn key(id: u8, frag: u8) -> FragKey {
        FragKey {
            client_id: [id; 8],
            frag_id: frag,
        }
    }

    fn entry_count(m: &FragManager) -> usize {
        m.m.lock().unwrap().len()
    }

    #[test]
    fn rejects_single_fragment_requests_without_state() {
        let m = FragManager::new();
        assert!(m.feed(key(1, 1), 0, 1, b"x").is_none(), "frag_n=1 不重组");
        assert!(m.feed(key(1, 2), 0, 0, b"x").is_none(), "frag_n=0 不重组");
        assert_eq!(entry_count(&m), 0, "被拒的请求不应留下状态");
    }

    #[test]
    fn accepts_exact_size_budget_and_rejects_overflow() {
        let m = FragManager::new();
        let k = key(2, 1);
        assert!(m.feed(k, 0, 2, &vec![9u8; FRAG_SIZE - 1]).is_none());
        let out = m.feed(k, 1, 2, &[1u8]).expect("合计恰好 4096 应拼出整包");
        assert_eq!(out.len(), FRAG_SIZE);
        assert_eq!(out[FRAG_SIZE - 1], 1);

        // 4096 + 1 超限：第二片被拒，组停留在只收到 1 片的状态。
        let k2 = key(2, 2);
        assert!(m.feed(k2, 0, 2, &vec![0u8; FRAG_SIZE]).is_none());
        assert!(m.feed(k2, 1, 2, &[1u8]).is_none());
    }

    #[test]
    fn empty_fragments_assemble_to_empty_packet() {
        let m = FragManager::new();
        let k = key(3, 1);
        assert!(m.feed(k, 0, 2, b"").is_none());
        let out = m.feed(k, 1, 2, b"");
        assert_eq!(out.as_deref(), Some(&b""[..]));
    }

    #[test]
    fn keys_are_isolated() {
        let m = FragManager::new();
        let (a, b) = (key(4, 1), key(4, 2));
        assert!(m.feed(a, 0, 2, b"aa").is_none());
        assert!(m.feed(b, 0, 2, b"bb").is_none());
        assert_eq!(m.feed(a, 1, 2, b"AA").as_deref(), Some(&b"aaAA"[..]));
        assert_eq!(m.feed(b, 1, 2, b"BB").as_deref(), Some(&b"bbBB"[..]));
    }

    #[test]
    fn expired_entry_is_discarded_on_next_feed() {
        let m = FragManager::new();
        let k = key(5, 1);
        assert!(m.feed(k, 0, 2, b"old").is_none());
        // 手工把 deadline 拨到过去，模拟超过 4s TTL。
        {
            let mut map = m.m.lock().unwrap();
            map.get_mut(&k).unwrap().deadline = Instant::now() - Duration::from_millis(1);
        }
        // 过期组被清掉，第二片重新开一组（只剩 1 片，不会完成）。
        assert!(m.feed(k, 1, 2, b"new").is_none());
        assert_eq!(entry_count(&m), 1);
        assert_eq!(m.feed(k, 0, 2, b"new0").as_deref(), Some(&b"new0new"[..]));
    }

    #[test]
    fn accepted_fragment_refreshes_deadline() {
        let m = FragManager::new();
        let k = key(6, 1);
        assert!(m.feed(k, 0, 3, b"a").is_none());
        let first = m.m.lock().unwrap().get(&k).unwrap().deadline;
        std::thread::sleep(Duration::from_millis(2));
        // 总数不一致被拒，不续期。
        assert!(m.feed(k, 1, 2, b"b").is_none());
        let after_reject = m.m.lock().unwrap().get(&k).unwrap().deadline;
        assert_eq!(after_reject, first, "被拒的片不应续期");
        // 正常收到第 2 片（3 片未集齐），应续期。
        assert!(m.feed(k, 1, 3, b"b").is_none());
        let after_accept = m.m.lock().unwrap().get(&k).unwrap().deadline;
        assert!(after_accept > first, "被接受的片应续期");
        assert_eq!(m.feed(k, 2, 3, b"c").as_deref(), Some(&b"abc"[..]));
    }

    #[test]
    fn evicts_oldest_group_when_at_capacity() {
        let m = FragManager::new();
        // 塞满 FRAG_COUNT 组互不相干的半包。
        for i in 0..FRAG_COUNT {
            let k = FragKey {
                client_id: (i as u64).to_be_bytes(),
                frag_id: 1,
            };
            assert!(m.feed(k, 0, 2, b"x").is_none());
        }
        assert_eq!(entry_count(&m), FRAG_COUNT);
        // 再来一组新的：容量满，丢 deadline 最早的一组，总数不增长。
        let extra = FragKey {
            client_id: u64::MAX.to_be_bytes(),
            frag_id: 1,
        };
        assert!(m.feed(extra, 0, 2, b"y").is_none());
        assert_eq!(entry_count(&m), FRAG_COUNT, "满额后淘汰一组，长度保持上限");
        // 新组本身仍然可用。
        assert_eq!(m.feed(extra, 1, 2, b"Y").as_deref(), Some(&b"yY"[..]));
    }
}
