//! 官方 `xdns/resp.go` 的 `SendManager`：服务端按客户端 ID 暂存「还没作为应答发出去」的包。

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SEND_TTL: Duration = Duration::from_secs(4);
const QUEUE_LEN: usize = 128;

struct SendInfo {
    stash: Vec<Vec<u8>>,
    ch: VecDeque<Vec<u8>>,
    deadline: Instant,
}

#[derive(Default)]
pub struct SendManager {
    m: Mutex<HashMap<[u8; 8], SendInfo>>,
}

/// 取出的发送槽：`queue` 是整包队列，`stash` 是上一轮装不下而暂存的包。
pub struct SendSlot {
    pub queue: Vec<Vec<u8>>,
    pub stash: Vec<Vec<u8>>,
}

impl SendManager {
    pub fn new() -> Self {
        Self::default()
    }

    fn gc_locked(map: &mut HashMap<[u8; 8], SendInfo>, now: Instant) {
        map.retain(|_, i| i.deadline > now);
    }

    /// 官方 `Push`：上层写回一个包（队列满 128 时丢弃）。
    pub fn push(&self, id: [u8; 8], p: Vec<u8>) {
        let now = Instant::now();
        let mut map = self.m.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut map, now);
        let info = map.entry(id).or_insert_with(|| SendInfo {
            stash: Vec::new(),
            ch: VecDeque::new(),
            deadline: now + SEND_TTL,
        });
        if info.ch.len() >= QUEUE_LEN {
            return;
        }
        info.ch.push_back(p);
        info.deadline = now + SEND_TTL;
    }

    /// 官方 `Stash`：这一轮装不下、留到下一次应答再发。
    pub fn stash(&self, id: [u8; 8], p: Vec<u8>) {
        let now = Instant::now();
        let mut map = self.m.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut map, now);
        if let Some(info) = map.get_mut(&id) {
            if info.stash.is_empty() {
                info.stash.push(p);
            }
            info.deadline = now + SEND_TTL;
        }
    }

    /// 官方 `Pop`：取走该客户端当前的待发队列与 stash（并把 deadline 续上）。
    pub fn pop(&self, id: [u8; 8]) -> SendSlot {
        let now = Instant::now();
        let mut map = self.m.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_locked(&mut map, now);
        let info = map.entry(id).or_insert_with(|| SendInfo {
            stash: Vec::new(),
            ch: VecDeque::new(),
            deadline: now + SEND_TTL,
        });
        info.deadline = now + SEND_TTL;
        SendSlot {
            queue: info.ch.drain(..).collect(),
            stash: std::mem::take(&mut info.stash),
        }
    }

    /// 把「装了但还没发」的包放回队首（官方用独立 stash 通道，这里用队首等价）。
    pub fn put_front(&self, id: [u8; 8], p: Vec<u8>) {
        let mut map = self.m.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(info) = map.get_mut(&id) {
            info.ch.push_front(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_pop_stash_cycle() {
        let m = SendManager::new();
        let id = [9u8; 8];
        m.push(id, b"a".to_vec());
        m.push(id, b"b".to_vec());
        let slot = m.pop(id);
        assert_eq!(slot.queue, vec![b"a".to_vec(), b"b".to_vec()]);
        assert!(slot.stash.is_empty());
        m.stash(id, b"c".to_vec());
        m.stash(id, b"d".to_vec());
        let slot = m.pop(id);
        assert!(slot.queue.is_empty());
        assert_eq!(slot.stash, vec![b"c".to_vec()]); // stash 容量 1
        m.put_front(id, b"e".to_vec());
        assert_eq!(m.pop(id).queue, vec![b"e".to_vec()]);
    }
}
