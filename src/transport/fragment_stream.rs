//! 官方 `transport/internet/finalmask/fragment` 的 TCP mask 移植。
//!
//! 语义：**写侧**把数据切成若干段（每段长度取自 `lengths` 的区间随机、段数受 `maxSplit`
//! 限制），逐段写入并在段间按 `delays` 睡眠；读侧完全透传。`packets: "tlshello"` 时只处理
//! 连接上第一次写入且是 TLS 记录（首字节 22）的那个包，并按记录头里的长度重算每个分片；
//! 若 `delays` 只有一个 0（`mergeTlsHello`），则把各分片拼回一个 hello 一次性写出。
//!
//! 与官方一致的细节：分片后要重写 TLS 记录的 length 字段（`buff[3..5]`）；
//! `maxSplit > 0` 时最后一片强制补到结尾；`packets` 为空时对所有写都分片。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use std::future::Future;

use tokio::io::{AsyncRead, AsyncWrite};

/// 官方 `fragment.Config`（`FragmentMask.Build()` 之后的形态）。
#[derive(Clone, Debug)]
pub struct FragConfig {
    packets_from: i64,
    packets_to: i64,
    lengths: Vec<(i64, i64)>,
    delays: Vec<(i64, i64)>,
    max_split: (i64, i64),
}

fn rand_between(range: (i64, i64)) -> i64 {
    let (lo, hi) = if range.0 <= range.1 {
        range
    } else {
        (range.1, range.0)
    };
    if hi <= lo {
        return lo;
    }
    use rand::Rng as _;
    rand::thread_rng().gen_range(lo..=hi)
}

impl FragConfig {
    /// 官方 `infra/conf.FragmentMask.Build()`（含全部配置期报错文案）。
    pub fn from_settings(settings: Option<&serde_json::Value>) -> Result<Self, String> {
        let empty = serde_json::Map::new();
        let obj = match settings {
            None => &empty,
            Some(v) => v
                .as_object()
                .ok_or_else(|| "fragment settings must be an object".to_string())?,
        };
        let packets = obj
            .get("packets")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_lowercase();
        let (packets_from, packets_to) = match packets.as_str() {
            "tlshello" => (0i64, 1i64),
            "" => (0, 0),
            other => {
                let (from, to) = crate::finalmask_udp::parse_range_string(other)
                    // 官方这里走 `infra/conf.ParseRangeString`（不是 `Int32Range`），
                    // 失败文案是 `invalid range string: <原串>`。
                    .ok_or_else(|| {
                        format!("Invalid PacketsFrom > infra/conf: invalid range string: {other}")
                    })?;
                if from == 0 {
                    return Err("PacketsFrom can't be 0".to_string());
                }
                (from, to)
            }
        };

        let mut lengths: Vec<(i64, i64)> = Vec::new();
        if let Some(list) = obj
            .get("lengths")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
        {
            for item in list {
                lengths.push(crate::finalmask_udp::int32_range(item)?);
            }
        } else {
            lengths.push(match obj.get("length") {
                Some(v) => crate::finalmask_udp::int32_range(v)?,
                None => (0, 0),
            });
        }
        // 官方在 unmarshal 阶段先解析 maxSplit（RangeConfig），早于 lengths 的语义校验。
        let max_split = match obj.get("maxSplit") {
            Some(v) => crate::finalmask_udp::int32_range(v)?,
            None => (0, 0),
        };
        if lengths.last().map(|r| r.0) == Some(0) {
            return Err("last lengths entry min can't be 0".to_string());
        }

        let mut delays: Vec<(i64, i64)> = Vec::new();
        if let Some(list) = obj
            .get("delays")
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
        {
            for item in list {
                delays.push(crate::finalmask_udp::int32_range(item)?);
            }
        } else {
            delays.push(match obj.get("delay") {
                Some(v) => crate::finalmask_udp::int32_range(v)?,
                None => (0, 0),
            });
        }

        Ok(Self {
            packets_from,
            packets_to,
            lengths,
            delays,
            max_split,
        })
    }

    fn length_for_segment(&self, idx: usize) -> (i64, i64) {
        let last = self.lengths.len() - 1;
        self.lengths[idx.min(last)]
    }

    fn delay_for_segment(&self, idx: usize) -> (i64, i64) {
        let last = self.delays.len() - 1;
        self.delays[idx.min(last)]
    }

    /// `delays` 只有一个 0 → 把 TLS hello 的分片拼回一个包（官方 `mergeTlsHelloSegments`）。
    fn merge_tls_hello(&self) -> bool {
        self.delays.len() == 1 && self.delays[0].1 == 0
    }
}

/// 从 tcp mask 链里取 fragment 的运行期配置（配置期已由 `validate_mask_chain` 校验）。
pub fn from_mask_chain(chain: &[crate::config::MaskEntry]) -> Option<FragConfig> {
    chain
        .iter()
        .find(|e| e.kind == "fragment")
        .and_then(|e| FragConfig::from_settings(e.settings.as_ref()).ok())
}

struct WriteState {
    segs: Vec<Vec<u8>>,
    delays_ms: Vec<u64>,
    idx: usize,
    off: usize,
    total: usize,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

/// `finalmask.tcp.fragment` 的流包装（写侧分片 + 段间延时，读侧透传）。
pub struct FragStream<S> {
    inner: S,
    /// `None` 表示该连接没配 `finalmask.tcp.fragment`（原样透传）。
    cfg: Option<FragConfig>,
    count: u64,
    state: Option<WriteState>,
}

impl<S> FragStream<S> {
    pub fn new(inner: S, cfg: Option<FragConfig>) -> Self {
        Self {
            inner,
            cfg,
            count: 0,
            state: None,
        }
    }

    /// 官方 `fragmentConn.Write` 的分片计划；`None` 表示原样写。
    fn plan(&self, p: &[u8]) -> Option<(Vec<Vec<u8>>, Vec<u64>)> {
        let cfg = self.cfg.as_ref()?;
        let max_split = rand_between(cfg.max_split);
        let mut segs: Vec<Vec<u8>> = Vec::new();
        let mut delays: Vec<u64> = Vec::new();

        // tlshello：只看连接上第一次写入，且必须是 TLS 记录（22 = handshake）。
        if cfg.packets_from == 0 && cfg.packets_to == 1 {
            if self.count != 1 || p.len() <= 5 || p[0] != 22 {
                return None;
            }
            let record_len = 5 + ((p[3] as usize) << 8) + p[4] as usize;
            if p.len() < record_len {
                return None;
            }
            let data = &p[5..record_len];
            let merge = cfg.merge_tls_hello();
            let mut hello: Vec<u8> = Vec::new();
            let mut from = 0usize;
            let mut split = 0usize;
            loop {
                let to = {
                    let lr = cfg.length_for_segment(split);
                    let mut to = from + rand_between(lr) as usize;
                    if to > data.len() || (max_split > 0 && split as i64 + 1 >= max_split) {
                        to = data.len();
                    }
                    to
                };
                let l = to.saturating_sub(from);
                let mut seg = Vec::with_capacity(5 + l);
                seg.extend_from_slice(&p[..3]);
                seg.push((l >> 8) as u8);
                seg.push(l as u8);
                seg.extend_from_slice(&data[from..to]);
                if merge {
                    hello.extend_from_slice(&seg);
                } else {
                    let d = cfg.delay_for_segment(split);
                    let delay_ms = if d.1 > 0 {
                        rand_between(d).max(0) as u64
                    } else {
                        0
                    };
                    segs.push(seg);
                    delays.push(delay_ms);
                }
                from = to;
                split += 1;
                if from >= data.len() {
                    break;
                }
            }
            if merge && !hello.is_empty() {
                segs.push(hello);
                delays.push(0);
            }
            if p.len() > record_len {
                segs.push(p[record_len..].to_vec());
                delays.push(0);
            }
            return Some((segs, delays));
        }

        if cfg.packets_from != 0
            && ((self.count as i64) < cfg.packets_from || (self.count as i64) > cfg.packets_to)
        {
            return None;
        }

        let mut from = 0usize;
        let mut split = 0usize;
        loop {
            let to = {
                let lr = cfg.length_for_segment(split);
                let mut to = from + rand_between(lr).max(0) as usize;
                if to > p.len() || (max_split > 0 && split as i64 + 1 >= max_split) {
                    to = p.len();
                }
                to
            };
            // 长度区间可能是 0，必须至少推进一个字节，否则会死循环。
            let to = if to <= from {
                (from + 1).min(p.len())
            } else {
                to
            };
            segs.push(p[from..to].to_vec());
            let d = cfg.delay_for_segment(split);
            delays.push(if d.1 > 0 {
                rand_between(d).max(0) as u64
            } else {
                0
            });
            from = to;
            split += 1;
            if from >= p.len() {
                break;
            }
        }
        Some((segs, delays))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.state.is_none() {
            me.count += 1;
            match me.plan(buf) {
                None => return Pin::new(&mut me.inner).poll_write(cx, buf),
                Some((segs, _delays)) if segs.is_empty() => {
                    return Pin::new(&mut me.inner).poll_write(cx, buf)
                }
                Some((segs, delays)) => {
                    me.state = Some(WriteState {
                        segs,
                        delays_ms: delays,
                        idx: 0,
                        off: 0,
                        total: buf.len(),
                        sleep: None,
                    });
                }
            }
        }
        loop {
            let st = me.state.as_mut().expect("state set above");
            // 段间延时：官方是在写完一段之后 `Sleep(delay)`。
            if let Some(sleep) = st.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => st.sleep = None,
                }
            }
            if st.idx >= st.segs.len() {
                let total = st.total;
                me.state = None;
                return Poll::Ready(Ok(total));
            }
            let pending = {
                let seg = &st.segs[st.idx];
                let rest = &seg[st.off..];
                match Pin::new(&mut me.inner).poll_write(cx, rest) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "fragment segment write returned 0",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        st.off += n;
                        if st.off >= seg.len() {
                            let delay = st.delays_ms.get(st.idx).copied().unwrap_or(0);
                            st.idx += 1;
                            st.off = 0;
                            if delay > 0 {
                                st.sleep = Some(Box::pin(tokio::time::sleep(
                                    Duration::from_millis(delay),
                                )));
                            }
                        }
                        false
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => true,
                }
            };
            if pending {
                return Poll::Pending;
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(v: serde_json::Value) -> Result<FragConfig, String> {
        FragConfig::from_settings(Some(&v))
    }

    #[test]
    fn build_matches_official_validation() {
        // 空配置：packets 0/0，length 必须非 0。
        assert!(cfg(json!({"length": "5-10"})).is_ok());
        assert_eq!(
            cfg(json!({})).unwrap_err(),
            "last lengths entry min can't be 0"
        );
        assert_eq!(
            cfg(json!({"packets": "tlshello", "length": "0-10"})).unwrap_err(),
            "last lengths entry min can't be 0"
        );
        // packets 非 tlshello/空：走 ParseRangeString，from==0 被拒。
        assert_eq!(
            cfg(json!({"packets": "1-3", "length": "5-10"}))
                .unwrap()
                .packets_from,
            1
        );
        assert_eq!(
            cfg(json!({"packets": "0-3", "length": "5-10"})).unwrap_err(),
            "PacketsFrom can't be 0"
        );
        assert_eq!(
            cfg(json!({"packets": "abc", "length": "5-10"})).unwrap_err(),
            "Invalid PacketsFrom > infra/conf: invalid range string: abc"
        );
        // lengths 数组最后一项 min 为 0 → 同样拒绝。
        assert_eq!(
            cfg(json!({"lengths": ["10-20", "0-5"]})).unwrap_err(),
            "last lengths entry min can't be 0"
        );
    }

    #[test]
    fn plan_splits_tls_hello_and_rewrites_record_lengths() {
        // delay 非 0 才逐片写（delay 只有一个 0 时官方走 merge 分支，拼成一个包）。
        let c = cfg(json!({
            "packets": "tlshello",
            "length": "100-100",
            "delay": "1-1"
        }))
        .unwrap();
        let mut s = FragStream::new(tokio::io::empty(), Some(c));
        // 构造一个 205 字节的 TLS 记录：5 字节头 + 200 字节内容。
        let mut rec = vec![22u8, 3, 1, 0, 200];
        rec.extend((0..200).map(|i| i as u8));
        s.count = 1;
        let (segs, delays) = s.plan(&rec).unwrap();
        // 200 字节按 100 切成 2 段，每段头都带上原记录头 + 新的 length。
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0][..5], [22, 3, 1, 0, 100]);
        assert_eq!(segs[1][..5], [22, 3, 1, 0, 100]);
        assert_eq!(segs[0].len(), 105);
        assert!(delays.iter().all(|d| *d == 1));
    }

    #[test]
    fn merge_tls_hello_keeps_one_packet() {
        let c = cfg(json!({
            "packets": "tlshello",
            "length": "40-40",
            "delays": ["0-0"]
        }))
        .unwrap();
        assert!(c.merge_tls_hello());
        let mut s = FragStream::new(tokio::io::empty(), Some(c));
        let mut rec = vec![22u8, 3, 1, 0, 80];
        rec.extend((0..80).map(|_| 7u8));
        s.count = 1;
        let (segs, _) = s.plan(&rec).unwrap();
        // merge 分支：各分片（含各自的 5 字节记录头）拼成一个包一次写出。
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].len(), 2 * (5 + 40));
        assert_eq!(segs[0][..5], [22, 3, 1, 0, 40]);
        assert_eq!(segs[0][45..50], [22, 3, 1, 0, 40]);
    }

    #[test]
    fn plain_split_respects_max_split_and_packet_window() {
        let c = cfg(json!({
            "packets": "2-3",
            "length": "10-10",
            "maxSplit": 4,
            "delay": "0-0"
        }))
        .unwrap();
        let mut s = FragStream::new(tokio::io::empty(), Some(c));
        s.count = 1; // 不在 2..=3 窗口 → 原样写。
        assert!(s.plan(&[0u8; 40]).is_none());
        s.count = 2;
        let (segs, _) = s.plan(&[0u8; 40]).unwrap();
        assert!(segs.len() <= 4);
        assert_eq!(segs.iter().map(|s| s.len()).sum::<usize>(), 40);
    }
}
