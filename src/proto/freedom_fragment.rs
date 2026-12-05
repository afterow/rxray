//! freedom 出站的 TCP 分段发送（官方 `proxy/freedom/freedom.go` 的 `FragmentWriter`）。
//!
//! 官方在 `freedom.Config.Fragment` 非空时把上行 `buf.Writer` 换成 `FragmentWriter`：
//! - `packets: "tlshello"`（`PacketsFrom=0, PacketsTo=1`）：只处理第一条写、且必须是
//!   TLS handshake（首字节 `0x16`），按 TLS record 边界重组 record 头逐段发出；
//! - `packets: ""`（`0,0`）：每条写都切；
//! - `packets: "a-b"`：只在第 a..=b 条写上切。
//!   每段长度在 `[lengthMin, lengthMax]` 里随机，段数上限 `[maxSplitMin, maxSplitMax]`，
//!   段间隔在 `[intervalMin, intervalMax]` 毫秒随机。
//!
//! rxray 的写路径是异步的，所以这里把「等待间隔」做成 `tokio::time::Sleep`，在
//! `poll_write` 里用 waker 推动；一次 `poll_write` 只有在**整块数据的分段全部发出**后
//! 才返回 `Ready(Ok(len))`，期间返回 `Pending`（此时 `accepted` 记住已拷贝的字节数，
//! 避免调用方重传同一 buf 时重复切分）。

use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncWrite, ReadBuf};

/// 官方 `freedom.Fragment` 的数值形态（`uint64`，与 Go 的转换保持一致）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FragmentCfg {
    pub packets_from: u64,
    pub packets_to: u64,
    pub length_min: u64,
    pub length_max: u64,
    pub interval_min: u64,
    pub interval_max: u64,
    pub max_split_min: u64,
    pub max_split_max: u64,
}

/// 官方 `crypto.RandBetween`：闭区间 `[from, to]`，`d <= 1` 时直接返回 `from`。
pub fn rand_between(from: i64, to: i64) -> i64 {
    use rand::Rng;
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let d = to - from;
    if d == 0 || d == 1 {
        return from;
    }
    from + rand::thread_rng().gen_range(0..d)
}

pub struct FragmentWriter<W> {
    inner: W,
    cfg: FragmentCfg,
    /// 第几次 `poll_write`（官方 `FragmentWriter.count`）。
    count: u64,
    /// 待发出的段。
    queue: std::collections::VecDeque<Vec<u8>>,
    /// 当前段 + 已写偏移。
    cur: Option<(Vec<u8>, usize)>,
    /// 段间等待。
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// 上一轮已切分但还没回报给调用方的字节数。
    accepted: usize,
}

impl<W> FragmentWriter<W> {
    pub fn new(inner: W, cfg: FragmentCfg) -> Self {
        Self {
            inner,
            cfg,
            count: 0,
            queue: std::collections::VecDeque::new(),
            cur: None,
            sleep: None,
            accepted: 0,
        }
    }
}

impl<W: AsyncWrite + Unpin> FragmentWriter<W> {
    pub fn config(&self) -> &FragmentCfg {
        &self.cfg
    }

    /// 官方 tlshello 分支：返回 `None` 表示这条写不切（`count != 1`、非 TLS handshake、
    /// record 长度不足）。
    fn tls_record(&self, buf: &[u8]) -> Option<usize> {
        if self.count != 1 || buf.len() <= 5 || buf[0] != 22 {
            return None;
        }
        let record_len = 5 + (((buf[3] as usize) << 8) | buf[4] as usize);
        if buf.len() < record_len {
            return None;
        }
        Some(record_len)
    }

    fn split_plain(&self, buf: &[u8]) -> Vec<Vec<u8>> {
        let max_split = rand_between(self.cfg.max_split_min as i64, self.cfg.max_split_max as i64);
        let mut out = Vec::new();
        let mut from = 0usize;
        let mut split_num: i64 = 0;
        loop {
            let mut to = from
                + rand_between(self.cfg.length_min as i64, self.cfg.length_max as i64) as usize;
            split_num += 1;
            if to > buf.len() || (max_split > 0 && split_num >= max_split) {
                to = buf.len();
            }
            out.push(buf[from..to].to_vec());
            from = to;
            if from >= buf.len() {
                return out;
            }
        }
    }

    /// 官方 tlshello：只切 record 里的 handshake 载荷，record 头按段重写；record 之后的
    /// 尾巴整段追加。
    fn split_tls(&self, buf: &[u8], record_len: usize) -> Vec<Vec<u8>> {
        let data = &buf[5..record_len];
        let max_split = rand_between(self.cfg.max_split_min as i64, self.cfg.max_split_max as i64);
        let mut out = Vec::new();
        let mut from = 0usize;
        let mut split_num: i64 = 0;
        loop {
            let mut to = from
                + rand_between(self.cfg.length_min as i64, self.cfg.length_max as i64) as usize;
            split_num += 1;
            if to > data.len() || (max_split > 0 && split_num >= max_split) {
                to = data.len();
            }
            let l = to - from;
            let mut seg = Vec::with_capacity(5 + l);
            seg.extend_from_slice(&buf[..3]);
            seg.push((l >> 8) as u8);
            seg.push(l as u8);
            seg.extend_from_slice(&data[from..to]);
            out.push(seg);
            from = to;
            if from >= data.len() {
                break;
            }
        }
        if buf.len() > record_len {
            out.push(buf[record_len..].to_vec());
        }
        out
    }

    fn start_sleep(&mut self) {
        if self.cfg.interval_min == 0 && self.cfg.interval_max == 0 {
            return;
        }
        let ms =
            rand_between(self.cfg.interval_min as i64, self.cfg.interval_max as i64).max(0) as u64;
        self.sleep = Some(Box::pin(tokio::time::sleep(
            std::time::Duration::from_millis(ms),
        )));
    }

    /// 把队列推到底；返回 `Ready(Ok(accepted))` 时整块已写完。
    fn pump(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            if let Some(s) = self.sleep.as_mut() {
                match s.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(_) => self.sleep = None,
                }
            }
            if let Some((seg, off)) = self.cur.as_mut() {
                match Pin::new(&mut self.inner).poll_write(cx, &seg[*off..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "fragment segment write returned 0",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        *off += n;
                        if *off == seg.len() {
                            self.cur = None;
                            self.start_sleep();
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            match self.queue.pop_front() {
                Some(seg) => self.cur = Some((seg, 0)),
                None => {
                    let n = self.accepted;
                    self.accepted = 0;
                    return Poll::Ready(Ok(n));
                }
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for FragmentWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.accepted == 0 {
            self.count += 1;
            let tls = if self.cfg.packets_from == 0 && self.cfg.packets_to == 1 {
                self.tls_record(buf)
            } else {
                None
            };
            let segments = if let Some(record_len) = tls {
                Some(self.split_tls(buf, record_len))
            } else if self.cfg.packets_from == 0 && self.cfg.packets_to == 1 {
                // tlshello 但这条写不是首条 TLS handshake：官方原样直写。
                None
            } else if self.cfg.packets_from != 0
                && (self.count < self.cfg.packets_from || self.count > self.cfg.packets_to)
            {
                None
            } else {
                Some(self.split_plain(buf))
            };
            match segments {
                None => return Pin::new(&mut self.inner).poll_write(cx, buf),
                Some(segs) => {
                    self.queue.extend(segs);
                    self.accepted = buf.len();
                }
            }
        }
        self.pump(cx)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.pump(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.pump(cx) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<W: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FragmentWriter<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(packets: &str, len: (u64, u64), interval: (u64, u64), split: (u64, u64)) -> FragmentCfg {
        let (pf, pt) = match packets {
            "tlshello" => (0, 1),
            "" => (0, 0),
            _ => (1, 1),
        };
        FragmentCfg {
            packets_from: pf,
            packets_to: pt,
            length_min: len.0,
            length_max: len.1,
            interval_min: interval.0,
            interval_max: interval.1,
            max_split_min: split.0,
            max_split_max: split.1,
        }
    }

    fn writer(cfg: FragmentCfg) -> FragmentWriter<Vec<u8>> {
        FragmentWriter::new(Vec::new(), cfg)
    }

    /// 固定长度分段：每段不超过 length_max，拼起来与原文一致。
    #[test]
    fn plain_split_covers_the_whole_payload() {
        let c = cfg("", (100, 100), (0, 0), (0, 0));
        let w = writer(c);
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let segs = w.split_plain(&data);
        assert_eq!(segs.iter().map(|s| s.len()).sum::<usize>(), data.len());
        assert!(segs.iter().all(|s| s.len() <= 100 && !s.is_empty()));
        assert_eq!(segs.concat(), data);
    }

    /// `maxSplit` 达上限后剩余一次写完（官方 `to = len(b)` 的语义）。
    #[test]
    fn max_split_flushes_the_remainder() {
        let c = cfg("", (10, 10), (0, 0), (3, 3));
        let w = writer(c);
        let data: Vec<u8> = (0..100u8).collect();
        let segs = w.split_plain(&data);
        assert_eq!(segs.len(), 3);
        assert_eq!(segs[0].len(), 10);
        assert_eq!(segs[1].len(), 10);
        assert_eq!(segs[2].len(), 80);
        assert_eq!(segs.concat(), data);
    }

    /// tlshello：只切 record 的 handshake 载荷，record 头按段重写，record 尾巴整段追加。
    #[test]
    fn tlshello_rewrites_record_headers() {
        let c = cfg("tlshello", (20, 20), (0, 0), (0, 0));
        let w = writer(c);
        let body: Vec<u8> = (0..100u8).collect();
        let mut record = vec![0x16, 0x03, 0x01, 0x00, body.len() as u8];
        record.extend_from_slice(&body);
        record.extend_from_slice(b"tail");
        let segs = w.split_tls(&record, 5 + body.len());
        assert_eq!(segs.len(), 5 + 1);
        for seg in &segs[..5] {
            assert_eq!(&seg[..3], &[0x16, 0x03, 0x01]);
            assert_eq!(seg.len(), 5 + 20);
            let l = ((seg[3] as usize) << 8) | seg[4] as usize;
            assert_eq!(l, 20);
        }
        assert_eq!(segs[5], b"tail");
        let mut rebuilt = Vec::new();
        for seg in &segs[..5] {
            rebuilt.extend_from_slice(&seg[5..]);
        }
        assert_eq!(rebuilt, body);
    }

    /// 异步写：一次 `poll_write` 完成全部分段，输出与输入逐字节一致（只是被切成了多段）。
    #[tokio::test]
    async fn async_write_emits_fragmented_bytes() {
        use tokio::io::AsyncWriteExt as _;
        let c = cfg("", (7, 7), (0, 0), (0, 0));
        let mut w = FragmentWriter::new(Vec::new(), c);
        let data: Vec<u8> = (0..70u8).collect();
        w.write_all(&data).await.unwrap();
        w.flush().await.unwrap();
        assert_eq!(w.inner, data);
    }
}
