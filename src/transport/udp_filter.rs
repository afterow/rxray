//! `finalmask.filter` 的包级实现（官方 `filter.packetConn.Refresh/ReadFrom`）。
//!
//! 官方在 udp 链上包 `ListenPacket`：`ReadFrom` 循环读到被拒来源的包就丢掉、继续读。
//! 这里在 quinn 的 `AsyncUdpSocket` 上做同样的事——被拒来源的 QUIC 包根本不会进入 quinn。
//!
//! 一次 `poll_recv` 可能读到多个数据报（`meta` 里有多个条目），所以要按条过滤、
//! 把保留的条目压到前面：数据仍在调用方给的 `bufs` 里，只需搬字节 + 搬 `RecvMeta`。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use crate::maskfilter::MaskFilter;

#[derive(Debug)]
pub struct FilteredSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    filter: Arc<MaskFilter>,
}

impl FilteredSocket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, filter: Arc<MaskFilter>) -> Arc<Self> {
        Arc::new(Self { inner, filter })
    }
}

/// 把 `meta[..n]` 里被拒的条目剔掉，返回保留条数；数据字节同步搬到前面的槽位。
fn retain_allowed(
    bufs: &mut [std::io::IoSliceMut<'_>],
    meta: &mut [RecvMeta],
    n: usize,
    filter: &MaskFilter,
) -> usize {
    let mut kept = 0usize;
    for i in 0..n {
        if filter.rejects(meta[i].addr.ip()) {
            continue;
        }
        if kept != i {
            let len = meta[i].len;
            if kept < bufs.len()
                && i < bufs.len()
                && len <= bufs[kept].len()
                && len <= bufs[i].len()
            {
                // 先拷到临时缓冲，避免同时可变/不可变借用两个 IoSliceMut。
                let tmp: Vec<u8> = bufs[i][..len].to_vec();
                bufs[kept][..len].copy_from_slice(&tmp);
            }
        }
        meta[kept] = meta[i];
        kept += 1;
    }
    kept
}

impl AsyncUdpSocket for FilteredSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    let kept = retain_allowed(bufs, meta, n, &self.filter);
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                    // 整批都被拒：与官方 `ReadFrom` 的循环一致，继续等下一批。
                }
                other => return other,
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn meta(addr: &str, len: usize) -> RecvMeta {
        RecvMeta {
            len,
            stride: len,
            addr: addr.parse::<SocketAddr>().unwrap(),
            dst_ip: None,
            ecn: None,
        }
    }

    fn bufs_for(n: usize, len: usize) -> Vec<std::io::IoSliceMut<'static>> {
        // 测试里泄漏固定长度的小缓冲，避免生命周期纠缠。
        (0..n)
            .map(|i| {
                let b: &'static mut [u8] = Box::leak(vec![i as u8; len].into_boxed_slice());
                std::io::IoSliceMut::new(b)
            })
            .collect()
    }

    #[test]
    fn drops_blocked_and_keeps_rest() {
        let f = MaskFilter::from_settings(Some(&serde_json::json!({
            "blockedSourceIPs": ["10.0.0.0/8"]
        })))
        .unwrap()
        .unwrap();
        let mut bufs = bufs_for(3, 8);
        let mut metas = vec![
            meta("10.1.2.3:9", 4),
            meta("127.0.0.1:9", 5),
            meta("10.9.9.9:9", 6),
        ];
        let kept = retain_allowed(&mut bufs, &mut metas, 3, &f);
        assert_eq!(kept, 1, "只该留下 127.0.0.1 那一条");
        assert_eq!(metas[0].addr.ip().to_string(), "127.0.0.1");
        assert_eq!(metas[0].len, 5);
        assert_eq!(&bufs[0][..5], &[1u8; 5], "保留条目的字节要搬到第一个槽位");
    }

    #[test]
    fn keeps_everything_when_not_blocked() {
        let f = MaskFilter::from_settings(Some(&serde_json::json!({
            "allowedSourceIPs": ["127.0.0.0/8"]
        })))
        .unwrap()
        .unwrap();
        let mut bufs = bufs_for(2, 8);
        let mut metas = vec![meta("127.0.0.1:9", 3), meta("127.0.0.2:9", 4)];
        assert_eq!(retain_allowed(&mut bufs, &mut metas, 2, &f), 2);
        assert_eq!(metas[1].len, 4);
        assert_eq!(&bufs[1][..4], &[1u8; 4], "未搬动时原槽位内容不变");
    }
}
