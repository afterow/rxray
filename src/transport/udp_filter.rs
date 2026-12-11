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

    /// 空名单时 `from_settings` 返回 `None`（无过滤层），所以这里始终给至少一条网段。
    fn block_filter(list: &[&str]) -> MaskFilter {
        MaskFilter::from_settings(Some(&serde_json::json!({
            "blockedSourceIPs": list
        })))
        .unwrap()
        .unwrap()
    }

    #[test]
    fn retain_allowed_handles_zero_and_all_rejected() {
        let f = block_filter(&["10.0.0.0/8"]);
        let mut bufs = bufs_for(2, 8);
        let mut metas = vec![meta("10.0.0.1:9", 3), meta("10.0.0.2:9", 3)];
        assert_eq!(
            retain_allowed(&mut bufs, &mut metas, 0, &f),
            0,
            "n=0 不看任何条目"
        );
        assert_eq!(
            retain_allowed(&mut bufs, &mut metas, 2, &f),
            0,
            "全被拒时保留 0 条"
        );
        assert_eq!(metas[1].len, 3, "被拒条目的 meta 保持原样");
    }

    #[test]
    fn retain_allowed_only_considers_first_n() {
        let f = block_filter(&["10.0.0.0/8"]);
        let mut bufs = bufs_for(3, 8);
        let mut metas = vec![
            meta("127.0.0.1:9", 2),
            meta("10.0.0.5:9", 2),
            meta("127.0.0.2:9", 2),
        ];
        // n=1 时后两条不参与，即使第二条会被拒。
        assert_eq!(retain_allowed(&mut bufs, &mut metas, 1, &f), 1);
        assert_eq!(metas[0].addr.ip().to_string(), "127.0.0.1");
    }

    #[test]
    fn retain_allowed_keeps_order_and_bytes() {
        let f = block_filter(&["192.168.0.0/16"]);
        let mut bufs = bufs_for(4, 8);
        let mut metas = vec![
            meta("192.168.1.1:9", 3),
            meta("127.0.0.1:9", 4),
            meta("192.168.2.2:9", 5),
            meta("8.8.8.8:9", 6),
        ];
        let kept = retain_allowed(&mut bufs, &mut metas, 4, &f);
        assert_eq!(kept, 2);
        assert_eq!(metas[0].addr.ip().to_string(), "127.0.0.1");
        assert_eq!(metas[1].addr.ip().to_string(), "8.8.8.8");
        assert_eq!(&bufs[0][..4], &[1u8; 4], "第二条的字节搬到槽位 0");
        assert_eq!(&bufs[1][..6], &[3u8; 6], "第四条的字节搬到槽位 1");
    }

    #[test]
    fn retain_allowed_survives_length_mismatch() {
        let f = block_filter(&["10.0.0.0/8"]);
        let mut bufs = bufs_for(2, 4);
        // 保留条目声明 9 字节，超出两个槽位容量：只搬 meta，不拷贝字节、不 panic。
        let mut metas = vec![meta("10.0.0.1:9", 4), meta("127.0.0.1:9", 9)];
        let kept = retain_allowed(&mut bufs, &mut metas, 2, &f);
        assert_eq!(kept, 1);
        assert_eq!(metas[0].len, 9);
        assert_eq!(&bufs[0][..4], &[0u8; 4], "容量不足时不搬字节");
    }

    #[test]
    fn retain_allowed_survives_more_metas_than_bufs() {
        let f = block_filter(&["10.0.0.0/8"]);
        let mut bufs = bufs_for(1, 8);
        // 3 条 meta 只有 1 个槽位：越界条目不能触发索引 panic。
        let mut metas = vec![
            meta("127.0.0.1:9", 2),
            meta("10.0.0.1:9", 2),
            meta("127.0.0.2:9", 2),
        ];
        let kept = retain_allowed(&mut bufs, &mut metas, 3, &f);
        assert_eq!(kept, 2);
        assert_eq!(metas[0].addr.ip().to_string(), "127.0.0.1");
        assert_eq!(metas[1].addr.ip().to_string(), "127.0.0.2");
    }

    // ---- AsyncUdpSocket 委托与 poll_recv 重试 ----

    #[derive(Debug)]
    struct FakePoller;

    impl UdpPoller for FakePoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 每次 `poll_recv` 弹出一批预置数据报；批次耗尽后返回 Pending。
    #[derive(Debug)]
    struct FakeSocket {
        batches: std::sync::Mutex<Vec<Vec<(SocketAddr, usize)>>>,
        fail: std::sync::atomic::AtomicBool,
        sends: std::sync::atomic::AtomicUsize,
        local: SocketAddr,
    }

    impl FakeSocket {
        fn new(batches: Vec<Vec<(SocketAddr, usize)>>) -> Arc<Self> {
            Arc::new(Self {
                batches: std::sync::Mutex::new(batches),
                fail: std::sync::atomic::AtomicBool::new(false),
                sends: std::sync::atomic::AtomicUsize::new(0),
                local: "0.0.0.0:12345".parse().unwrap(),
            })
        }
    }

    impl AsyncUdpSocket for FakeSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(FakePoller)
        }

        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Poll::Ready(Err(io::Error::other("boom")));
            }
            let next = {
                let mut q = self.batches.lock().unwrap();
                if q.is_empty() {
                    None
                } else {
                    Some(q.remove(0))
                }
            };
            match next {
                None => Poll::Pending,
                Some(batch) => {
                    for (i, (addr, len)) in batch.iter().enumerate() {
                        if i >= bufs.len() || i >= meta.len() {
                            break;
                        }
                        let len = (*len).min(bufs[i].len());
                        bufs[i][..len].fill(i as u8);
                        meta[i] = meta_of(*addr, len);
                    }
                    Poll::Ready(Ok(batch.len()))
                }
            }
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }

        fn max_transmit_segments(&self) -> usize {
            3
        }

        fn max_receive_segments(&self) -> usize {
            7
        }

        fn may_fragment(&self) -> bool {
            false
        }
    }

    fn meta_of(addr: SocketAddr, len: usize) -> RecvMeta {
        RecvMeta {
            len,
            stride: len,
            addr,
            dst_ip: None,
            ecn: None,
        }
    }

    fn noop_cx() -> Context<'static> {
        use std::task::{RawWaker, RawWakerVTable, Waker};
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        Context::from_waker(Box::leak(Box::new(waker)))
    }

    #[test]
    fn delegates_socket_properties_and_send() {
        let inner = FakeSocket::new(vec![]);
        let sock = FilteredSocket::new(inner.clone(), Arc::new(block_filter(&["203.0.113.0/24"])));

        assert!(sock.local_addr().is_ok());
        assert_eq!(sock.local_addr().unwrap().to_string(), "0.0.0.0:12345");
        assert_eq!(sock.max_transmit_segments(), 3);
        assert_eq!(sock.max_receive_segments(), 7);
        assert!(!sock.may_fragment());

        let transmit = Transmit {
            destination: "127.0.0.1:9".parse().unwrap(),
            ecn: None,
            contents: &[],
            segment_size: None,
            src_ip: None,
        };
        sock.try_send(&transmit).unwrap();
        assert_eq!(
            inner.sends.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "try_send 应透传给内层"
        );
        let _poller = sock.clone().create_io_poller();
    }

    #[test]
    fn poll_recv_skips_fully_rejected_batch() {
        let inner = FakeSocket::new(vec![
            vec![("10.0.0.1:9".parse().unwrap(), 4)], // 整批被拒
            vec![
                ("10.0.0.2:9".parse().unwrap(), 4), // 混合批
                ("127.0.0.1:9".parse().unwrap(), 3),
            ],
        ]);
        let sock = FilteredSocket::new(inner, Arc::new(block_filter(&["10.0.0.0/8"])));
        let mut bufs = bufs_for(4, 8);
        let mut metas = vec![meta_of("0.0.0.0:0".parse().unwrap(), 0); 4];
        let mut cx = noop_cx();
        match sock.poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Ready(Ok(n)) => {
                assert_eq!(n, 1, "整批被拒后应继续读下一批");
                assert_eq!(metas[0].addr.ip().to_string(), "127.0.0.1");
                assert_eq!(metas[0].len, 3);
                assert_eq!(&bufs[0][..3], &[1u8; 3], "混合批里保留项是第 2 条");
            }
            other => panic!("应返回 Ready(Ok)：{other:?}"),
        }
    }

    #[test]
    fn poll_recv_returns_pending_when_inner_has_nothing() {
        let sock = FilteredSocket::new(
            FakeSocket::new(vec![]),
            Arc::new(block_filter(&["203.0.113.0/24"])),
        );
        let mut bufs = bufs_for(1, 8);
        let mut metas = vec![meta_of("0.0.0.0:0".parse().unwrap(), 0)];
        let mut cx = noop_cx();
        assert!(sock.poll_recv(&mut cx, &mut bufs, &mut metas).is_pending());
    }

    #[test]
    fn poll_recv_propagates_inner_error() {
        let inner = FakeSocket::new(vec![]);
        inner.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let sock = FilteredSocket::new(inner, Arc::new(block_filter(&["203.0.113.0/24"])));
        let mut bufs = bufs_for(1, 8);
        let mut metas = vec![meta_of("0.0.0.0:0".parse().unwrap(), 0)];
        let mut cx = noop_cx();
        match sock.poll_recv(&mut cx, &mut bufs, &mut metas) {
            Poll::Ready(Err(e)) => assert_eq!(e.to_string(), "boom"),
            other => panic!("应把内层错误原样返回：{other:?}"),
        }
    }
}
