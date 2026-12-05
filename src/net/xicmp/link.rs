//! ICMP 帧的传输抽象。
//!
//! 真实实现（`os.rs`）是一条后台线程持 raw / dgram socket，收帧塞进 `Inbox`、
//! 发帧走队列；测试实现（`LoopIo`）把两端直接对接。这样协议层（编解码、
//! clientID 映射、id/seq 过滤、丢包阈值）能在没有 `CAP_NET_RAW` 的环境里跑
//! 完整的双向流程。

use std::io;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};
use std::task::{Context, Poll, Waker};

/// 一条 ICMP echo 报文（已剥离 IP 头）。
#[derive(Debug, Clone)]
pub struct Frame {
    pub ty: u8,
    pub id: u16,
    pub seq: u16,
    pub data: Vec<u8>,
    pub src: IpAddr,
    /// 收到报文时的目的地址（Linux `IP_PKTINFO`/`IPV6_PKTINFO`）；发帧时为 0。
    pub dst: IpAddr,
}

/// 发帧接口。
pub trait IcmpIo: Send + Sync {
    fn send(&self, dst: IpAddr, ty: u8, id: u16, seq: u16, data: &[u8]) -> io::Result<()>;
}

/// 服务端回包要指定源地址（官方 Linux 用 `ipv4.ControlMessage{Src: cm.Dst}`），
/// 比 `IcmpIo::send` 多一个 `src`。
pub trait SrcIo: IcmpIo {
    fn send_req_with_src(
        &self,
        dst: IpAddr,
        src: Option<IpAddr>,
        ty: u8,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> io::Result<()>;
}

struct InboxInner {
    rx: Mutex<mpsc::Receiver<Frame>>,
    waker: Mutex<Option<Waker>>,
    closed: AtomicBool,
}

/// 接收端：把后台线程投递的帧交给 `AsyncUdpSocket::poll_recv`。
/// 同时保留 `tx`，让持有 `Inbox` 的后台线程也能直接投递（不必再拿 `Outbox`）。
#[derive(Clone)]
pub struct Inbox {
    tx: mpsc::Sender<Frame>,
    inner: Arc<InboxInner>,
}

impl Inbox {
    pub fn pair() -> (Outbox, Inbox) {
        let (tx, rx) = mpsc::channel();
        let inner = Arc::new(InboxInner {
            rx: Mutex::new(rx),
            waker: Mutex::new(None),
            closed: AtomicBool::new(false),
        });
        (
            Outbox {
                tx: tx.clone(),
                inner: inner.clone(),
            },
            Inbox { tx, inner },
        )
    }

    /// 非阻塞取一帧；空队列时登记 waker。
    pub fn poll(&self, cx: &mut Context<'_>) -> Poll<Option<Frame>> {
        if let Ok(rx) = self.inner.rx.lock() {
            match rx.try_recv() {
                Ok(f) => return Poll::Ready(Some(f)),
                Err(mpsc::TryRecvError::Disconnected) => return Poll::Ready(None),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Ok(mut w) = self.inner.waker.lock() {
            *w = Some(cx.waker().clone());
        }
        // 登记 waker 之后再取一次，避免「投递发生在 try_recv 与登记之间」的丢唤醒。
        if let Ok(rx) = self.inner.rx.lock() {
            match rx.try_recv() {
                Ok(f) => Poll::Ready(Some(f)),
                Err(mpsc::TryRecvError::Disconnected) => Poll::Ready(None),
                Err(mpsc::TryRecvError::Empty) => Poll::Pending,
            }
        } else {
            Poll::Pending
        }
    }

    /// 后台线程投递一帧（与 `Outbox::push` 同语义）。
    pub fn push(&self, f: Frame) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.tx.send(f);
        if let Ok(mut w) = self.inner.waker.lock() {
            if let Some(w) = w.take() {
                w.wake();
            }
        }
    }

    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::SeqCst);
        if let Ok(mut w) = self.inner.waker.lock() {
            if let Some(w) = w.take() {
                w.wake();
            }
        }
    }
}

/// 投递端：后台线程 / 测试用 LoopIo 用它把帧送进对端 `Inbox`。
#[derive(Clone)]
pub struct Outbox {
    tx: mpsc::Sender<Frame>,
    inner: Arc<InboxInner>,
}

impl Outbox {
    pub fn push(&self, f: Frame) {
        if self.inner.closed.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.tx.send(f);
        if let Ok(mut w) = self.inner.waker.lock() {
            if let Some(w) = w.take() {
                w.wake();
            }
        }
    }
}

/// 测试用：一端「发出去的 echo」直接落到对端的 inbox 里，`src` 填本端地址。
pub struct LoopIo {
    pub me: IpAddr,
    pub peer: IpAddr,
    pub out: Outbox,
}

impl IcmpIo for LoopIo {
    fn send(&self, dst: IpAddr, ty: u8, id: u16, seq: u16, data: &[u8]) -> io::Result<()> {
        self.out.push(Frame {
            ty,
            id,
            seq,
            data: data.to_vec(),
            src: self.me,
            dst: if dst.is_unspecified() { self.peer } else { dst },
        });
        Ok(())
    }
}

impl SrcIo for LoopIo {
    fn send_req_with_src(
        &self,
        dst: IpAddr,
        _src: Option<IpAddr>,
        ty: u8,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> io::Result<()> {
        // 进程内没有真实选路，源地址语义无差别，直接投递。
        self.send(dst, ty, id, seq, data)
    }
}

/// 进程内一对 LoopIo（客户端 ↔ 服务端）。
pub struct LoopPair {
    pub client_io: Arc<dyn SrcIo>,
    pub client_inbox: Inbox,
    pub server_io: Arc<dyn SrcIo>,
    pub server_inbox: Inbox,
}

/// `client_io` 发出的帧落到 `server_inbox`，`server_io` 发出的帧落到 `client_inbox`。
pub fn loop_pair(client_ip: IpAddr, server_ip: IpAddr) -> LoopPair {
    let (c2s_out, c2s_in) = Inbox::pair();
    let (s2c_out, s2c_in) = Inbox::pair();
    LoopPair {
        client_io: Arc::new(LoopIo {
            me: client_ip,
            peer: server_ip,
            out: c2s_out,
        }),
        client_inbox: s2c_in,
        server_io: Arc::new(LoopIo {
            me: server_ip,
            peer: client_ip,
            out: s2c_out,
        }),
        server_inbox: c2s_in,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_wakes_and_delivers() {
        let (out, inbox) = Inbox::pair();
        out.push(Frame {
            ty: 8,
            id: 1,
            seq: 2,
            data: vec![1, 2, 3],
            src: "127.0.0.1".parse().unwrap(),
            dst: "127.0.0.1".parse().unwrap(),
        });
        let f = inbox.poll(&mut Context::from_waker(futures_waker()));
        assert!(matches!(f, Poll::Ready(Some(_))));
    }

    /// 用一个最小 waker 构造 `Context`（避免引入 futures 依赖）。
    fn futures_waker() -> &'static Waker {
        use std::sync::OnceLock;
        static W: OnceLock<Waker> = OnceLock::new();
        W.get_or_init(|| {
            struct Noop;
            impl std::task::Wake for Noop {
                fn wake(self: Arc<Self>) {}
            }
            Waker::from(Arc::new(Noop))
        })
    }
}
