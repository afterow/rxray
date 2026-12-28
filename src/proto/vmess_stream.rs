//! 把 VMess body 封装成 `AsyncRead`/`AsyncWrite` 流。
//!
//! VMess body 在每个方向上都是分块、可选掩码的单向流，
//! 本身不适合直接 poll：`BodyWriter`/`BodyReader` 基于 `async fn`。
//! 本适配层持有套接字，每个方向跑一个任务，
//! 并把结果暴露成普通字节流，这样一个 VMess 连接
//! 就能像 VLESS 一样交给 `mux::Worker`。

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::vmess::{read_response_header, BodyReader, BodyWriter, SessionKeys};

pub struct VmessStream {
    up: UnboundedSender<Vec<u8>>,
    down: UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    eof: bool,
    /// 写任务在底层 socket 上写失败后置位：此时再往上交数据只会被静默丢弃，
    /// 上层（例如 mux 载波写循环）需要看到一次真正的写错误才能打官方那条收尾日志。
    write_failed: Arc<AtomicBool>,
}

impl VmessStream {
    /// 用 `client_handshake` 返回的会话密钥，把 `stream`
    /// （已越过 VMess 请求头）拆成读端与写任务。
    pub fn spawn<S>(stream: S, keys: &SessionKeys, security: u8, option: u8) -> io::Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut writer = BodyWriter::new(security, &keys.body_key, &keys.body_iv, option)?;
        let mut reader = BodyReader::new_with_len(
            security,
            &keys.response_body_key,
            &keys.response_body_iv,
            &keys.body_key,
            &keys.body_iv,
            option,
        )?;
        let keys = keys.clone();
        let (mut rd, mut wr) = tokio::io::split(stream);

        let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
        let write_failed = Arc::new(AtomicBool::new(false));
        let wf_task = Arc::clone(&write_failed);
        tokio::spawn(async move {
            while let Some(data) = up_rx.recv().await {
                if writer.write_chunk(&mut wr, &data).await.is_err() {
                    wf_task.store(true, Ordering::Relaxed);
                    break;
                }
                if wr.flush().await.is_err() {
                    wf_task.store(true, Ordering::Relaxed);
                    break;
                }
            }
        });

        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            // xray 会把响应头缓存到首个下行载荷才发出，
            // 因此这里必须与写任务并发运行。
            if read_response_header(&mut rd, &keys).await.is_err() {
                return;
            }
            loop {
                let mut buf = Vec::with_capacity(8192);
                match reader.read_chunk(&mut rd, &mut buf).await {
                    Ok(true) => {
                        if !buf.is_empty() && down_tx.send(buf).is_err() {
                            return;
                        }
                    }
                    Ok(false) => return,
                    Err(_) => return,
                }
            }
        });

        Ok(VmessStream {
            up: up_tx,
            down: down_rx,
            pending: None,
            eof: false,
            write_failed,
        })
    }
}

impl AsyncRead for VmessStream {
    // poll_read 的循环体当前每个分支都直接 return，clippy 判定「不会循环」；
    // 保留 loop 形态与官方 Read 实现一致，后续补分支时才是真正的循环。
    #[allow(clippy::never_loop)]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if let Some(p) = me.pending.take() {
                let take = p.len().min(buf.remaining());
                buf.put_slice(&p[..take]);
                if take < p.len() {
                    me.pending = Some(p[take..].to_vec());
                }
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            match me.down.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        me.pending = Some(chunk[take..].to_vec());
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => {
                    me.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.write_failed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "broken pipe",
            )));
        }
        match me.up.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vmess: stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    #[test]
    fn body_option_flags_roundtrip() {
        // `VmessStream::spawn` 必须接受与普通 VMess 路径相同的选项位；
        // 在没有真实对端的情况下，构造两个编解码器是唯一可做的纯检查。
        // without a live peer.
        let keys = SessionKeys {
            cmd_key: [0u8; 16],
            body_key: [0u8; 16],
            body_iv: [0u8; 16],
            response_header: 0,
            response_body_key: [0u8; 16],
            response_body_iv: [0u8; 16],
        };
        let option = crate::vmess::OPT_CHUNK_STREAM | crate::vmess::OPT_CHUNK_MASKING;
        assert!(BodyWriter::new(
            crate::vmess::SEC_AES128_GCM,
            &keys.body_key,
            &keys.body_iv,
            option
        )
        .is_ok());
        assert!(BodyReader::new(
            crate::vmess::SEC_AES128_GCM,
            &keys.response_body_key,
            &keys.response_body_iv,
            option
        )
        .is_ok());
    }

    /// 直接构造适配器字面量（字段在同模块测试内可见），无需真实 VMess 对端。
    fn make_stream() -> (
        VmessStream,
        UnboundedReceiver<Vec<u8>>,
        UnboundedSender<Vec<u8>>,
    ) {
        let (up_tx, up_rx) = unbounded_channel::<Vec<u8>>();
        let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
        let s = VmessStream {
            up: up_tx,
            down: down_rx,
            pending: None,
            eof: false,
            write_failed: Arc::new(AtomicBool::new(false)),
        };
        (s, up_rx, down_tx)
    }

    #[tokio::test]
    async fn poll_write_forwards_bytes_to_up_channel() {
        let (mut s, mut up_rx, _down_tx) = make_stream();
        let n = s.write(b"hello").await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(up_rx.recv().await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn poll_write_broken_pipe_when_up_receiver_dropped() {
        let (mut s, up_rx, _down_tx) = make_stream();
        drop(up_rx);
        let err = s.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn poll_read_delivers_down_chunk() {
        let (mut s, _up_rx, down_tx) = make_stream();
        down_tx.send(b"abc".to_vec()).unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf[..3], b"abc");
    }

    #[tokio::test]
    async fn poll_read_splits_oversized_chunk_into_pending() {
        let (mut s, _up_rx, down_tx) = make_stream();
        down_tx.send(vec![1u8, 2, 3, 4, 5]).unwrap();
        let mut buf = [0u8; 2];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(n, 2);
        assert_eq!(&buf[..2], &[1, 2]);
        // 剩余字节进入 pending，下一次 read 优先取 pending。
        let mut buf2 = [0u8; 16];
        let n2 = s.read(&mut buf2).await.unwrap();
        assert_eq!(n2, 3);
        assert_eq!(&buf2[..3], &[3, 4, 5]);
    }

    #[tokio::test]
    async fn poll_read_pending_takes_precedence_over_channel() {
        let (mut s, _up_rx, down_tx) = make_stream();
        s.pending = Some(b"p".to_vec());
        down_tx.send(b"c".to_vec()).unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(&buf[..1], b"p");
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(&buf[..1], b"c");
    }

    #[tokio::test]
    async fn poll_read_eof_latches_after_down_closed() {
        let (mut s, _up_rx, down_tx) = make_stream();
        drop(down_tx);
        let mut buf = [0u8; 16];
        assert_eq!(s.read(&mut buf).await.unwrap(), 0);
        // eof 锁存：通道关闭后再次读取仍返回 0，不报错。
        assert_eq!(s.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn poll_read_pending_when_no_data_blocks() {
        use std::time::Duration;
        let (mut s, _up_rx, _down_tx) = make_stream();
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_millis(50), s.read(&mut buf)).await;
        assert!(res.is_err(), "无下行数据时 poll_read 应返回 Pending 并挂起");
    }

    #[tokio::test]
    async fn poll_flush_and_shutdown_are_ok() {
        let (mut s, _up_rx, _down_tx) = make_stream();
        s.flush().await.unwrap();
        s.shutdown().await.unwrap();
    }
}
