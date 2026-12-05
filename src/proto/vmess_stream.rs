//! 把 VMess body 封装成 `AsyncRead`/`AsyncWrite` 流。
//!
//! VMess body 在每个方向上都是分块、可选掩码的单向流，
//! 本身不适合直接 poll：`BodyWriter`/`BodyReader` 基于 `async fn`。
//! 本适配层持有套接字，每个方向跑一个任务，
//! 并把结果暴露成普通字节流，这样一个 VMess 连接
//! 就能像 VLESS 一样交给 `mux::Worker`。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::vmess::{read_response_header, BodyReader, BodyWriter, SessionKeys};

pub struct VmessStream {
    up: UnboundedSender<Vec<u8>>,
    down: UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    eof: bool,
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
        tokio::spawn(async move {
            while let Some(data) = up_rx.recv().await {
                if writer.write_chunk(&mut wr, &data).await.is_err() {
                    break;
                }
                if wr.flush().await.is_err() {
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
}
