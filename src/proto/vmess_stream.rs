//! VMess body framed as an `AsyncRead`/`AsyncWrite` stream.
//!
//! The VMess body is a chunked, optionally masked unidirectional stream in each
//! direction, which is not poll-friendly on its own: `BodyWriter`/`BodyReader`
//! are `async fn` based. This adapter owns the socket, runs one task per
//! direction and exposes the result as an ordinary byte stream, so a VMess
//! connection can be handed to `mux::Worker` exactly like a VLESS one.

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
    /// Splits `stream` (already past the VMess request header) into a reader and
    /// a writer task using the session keys returned by `client_handshake`.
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
            // xray keeps the response header buffered until the first downlink
            // payload, so this must run concurrently with the writer task.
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
        // `VmessStream::spawn` must accept the same option bits the plain VMess
        // path uses; constructing both codecs is the only pure check available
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
