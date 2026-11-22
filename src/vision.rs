//! XTLS Vision (`flow: xtls-rprx-vision`) padding codec.
//!
//! Wire format is Xray's `XtlsPadding` / `XtlsUnpadding` (proxy/proxy.go):
//!
//! ```text
//! [optional: user UUID 16 bytes, once per connection]
//! command(u8) | contentLen(u16 BE) | paddingLen(u16 BE) | content | padding
//! ```
//!
//! `command`: 0 = another block follows, 1 = last padded block (raw afterwards),
//! 2 = raw immediately. The receiver keeps the block state machine until the
//! stream goes back to raw, so this mirrors Go's `TrafficState` field for field.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const CMD_CONTINUE: u8 = 0;
#[allow(dead_code)]
#[allow(dead_code)]
pub const CMD_END: u8 = 1;
#[allow(dead_code)]
pub const CMD_DIRECT: u8 = 2;

const INIT: i64 = -1;

#[derive(Debug)]
pub struct Unpad {
    uuid: [u8; 16],
    /// 5 while a 5-byte block header is being consumed, 0 while payload/padding.
    remaining_command: i64,
    current_command: u8,
    remaining_content: i64,
    remaining_padding: i64,
    buf: Vec<u8>,
}

impl Unpad {
    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            uuid,
            remaining_command: INIT,
            current_command: 0,
            remaining_content: INIT,
            remaining_padding: INIT,
            buf: Vec::new(),
        }
    }

    fn initial(&self) -> bool {
        self.remaining_command < 0 && self.remaining_content < 0 && self.remaining_padding < 0
    }

    /// Decode a chunk. Mirrors `XtlsUnpadding`: while the stream is in the
    /// "initial" state it only enters padded mode when the chunk starts with the
    /// 16-byte user UUID (plus room for a block header); otherwise bytes pass
    /// through untouched, which is exactly how raw data after `CMD_END` travels.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::with_capacity(self.buf.len());

        if self.initial() {
            let n = self.buf.len().min(16);
            let looks_like_uuid = self.buf.len() >= n && self.buf[..n] == self.uuid[..n];
            if self.buf.len() < 21 && looks_like_uuid {
                // Split UUID prefix: wait for the rest of the header instead of
                // leaking it upstream (Go's version passes it through here).
                return out;
            }
            if !(self.buf.len() >= 21 && self.buf[..16] == self.uuid[..]) {
                out.append(&mut self.buf);
                return out;
            }
        }
        if self.initial() {
            self.buf.drain(..16);
            self.remaining_command = 5;
        }

        loop {
            if self.buf.is_empty() {
                break;
            }
            if self.remaining_command > 0 {
                let b = self.buf.remove(0);
                match self.remaining_command {
                    5 => self.current_command = b,
                    4 => self.remaining_content = (b as i64) << 8,
                    3 => self.remaining_content |= b as i64,
                    2 => self.remaining_padding = (b as i64) << 8,
                    1 => self.remaining_padding |= b as i64,
                    _ => {}
                }
                self.remaining_command -= 1;
            } else if self.remaining_content > 0 {
                let take = (self.remaining_content as usize).min(self.buf.len());
                out.extend_from_slice(&self.buf[..take]);
                self.buf.drain(..take);
                self.remaining_content -= take as i64;
            } else {
                let take = (self.remaining_padding as usize).min(self.buf.len());
                self.buf.drain(..take);
                self.remaining_padding -= take as i64;
            }
            if self.remaining_command <= 0 && self.remaining_content <= 0 && self.remaining_padding <= 0 {
                if self.current_command == CMD_CONTINUE {
                    self.remaining_command = 5;
                } else {
                    // Raw from here on: back to the initial state.
                    self.remaining_command = INIT;
                    self.remaining_content = INIT;
                    self.remaining_padding = INIT;
                    out.append(&mut self.buf);
                    break;
                }
            }
        }
        out
    }
}

/// Build one padded block. `uuid_once` is consumed on the first block only,
/// which is how the peer learns the user UUID for its own unpadder.
#[allow(dead_code)]
pub fn pad_block(
    uuid_once: &mut Option<[u8; 16]>,
    command: u8,
    content: &[u8],
    padding_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + padding_len + 21);
    if let Some(uuid) = uuid_once.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(command);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding_len, 0);
    out
}

/// Read-only view over a stream whose payload is Vision-padded.
pub struct UnpadReader<S> {
    inner: S,
    unpad: Unpad,
    pending: Vec<u8>,
    /// When the peer did not ask for vision, bytes are passed through untouched.
    bypass: bool,
    /// VLESS acknowledgement (`00 00`) arrives in-band right before the first
    /// padded block, so it has to be dropped before the unpadder can see the
    /// user UUID at the head of a chunk.
    ack_left: usize,
}

impl<S> UnpadReader<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            unpad: Unpad::new(uuid),
            pending: Vec::new(),
            bypass: false,
            ack_left: 2,
        }
    }

    pub fn raw(inner: S) -> Self {
        Self {
            inner,
            unpad: Unpad::new([0u8; 16]),
            pending: Vec::new(),
            bypass: true,
            ack_left: 0,
        }
    }

    #[allow(dead_code)]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UnpadReader<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.bypass {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            if !self.pending.is_empty() {
                let take = self.pending.len().min(buf.remaining());
                buf.put_slice(&self.pending[..take]);
                self.pending.drain(..take);
                return Poll::Ready(Ok(()));
            }
            let mut tmp = vec![0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    let mut chunk = rb.filled().to_vec();
                    while self.ack_left > 0 && !chunk.is_empty() {
                        let take = self.ack_left.min(chunk.len());
                        if chunk[..take].iter().all(|b| *b == 0) {
                            chunk.drain(..take);
                            self.ack_left -= take;
                        } else {
                            self.ack_left = 0;
                        }
                    }
                    if chunk.is_empty() {
                        continue;
                    }
                    let out = self.unpad.push(&chunk);
                    if std::env::var_os("RXRAY_DBG").is_some() {
                        eprintln!(
                            "CDBG unpad in={} out={} head={:02x?}",
                            chunk.len(),
                            out.len(),
                            &out[..out.len().min(6)]
                        );
                    }
                    if out.is_empty() {
                        continue;
                    }
                    self.pending = out;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UnpadReader<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid() -> [u8; 16] {
        [
            0xb2, 0xc3, 0xd4, 0xe5, 0x67, 0x89, 0x4a, 0xbc, 0x8d, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab,
        ]
    }

    #[test]
    fn strips_padded_blocks_until_end() {
        let mut once = Some(uuid());
        let mut wire = Vec::new();
        wire.extend(pad_block(&mut once, CMD_CONTINUE, b"hello", 10));
        wire.extend(pad_block(&mut once, CMD_CONTINUE, b"HTTP/1.1\r\n", 0));
        wire.extend(pad_block(&mut once, CMD_END, b" tail", 3));
        wire.extend_from_slice(b"raw-after-end");

        let mut u = Unpad::new(uuid());
        let out = u.push(&wire);
        assert_eq!(out, b"helloHTTP/1.1\r\n tailraw-after-end");
    }

    #[test]
    fn passthrough_when_not_our_uuid() {
        let mut u = Unpad::new(uuid());
        let out = u.push(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc");
        assert_eq!(out, b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nabc");
    }

    #[test]
    fn split_chunks_reassemble() {
        let mut once = Some(uuid());
        let block = pad_block(&mut once, CMD_END, b"abcdef", 4);
        let mut u = Unpad::new(uuid());
        assert!(u.push(&block[..10]).is_empty());
        let out = u.push(&block[10..]);
        assert_eq!(out, b"abcdef");
    }
}
