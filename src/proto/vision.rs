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
    /// Set when a `CMD_DIRECT` block terminates: the peer's downlink is raw.
    directed: bool,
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
            directed: false,
        }
    }

    fn initial(&self) -> bool {
        self.remaining_command < 0 && self.remaining_content < 0 && self.remaining_padding < 0
    }

    /// Decode a chunk. Mirrors `XtlsUnpadding`: while the stream is in the
    /// "initial" state it only enters padded mode when the chunk starts with the
    /// 16-byte user UUID (plus room for a block header); otherwise bytes pass
    /// through untouched, which is exactly how raw data after `CMD_END` travels.
    /// Consumes the "downlink became raw" edge.
    pub fn take_directed(&mut self) -> bool {
        std::mem::replace(&mut self.directed, false)
    }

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
            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == CMD_CONTINUE {
                    self.remaining_command = 5;
                } else {
                    if self.current_command == CMD_DIRECT {
                        self.directed = true;
                    }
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

pub const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
pub const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
pub const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
pub const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Detects the inner TLS session inside a Vision stream, mirroring Go's
/// `TrafficState` + `XtlsFilterTls`. Detection only observes: bytes are never
/// dropped or rewritten, exactly like the official filter.
#[derive(Debug, Clone)]
pub struct VisionState {
    pub is_tls: bool,
    pub is_tls12_or_above: bool,
    pub enable_xtls: bool,
    pub cipher: u16,
    pub number_of_packet_to_filter: i32,
    pub remaining_server_hello: i32,
}

impl Default for VisionState {
    fn default() -> Self {
        Self::new()
    }
}

impl VisionState {
    pub fn new() -> Self {
        Self {
            is_tls: false,
            is_tls12_or_above: false,
            enable_xtls: false,
            cipher: 0,
            number_of_packet_to_filter: 8,
            remaining_server_hello: -1,
        }
    }

    /// One payload chunk. Returns true when XTLS eligibility flipped on.
    pub fn filter_tls(&mut self, chunk: &[u8]) -> bool {
        if self.number_of_packet_to_filter <= 0 {
            return false;
        }
        self.number_of_packet_to_filter -= 1;
        let mut flipped = false;
        if chunk.len() >= 6 {
            let head = &chunk[..6];
            if head[..3] == TLS_SERVER_HANDSHAKE_START && head[5] == TLS_HANDSHAKE_SERVER_HELLO {
                self.remaining_server_hello = ((head[3] as i32) << 8 | head[4] as i32) + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if chunk.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = chunk[43] as usize;
                    if 44 + session_id_len + 1 < chunk.len() {
                        let cs = &chunk[44 + session_id_len..46 + session_id_len];
                        self.cipher = ((cs[0] as u16) << 8) | cs[1] as u16;
                    }
                }
            } else if head[..2] == TLS_CLIENT_HANDSHAKE_START
                && head[5] == TLS_HANDSHAKE_CLIENT_HELLO
            {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(chunk.len());
            self.remaining_server_hello -= chunk.len() as i32;
            if chunk[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
            {
                if !matches!(self.cipher, 0x1305) {
                    self.enable_xtls = true;
                    flipped = true;
                }
                self.number_of_packet_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.number_of_packet_to_filter = 0;
            }
            return flipped;
        }
        flipped
    }

    pub fn cipher_name(&self) -> String {
        match self.cipher {
            0x1301 => "TLS_AES_128_GCM_SHA256".into(),
            0x1302 => "TLS_AES_256_GCM_SHA384".into(),
            0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
            0x1304 => "TLS_AES_128_CCM_SHA256".into(),
            0x1305 => "TLS_AES_128_CCM_8_SHA256".into(),
            other => format!("old cipher 0x{other:04x}"),
        }
    }
}

/// True when the decrypted Vision payload contains a `CMD_DIRECT` block. The
/// TLS reader task uses this to stop decrypting before the peer starts sending
/// raw bytes (the block itself is still delivered to the unpadder).
pub fn payload_has_direct(payload: &[u8], uuid: Option<&[u8; 16]>) -> bool {
    let mut pos = 0usize;
    if let Some(uuid) = uuid {
        if payload.len() >= 16 && payload[..16] == uuid[..] {
            pos = 16;
        }
    }
    loop {
        if payload.len() < pos + 5 {
            return false;
        }
        let command = payload[pos];
        let content = ((payload[pos + 1] as usize) << 8) | payload[pos + 2] as usize;
        let padding = ((payload[pos + 3] as usize) << 8) | payload[pos + 4] as usize;
        let end = pos + 5 + content + padding;
        if end > payload.len() {
            return false;
        }
        if command == CMD_DIRECT {
            return true;
        }
        if command != CMD_CONTINUE {
            return false;
        }
        pos = end;
        if pos == payload.len() {
            return false;
        }
    }
}

/// Read-only view over a stream whose payload is Vision-padded.
pub struct UnpadReader<S> {
    inner: S,
    unpad: Unpad,
    state: VisionState,
    pending: Vec<u8>,
    /// When the peer did not ask for vision, bytes are passed through untouched.
    bypass: bool,
    /// VLESS acknowledgement (`00 00`) arrives in-band right before the first
    /// padded block, so it has to be dropped before the unpadder can see the
    /// user UUID at the head of a chunk.
    ack_left: usize,
    /// `rxray: vision detected tls1.3` is printed once per connection.
    xtls_logged: bool,
    /// Shared with `Tls13Stream`: setting it makes the reader task pass raw bytes.
    raw_downlink: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl<S> UnpadReader<S> {
    pub fn new(inner: S, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            unpad: Unpad::new(uuid),
            state: VisionState::new(),
            pending: Vec::new(),
            bypass: false,
            ack_left: 2,
            xtls_logged: false,
            raw_downlink: None,
        }
    }

    pub fn raw(inner: S) -> Self {
        Self {
            inner,
            unpad: Unpad::new([0u8; 16]),
            state: VisionState::new(),
            pending: Vec::new(),
            bypass: true,
            ack_left: 0,
            xtls_logged: false,
            raw_downlink: None,
        }
    }

    #[allow(dead_code)]
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Enables the XTLS direct-copy hand-off: after a `CMD_DIRECT` block the
    /// shared flag is set and the outer TLS reader switches to raw bytes.
    pub fn with_raw_downlink(
        mut self,
        flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.raw_downlink = Some(flag);
        self
    }

    pub fn state(&self) -> &VisionState {
        &self.state
    }

    /// Feeds a payload chunk to the TLS detector; the inner ServerHello travels
    /// on the downlink, so both directions have to be observed.
    fn observe(&mut self, chunk: &[u8]) {
        if self.bypass || chunk.is_empty() {
            return;
        }
        let flipped = self.state.filter_tls(chunk);
        if flipped && !self.xtls_logged {
            self.xtls_logged = true;
            eprintln!(
                "rxray: vision detected tls1.3 (xtls-ready), cipher={}",
                self.state.cipher_name()
            );
        }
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
                    if self.unpad.take_directed() {
                        eprintln!("rxray: vision direct copy engaged (downlink raw)");
                        if let Some(flag) = &self.raw_downlink {
                            flag.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                    self.observe(&out);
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
        self.observe(buf);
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

    fn server_hello(cipher: [u8; 2], with_tls13: bool) -> Vec<u8> {
        // Real ServerHellos are > 79 bytes; the official parser needs that
        // much room to read the cipher suite at 43+sessionIdLen+1.
        let filler = 40usize;
        let ext: [u8; 6] = if with_tls13 {
            [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]
        } else {
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        };
        let hs_len = 2 + 32 + 1 + 2 + 1 + 6 + filler;
        let rec_len = hs_len + 4;
        let mut v = vec![0x16, 0x03, 0x03];
        v.extend_from_slice(&(rec_len as u16).to_be_bytes());
        v.push(0x02);
        v.extend_from_slice(&[(hs_len >> 8) as u8, (hs_len & 0xff) as u8, 0x00]);
        v.extend_from_slice(&[0x03, 0x03]);
        v.extend_from_slice(&[0xa5u8; 32]);
        v.push(0x00);
        v.extend_from_slice(&cipher);
        v.push(0x00);
        v.extend_from_slice(&ext);
        v.extend_from_slice(&vec![0u8; filler]);
        v
    }

    #[test]
    fn tls13_server_hello_enables_xtls() {
        let mut st = VisionState::new();
        let hello = server_hello([0x13, 0x01], true);
        assert!(hello.len() >= 79);
        assert!(st.filter_tls(&hello), "TLS1.3 hello should enable xtls");
        assert!(st.is_tls && st.is_tls12_or_above && st.enable_xtls);
        assert_eq!(st.cipher, 0x1301);
        assert_eq!(st.number_of_packet_to_filter, 0);
    }

    #[test]
    fn tls12_hello_stops_filtering_without_xtls() {
        let mut st = VisionState::new();
        let hello = server_hello([0xc0, 0x2f], false);
        assert!(!st.filter_tls(&hello));
        assert!(st.is_tls && st.is_tls12_or_above);
        assert!(!st.enable_xtls, "TLS1.2 must not enable xtls");
        assert_eq!(st.number_of_packet_to_filter, 0);
    }

    #[test]
    fn ccm8_cipher_is_not_xtls_capable() {
        let mut st = VisionState::new();
        let hello = server_hello([0x13, 0x05], true);
        assert!(
            !st.filter_tls(&hello),
            "TLS_AES_128_CCM_8 must stay filtered"
        );
        assert!(!st.enable_xtls);
        assert_eq!(st.cipher_name(), "TLS_AES_128_CCM_8_SHA256");
    }

    #[test]
    fn client_hello_marks_tls_and_budget_shrinks() {
        let mut st = VisionState::new();
        let mut hello = vec![0x16, 0x03, 0x01, 0x00, 0x20, 0x01];
        hello.extend_from_slice(&[0u8; 32]);
        assert!(!st.filter_tls(&hello));
        assert!(st.is_tls);
        assert_eq!(st.number_of_packet_to_filter, 7);
        // Once the budget runs out the filter is inert.
        for _ in 0..7 {
            st.filter_tls(&[0u8; 6]);
        }
        assert_eq!(st.number_of_packet_to_filter, 0);
        assert!(!st.filter_tls(&server_hello([0x13, 0x01], true)));
    }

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
