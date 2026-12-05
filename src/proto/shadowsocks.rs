//! Shadowsocks legacy AEAD (`aes-128-gcm`, `aes-256-gcm`,
//! `chacha20-ietf-poly1305`): master key from `EVP_BytesToKey(MD5)`, per
//! connection subkey from `HKDF-SHA1(master, salt, "ss-subkey")`, then the
//! classic framing `[sealed len][sealed payload]` where the length and the
//! payload each keep their own little-endian nonce counter.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::hmac;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl Method {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "aes-128-gcm" => Some(Method::Aes128Gcm),
            "aes-256-gcm" => Some(Method::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Some(Method::ChaCha20IetfPoly1305),
            _ => None,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Method::Aes128Gcm => 16,
            Method::Aes256Gcm | Method::ChaCha20IetfPoly1305 => 32,
        }
    }

    fn algorithm(self) -> &'static ring::aead::Algorithm {
        match self {
            Method::Aes128Gcm => &AES_128_GCM,
            Method::Aes256Gcm => &AES_256_GCM,
            Method::ChaCha20IetfPoly1305 => &CHACHA20_POLY1305,
        }
    }

    /// Master key → per-connection AEAD key for `salt`.
    fn sinkey(self, password: &str, salt: &[u8]) -> LessSafeKey {
        let master = evp_bytes_to_key(password.as_bytes(), self.key_len());
        let sub = subkey(&master, salt, self);
        UnboundKey::new(self.algorithm(), &sub)
            .map(LessSafeKey::new)
            .expect("valid key length")
    }
}

/// OpenSSL `EVP_BytesToKey` with MD5, no salt, single iteration — the key
/// derivation every shadowsocks implementation shares.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut out = Vec::with_capacity(key_len);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        if !prev.is_empty() {
            h.update(&prev);
        }
        h.update(password);
        let digest = h.finalize().to_vec();
        out.extend_from_slice(&digest);
        prev = digest;
    }
    out.truncate(key_len);
    out
}

/// HKDF-SHA1 with `salt` as the extract salt and `"ss-subkey"` as info.
pub fn subkey(master: &[u8], salt: &[u8], method: Method) -> Vec<u8> {
    let prk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
    let prk = hmac::sign(&prk_key, master);
    let prk_key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, prk.as_ref());
    // Only one block is needed: SHA1 output (20 bytes) is expanded with
    // counter 0x01; longer keys are truncated from the same block set.
    let mut out = Vec::with_capacity(32);
    let mut counter = 1u8;
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < method.key_len() {
        let mut msg = prev.clone();
        msg.extend_from_slice(b"ss-subkey");
        msg.push(counter);
        let t = hmac::sign(&prk_key, &msg);
        out.extend_from_slice(t.as_ref());
        prev = t.as_ref().to_vec();
        counter = counter.wrapping_add(1);
    }
    out.truncate(method.key_len());
    out
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

/// A shadowsocks AEAD stream over a transport `S`.
///
/// Both directions are independent: whichever side writes first emits its own
/// random salt (xray's `WriteTCPResponse` does the same), the peer reads that
/// salt before the first frame, and each direction keeps its own nonce counter
/// shared by length and payload frames.
pub struct SsIo<S> {
    inner: S,
    method: Method,
    master: Vec<u8>,
    rkey: Option<LessSafeKey>,
    wkey: Option<LessSafeKey>,
    /// Nonce counter for received frames (length + payload share it).
    read_nonce: u64,
    /// Nonce counter for sent frames.
    write_nonce: u64,
    /// Sealed bytes waiting to reach `inner` (may begin with our salt).
    out: Vec<u8>,
    /// Ciphertext read from `inner`, not yet decrypted.
    in_buf: Vec<u8>,
    /// Plaintext waiting to be handed to the reader.
    plain: Vec<u8>,
    /// Payload length of the frame currently being collected (0 = reading len).
    want: usize,
    eof: bool,
}

impl<S> SsIo<S> {
    pub fn new(inner: S, method: Method, password: &str) -> Self {
        Self {
            inner,
            method,
            master: evp_bytes_to_key(password.as_bytes(), method.key_len()),
            rkey: None,
            wkey: None,
            read_nonce: 0,
            write_nonce: 0,
            out: Vec::new(),
            in_buf: Vec::new(),
            plain: Vec::new(),
            want: 0,
            eof: false,
        }
    }

    fn seal(&self, plain: &[u8], counter: u64) -> Vec<u8> {
        let mut buf = plain.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes(counter));
        self.wkey
            .as_ref()
            .expect("write key")
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
            .expect("seal");
        buf
    }

    /// 取回底层流（首包解析失败时要 drain 剩余字节）。
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn open(&self, cipher: &[u8], counter: u64) -> io::Result<Vec<u8>> {
        let mut buf = cipher.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes(counter));
        self.rkey
            .as_ref()
            .expect("read key")
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map(|p| p.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shadowsocks: bad tag"))
    }

    /// Install the write key, emitting our salt at the head of `out`.
    fn start_write(&mut self) {
        if self.wkey.is_some() {
            return;
        }
        let mut salt = vec![0u8; self.method.key_len()];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt[..]);
        let sub = subkey(&self.master, &salt, self.method);
        self.wkey = Some(
            UnboundKey::new(self.method.algorithm(), &sub)
                .map(LessSafeKey::new)
                .expect("valid key length"),
        );
        self.out.extend_from_slice(&salt);
    }
}

/// Legacy AEAD UDP packet: random salt + `AEAD(subkey, nonce=0, plaintext)`.
/// Each datagram is independent, hence the all-zero nonce (SIP002).
pub fn seal_udp(method: Method, password: &str, plain: &[u8]) -> Vec<u8> {
    let mut salt = vec![0u8; method.key_len()];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
    let key = method.sinkey(password, &salt);
    let mut buf = plain.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key([0u8; 12]),
        Aad::empty(),
        &mut buf,
    )
    .expect("aead seal");
    let mut out = salt;
    out.extend_from_slice(&buf);
    out
}

/// Decrypt one legacy AEAD UDP packet; `None` = wrong key, truncated or corrupt.
pub fn open_udp(method: Method, password: &str, packet: &[u8]) -> Option<Vec<u8>> {
    let klen = method.key_len();
    if packet.len() <= klen + 16 {
        return None;
    }
    let (salt, body) = packet.split_at(klen);
    let key = method.sinkey(password, salt);
    let mut buf = body.to_vec();
    key.open_in_place(
        Nonce::assume_unique_for_key([0u8; 12]),
        Aad::empty(),
        &mut buf,
    )
    .ok()
    .map(|p| p.to_vec())
}

/// Server-side constructor (identical wire behaviour, kept for readability).
pub type ServerIo<S> = SsIo<S>;

/// Server side: same type, the incoming salt is read lazily on first read.
/// 官方 `proxy/shadowsocks/protocol.go` 的 `Validator.Get` 单用户版本：
/// 前 `key_len` 字节是 salt，随后 `2+16` 字节是带 tag 的长度帧；能解开即该用户存在，
/// 解不开对应官方的 `ErrNotFound`（`failed to match an user > proxy/shadowsocks: Not Found`）。
pub fn user_matches(method: Method, password: &str, head: &[u8]) -> bool {
    let klen = method.key_len();
    if head.len() < klen + 2 + 16 {
        return false;
    }
    let key = method.sinkey(password, &head[..klen]);
    let mut buf = head[klen..klen + 2 + 16].to_vec();
    key.open_in_place(
        Nonce::assume_unique_for_key([0u8; 12]),
        Aad::empty(),
        &mut buf,
    )
    .is_ok()
}

pub async fn server<S: AsyncRead + AsyncWrite + Unpin>(
    inner: S,
    method: Method,
    password: &str,
) -> SsIo<S> {
    SsIo::new(inner, method, password)
}

/// Client-side constructor used by the outbound path.
pub async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    inner: S,
    method: Method,
    password: &str,
) -> io::Result<SsIo<S>> {
    Ok(SsIo::new(inner, method, password))
}

impl<S: AsyncRead + Unpin> AsyncRead for SsIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.plain.is_empty() {
                let n = buf.remaining().min(self.plain.len());
                buf.put_slice(&self.plain[..n]);
                self.plain.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.rkey.is_none() {
                if self.in_buf.len() < self.method.key_len() {
                    let mut tmp = [0u8; 8192];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "shadowsocks: missing salt",
                                )));
                            }
                            self.in_buf.extend_from_slice(&tmp[..n]);
                        }
                    }
                    continue;
                }
                let klen = self.method.key_len();
                let salt: Vec<u8> = self.in_buf.drain(..klen).collect();
                let sub = subkey(&self.master, &salt, self.method);
                self.rkey = Some(
                    UnboundKey::new(self.method.algorithm(), &sub)
                        .map(LessSafeKey::new)
                        .expect("valid key length"),
                );
                continue;
            }
            if self.want == 0 {
                if self.in_buf.len() >= 2 + 16 {
                    let len = match self.open(&self.in_buf[..2 + 16], self.read_nonce) {
                        Ok(v) => v,
                        Err(e) => {
                            if std::env::var_os("SSDBG").is_some() {
                                eprintln!(
                                    "SSDBG bad len frame: {}",
                                    self.in_buf
                                        .iter()
                                        .take(64)
                                        .map(|b| format!("{b:02x}"))
                                        .collect::<String>()
                                );
                            }
                            return Poll::Ready(Err(e));
                        }
                    };
                    self.in_buf.drain(..2 + 16);
                    self.read_nonce += 1;
                    let v = u16::from_be_bytes([len[0], len[1]]) as usize;
                    if std::env::var_os("SSDBG").is_some() {
                        eprintln!("SSDBG len={v}");
                    }
                    if v == 0 || v > 0x3FFF {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowsocks: bad payload length",
                        )));
                    }
                    self.want = v;
                    continue;
                }
            } else if self.in_buf.len() >= self.want + 16 {
                let frame = self.want + 16;
                let plain = self.open(&self.in_buf[..frame], self.read_nonce)?;
                if std::env::var_os("SSDBG").is_some() {
                    eprintln!("SSDBG payload plain={}", plain.len());
                }
                self.in_buf.drain(..frame);
                self.read_nonce += 1;
                self.want = 0;
                self.plain = plain;
                continue;
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if std::env::var_os("SSDBG").is_some() {
                        eprintln!("SSDBG inner read n={n} in_buf={}", self.in_buf.len());
                    }
                    if n == 0 {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.in_buf.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Backpressure: cap how much sealed data may sit ahead of the socket.
        if self.out.len() > 256 * 1024 {
            let pending = self.out.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &pending) {
                Poll::Ready(Ok(n)) => {
                    self.out.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        self.start_write();
        let take = data.len().min(0x3FFF);
        let len_ct = self.seal(&(take as u16).to_be_bytes(), self.write_nonce);
        self.write_nonce += 1;
        let pay_ct = self.seal(&data[..take], self.write_nonce);
        self.write_nonce += 1;
        self.out.extend_from_slice(&len_ct);
        self.out.extend_from_slice(&pay_ct);

        while !self.out.is_empty() {
            let pending = self.out.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &pending) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    self.out.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.out.is_empty() {
            let pending = self.out.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &pending) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => {
                    self.out.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// SOCKS5-style target header used by shadowsocks: `ATYP + addr + port`.
pub async fn write_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    host: &str,
    port: u16,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let mut buf = Vec::with_capacity(host.len() + 8);
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            buf.push(1);
            buf.extend_from_slice(&ip.octets());
        }
        Err(_) => match host.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => {
                buf.push(4);
                buf.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                buf.push(3);
                let n = host.len().min(255);
                buf.push(n as u8);
                buf.extend_from_slice(&host.as_bytes()[..n]);
            }
        },
    }
    buf.extend_from_slice(&port.to_be_bytes());
    w.write_all(&buf).await
}

/// Read the target header back on the server side.
///
/// 官方 `proxy/shadowsocks/protocol.go:115-127`：地址解析失败统一包一层
/// `failed to read address > <err>`——截断是 `unexpected EOF`，未知地址类型是
/// `common/protocol: unknown address type: <n>`，非法域名是 `invalid domain name: <d>`。
pub async fn read_header<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(String, u16)> {
    use tokio::io::AsyncReadExt as _;

    async fn full<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> io::Result<()> {
        r.read_exact(buf).await.map(|_| ()).map_err(|e| {
            let why = match e.kind() {
                io::ErrorKind::UnexpectedEof => "unexpected EOF".to_string(),
                _ => e.to_string(),
            };
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("failed to read address > {why}"),
            )
        })
    }

    let mut atyp = [0u8; 1];
    full(r, &mut atyp).await?;
    let host = match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            full(r, &mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            full(r, &mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            full(r, &mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            full(r, &mut b).await?;
            String::from_utf8(b).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "failed to read address > invalid domain name",
                )
            })?
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("failed to read address > common/protocol: unknown address type: {other}"),
            ))
        }
    };
    let mut p = [0u8; 2];
    full(r, &mut p).await?;
    Ok((host, u16::from_be_bytes(p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_is_stable() {
        // EVP_BytesToKey("foobar", 32) is the well known shadowsocks vector.
        let k = evp_bytes_to_key(b"foobar", 32);
        assert_eq!(k.len(), 32);
        assert_eq!(
            k,
            vec![
                0x38, 0x58, 0xf6, 0x22, 0x30, 0xac, 0x3c, 0x91, 0x5f, 0x30, 0x0c, 0x66, 0x43, 0x12,
                0xc6, 0x3f, 0x56, 0x83, 0x78, 0x52, 0x96, 0x14, 0xd2, 0x2d, 0xdb, 0x49, 0x23, 0x7d,
                0x2f, 0x60, 0xbf, 0xdf
            ]
        );
        // same password, different length prefix must differ only by truncation
        assert_eq!(evp_bytes_to_key(b"foobar", 16), k[..16].to_vec());
    }

    #[test]
    fn hkdf_matches_reference() {
        let master = evp_bytes_to_key(b"foobar", 32);
        let k = subkey(&master, b"salt123456789012", Method::Aes256Gcm);
        assert_eq!(
            k,
            vec![
                0xde, 0xb3, 0x89, 0x3c, 0xde, 0xe1, 0x9c, 0xd7, 0xe5, 0x61, 0x36, 0x80, 0xf7, 0xd3,
                0x7b, 0xdd, 0x4a, 0xaa, 0x7e, 0x4e, 0x94, 0xe8, 0x72, 0xaa, 0x02, 0xb9, 0x86, 0x6a,
                0xe4, 0x43, 0x26, 0x98
            ]
        );
    }

    #[tokio::test]
    async fn frames_round_trip() {
        let (a, b) = tokio::io::duplex(4096);
        let method = Method::Aes256Gcm;
        let mut cli = client(a, method, "secret").await.expect("client");
        let mut srv = ServerIo::new(b, method, "secret");
        let payload = vec![7u8; 5000];
        let w = payload.clone();
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            cli.write_all(&w).await.expect("write");
            cli.shutdown().await.expect("shutdown");
        });
        use tokio::io::AsyncReadExt as _;
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        while got.len() < 5000 {
            let n = srv.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        reader.await.expect("join");
        assert_eq!(got.len(), 5000);
        assert_eq!(got, vec![7u8; 5000]);
    }
}

#[cfg(test)]
mod batch409_tests {
    use super::*;

    /// 官方 `Validator.Get` 单用户版：正确密码能解开长度帧、错误密码解不开
    /// （对应 `failed to match an user > proxy/shadowsocks: Not Found`）。
    #[test]
    fn batch409_user_matches_accepts_only_right_password() {
        let method = Method::Aes256Gcm;
        let pw = "test-pass";
        let mut head = vec![0u8; 50];
        for (i, b) in head.iter_mut().enumerate().take(method.key_len()) {
            *b = i as u8 + 1; // salt
        }
        // 用正确密钥按官方帧格式封一个 2 字节长度帧（nonce 全零、无 AAD）。
        let key = method.sinkey(pw, &head[..method.key_len()]);
        let mut frame = vec![0u8, 7]; // 长度 7
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key([0u8; 12]),
            Aad::empty(),
            &mut frame,
        )
        .unwrap();
        head[method.key_len()..method.key_len() + 2 + 16].copy_from_slice(&frame);
        assert!(user_matches(method, pw, &head));
        assert!(!user_matches(method, "wrong-pass", &head));
        assert!(!user_matches(method, pw, &head[..40]));
    }
}

/// 批次 410：`read_header` 的错误文本按官方 `failed to read address > <err>` 包装。
#[tokio::test]
async fn batch410_read_header_address_error_texts() {
    use tokio::io::AsyncWriteExt as _;

    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&[1u8, 0x7f]).await.unwrap();
    drop(a);
    let e = read_header(&mut b).await.unwrap_err();
    assert_eq!(e.to_string(), "failed to read address > unexpected EOF");

    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&[9u8, 0x7f, 0, 0, 1, 0, 0x50]).await.unwrap();
    drop(a);
    let e = read_header(&mut b).await.unwrap_err();
    assert_eq!(
        e.to_string(),
        "failed to read address > common/protocol: unknown address type: 9"
    );

    // 正常：IPv4 + 端口
    let (mut a, mut b) = tokio::io::duplex(64);
    a.write_all(&[1u8, 127, 0, 0, 1, 0x1f, 0x90]).await.unwrap();
    let got = read_header(&mut b).await.unwrap();
    assert_eq!(got, ("127.0.0.1".to_string(), 8080));
    drop(a);
}
