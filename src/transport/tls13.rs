use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;

use crate::suite::{RecordAead, Suite};

pub(crate) const MAX_PLAIN: usize = 1 << 14;

/// Finished `verify_data = HMAC(finished_key, transcript_hash)` with the suite's hash.
pub(crate) fn finished_mac(suite: Suite, key: &[u8], th: &[u8]) -> Vec<u8> {
    match suite {
        Suite::Aes256GcmSha384 => {
            use sha2::Sha384;
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac");
            mac.update(th);
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac");
            mac.update(th);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

pub(crate) struct TrafficKeys {
    cipher: RecordAead,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    pub(crate) fn from_secret(suite: Suite, secret: &[u8]) -> Self {
        let key = suite.expand_label(secret, "key", &[], suite.key_len());
        let iv_v = suite.expand_label(secret, "iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_v);
        Self {
            cipher: RecordAead::new(suite, &key),
            iv,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for i in 0..8 {
            n[4 + i] ^= ((self.seq >> (8 * (7 - i))) & 0xff) as u8;
        }
        n
    }

    pub(crate) fn encrypt(&mut self, plain: &[u8], aad: &[u8]) -> Vec<u8> {
        let nonce = self.nonce();
        self.seq += 1;
        self.cipher.encrypt(&nonce, plain, aad)
    }

    pub(crate) fn decrypt(&mut self, cipher_text: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.nonce();
        self.seq += 1;
        self.cipher
            .decrypt(&nonce, cipher_text, aad)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tls: record decrypt failed"))
    }
}

/// 官方 tls 层错误都带 `transport/internet/tls: ` 前缀（`errors.New` 的包名推断），
/// 而 rustls 的 `Error::General` 在 Display 里多包了一层 `unexpected error: `。这里统一成官方形式。
pub(crate) fn official_tls_error_text(raw: &str) -> String {
    let s = raw.strip_prefix("unexpected error: ").unwrap_or(raw);
    format!("transport/internet/tls: {s}")
}

pub(crate) async fn read_raw_record<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    // 连 5 字节 record 头都读不满：官方这里就是裸 `io.EOF`（`Error()` 为 `EOF`），
    // 由 `read_exact` 带出来的是 `failed to fill whole buffer`，统一成 `EOF`。
    r.read_exact(&mut hdr).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")
        } else {
            e
        }
    })?;
    // 官方（Go crypto/tls）先看 record type 再管长度：`HTTP/1.1 ...` 这种明文的首字节是 `H`，
    // 得到 `tls: first record does not look like a TLS handshake`；rxray 之前先算长度，
    // 同样的输入会报 `tls: record too large`。
    if !matches!(hdr[0], 20..=23) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls: first record does not look like a TLS handshake",
        ));
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_PLAIN + 512 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls: record too large",
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], hdr, body))
}

/// 读一条完整的 **明文 handshake 消息**，允许它跨多条 TLS record。
///
/// 对端可能配了 `finalmask.tcp.fragment`（服务端也做下行分片），ServerHello 会被拆成
/// 多条 record，每条只带一段 handshake 字节；TLS 本身允许这种切法，所以这里按
/// handshake 头里的 3 字节长度继续读，直到拼满（多余字节按不属于本条消息处理）。
pub(crate) async fn read_handshake_assembled<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<(u8, [u8; 5], Vec<u8>)> {
    let (typ, hdr, body) = read_raw_record(r).await?;
    if typ != 22 {
        return Ok((typ, hdr, body));
    }
    let mut acc = body;
    let mut records = 1usize;
    loop {
        if acc.len() >= 4 {
            let need = 4 + u32::from_be_bytes([0, acc[1], acc[2], acc[3]]) as usize;
            if acc.len() >= need {
                acc.truncate(need);
                return Ok((typ, hdr, acc));
            }
            if need > MAX_PLAIN + 512 || records > 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "tls: handshake too large",
                ));
            }
        }
        let (t2, _h2, b2) = read_raw_record(r).await?;
        if t2 != 22 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls: handshake record interleaved with non-handshake record",
            ));
        }
        acc.extend_from_slice(&b2);
        records += 1;
    }
}

pub(crate) async fn read_record<R: AsyncRead + Unpin>(
    r: &mut R,
    keys: &mut TrafficKeys,
) -> io::Result<(u8, Vec<u8>)> {
    loop {
        let (typ, hdr, body) = read_raw_record(r).await?;
        match typ {
            20 => continue, // compatibility ChangeCipherSpec
            21 => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "tls: alert from peer",
                ))
            }
            23 => {
                if std::env::var_os("RXRAY_DBG").is_some() {
                    let hx = |b: &[u8]| {
                        b.iter()
                            .take(12)
                            .map(|x| format!("{:02x}", x))
                            .collect::<String>()
                    };
                    eprintln!("CDBG raw23 len={} head={}", body.len(), hx(&body));
                }
                let plain = keys.decrypt(&body, &hdr)?;
                // RFC 8446 5.2: plaintext = content || type || zeros(padding)
                let mut end = plain.len();
                while end > 0 && plain[end - 1] == 0 {
                    end -= 1;
                }
                if end == 0 {
                    continue;
                }
                let inner = plain[end - 1];
                return Ok((inner, plain[..end - 1].to_vec()));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tls: unexpected record type {other}"),
                ))
            }
        }
    }
}

pub(crate) async fn write_record<W: AsyncWrite + Unpin>(
    w: &mut W,
    keys: &mut TrafficKeys,
    inner: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut plain = Vec::with_capacity(payload.len() + 1);
    plain.extend_from_slice(payload);
    plain.push(inner);
    // TLS 1.3 passes the 5-byte record header as AEAD associated data, so the
    // header (including the ciphertext length) has to be built first.
    let ct_len = plain.len() + 16;
    let mut hdr = [23u8, 3, 3, 0, 0];
    hdr[3] = (ct_len >> 8) as u8;
    hdr[4] = (ct_len & 0xff) as u8;
    let body = keys.encrypt(&plain, &hdr);
    let mut framed = Vec::with_capacity(5 + body.len());
    framed.extend_from_slice(&hdr);
    framed.extend_from_slice(&body);
    w.write_all(&framed).await?;
    w.flush().await
}

/// TLS 1.3 stream: record IO is done by two background tasks, while the
/// public side is a pair of channels, so it can be split like a normal socket.
pub struct Tls13Stream {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
    /// XTLS Vision `Direct`: once set the reader task stops decrypting and hands
    /// the raw TCP bytes upwards (the peer switched its downlink to raw).
    raw_read: Arc<AtomicBool>,
    /// Set by the vision client so the reader task can spot `CMD_DIRECT` in the
    /// decrypted payload before it starts handing raw bytes upwards.
    vision_uuid: Arc<std::sync::Mutex<Option<[u8; 16]>>>,
    /// SNI sent by the peer, when this stream was produced by a server handshake.
    sni: Option<String>,
    /// First ALPN protocol offered by the peer (the server echoes that one).
    alpn: Option<String>,
    /// 主动关闭信号：通知读侧任务放弃 socket（否则读半端会让 TCP 一直 ESTABLISHED）。
    close: Arc<tokio::sync::Notify>,
}

impl Tls13Stream {
    /// Attaches the client-visible handshake metadata used by VLESS fallbacks.
    pub(crate) fn with_handshake_meta(mut self, sni: Option<String>, alpn: Option<String>) -> Self {
        self.sni = sni;
        self.alpn = alpn;
        self
    }

    /// Called when a `CommandPaddingDirect` block has been consumed: everything
    /// after it on this connection is raw.
    pub fn set_vision_uuid(&self, uuid: [u8; 16]) {
        *self.vision_uuid.lock().unwrap() = Some(uuid);
    }

    pub fn raw_downlink_flag(&self) -> Arc<AtomicBool> {
        self.raw_read.clone()
    }

    pub fn switch_raw_downlink(&self) {
        self.raw_read.store(true, Ordering::SeqCst);
    }

    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// 任意可拆分的字节流（TcpStream 或 finalmask 的 fragment 包装层）。
    pub(crate) fn from_stream<S>(
        stream: S,
        mut read_keys: TrafficKeys,
        mut write_keys: TrafficKeys,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rh, mut wh) = tokio::io::split(stream);
        let (tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (out_tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let raw_read = Arc::new(AtomicBool::new(false));
        let raw_flag = raw_read.clone();
        let close = Arc::new(tokio::sync::Notify::new());
        let close_r = close.clone();
        let vision_uuid = Arc::new(std::sync::Mutex::new(None));
        let uuid_flag = vision_uuid.clone();

        tokio::spawn(async move {
            loop {
                if raw_flag.load(Ordering::SeqCst) {
                    // Vision direct copy: the peer no longer wraps the inner TLS in
                    // the outer record layer, so pass bytes through untouched.
                    let mut buf = vec![0u8; 64 * 1024];
                    let read = tokio::select! {
                        r = rh.read(&mut buf) => r,
                        _ = close_r.notified() => break,
                    };
                    match read {
                        Ok(0) => break,
                        Ok(n) => {
                            if out_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                let rec = tokio::select! {
                    r = read_record(&mut rh, &mut read_keys) => r,
                    _ = close_r.notified() => break,
                };
                match rec {
                    Ok((23, p)) => {
                        let uuid = *uuid_flag.lock().unwrap();
                        if crate::vision::payload_has_direct(&p, uuid.as_ref()) {
                            raw_flag.store(true, Ordering::SeqCst);
                        }
                        if p.is_empty() {
                            // Xray may emit zero-length application-data records; forwarding
                            // them would look like EOF to the reader.
                            continue;
                        }
                        if std::env::var_os("RXRAY_DBG").is_some() {
                            eprintln!("CDBG rdr data {} bytes", p.len());
                        }
                        if out_tx.send(p).is_err() {
                            break;
                        }
                    }
                    Ok((22, _)) => continue, // post-handshake messages are ignored
                    Ok((_, _)) => continue,
                    Err(e) => {
                        if std::env::var_os("RXRAY_DBG").is_some() {
                            eprintln!("CDBG reader error: {e}");
                        }
                        break;
                    }
                }
            }
        });

        tokio::spawn(async move {
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("CDBG writer task started");
            }
            while let Some(p) = in_rx.recv().await {
                if std::env::var_os("RXRAY_DBG").is_some() {
                    eprintln!("CDBG writer got {} bytes", p.len());
                }
                if let Err(e) = write_record(&mut wh, &mut write_keys, 23, &p).await {
                    if std::env::var_os("RXRAY_DBG").is_some() {
                        eprintln!("CDBG writer error: {e}");
                    }
                    break;
                }
            }
        });

        Self {
            tx,
            rx,
            pending: Vec::new(),
            raw_read,
            vision_uuid,
            sni: None,
            alpn: None,
            close,
        }
    }

    /// 主动关闭：让读侧任务退出，从而释放底层 socket。
    pub(crate) fn closer(&self) -> Arc<tokio::sync::Notify> {
        self.close.clone()
    }
}

/// 批次 387：`Tls13Stream` 用 `io::split` 把 socket 的两个半端交给两个后台任务，
/// 只 drop 结构体并不会关连接（客户端会一直挂着等下行的 FIN）。drop 时通知读任务退出，
/// 写任务因 `tx` 关闭自行退出，两个半端一起释放，socket 才会被真正关闭。
impl Drop for Tls13Stream {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

impl AsyncRead for Tls13Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(p)) => self.pending = p,
            }
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tls13Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.tx.send(buf.to_vec()).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls: writer gone",
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct RealityClient {
    pub server_pub: [u8; 32],
    pub short_id: Vec<u8>,
}

fn build_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    mlkem_ek: Option<&[u8]>,
    alpn: &[String],
) -> Vec<u8> {
    let mut ext = Vec::new();
    {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&body);
    }
    // supported_groups: x25519, plus X25519MLKEM768 when a hybrid share is offered
    let mut groups: Vec<u16> = Vec::new();
    if mlkem_ek.is_some() {
        groups.push(0x11ec);
    }
    groups.push(29);
    ext.extend_from_slice(&10u16.to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        ext.extend_from_slice(&g.to_be_bytes());
    }
    // signature_algorithms
    {
        let algs: [u16; 5] = [0x0807, 0x0804, 0x0403, 0x0503, 0x0603];
        ext.extend_from_slice(&13u16.to_be_bytes());
        ext.extend_from_slice(&((algs.len() * 2 + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            ext.extend_from_slice(&a.to_be_bytes());
        }
    }
    // key_share: x25519 entry, plus X25519MLKEM768 (mlkem ek || x25519 pub)
    {
        let mut list = Vec::new();
        // Upstream REALITY scans key shares in order and stops at the first
        // X25519 entry, so the hybrid share has to come first.
        if let Some(ek) = mlkem_ek {
            list.extend_from_slice(&0x11ecu16.to_be_bytes());
            list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            list.extend_from_slice(ek);
            list.extend_from_slice(eph_pub);
        }
        list.extend_from_slice(&29u16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
    }
    // ALPN（extension 16）：只在调用方显式要求时发送（masque 走 h2 需要 `h2`）。
    if !alpn.is_empty() {
        let mut list = Vec::new();
        // RFC 7301：ProtocolNameList 总长是 u16，每个 ProtocolName 的长度是 u8。
        for p in alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        ext.extend_from_slice(&16u16.to_be_bytes());
        ext.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
    }
    // supported_versions: TLS 1.3
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&3u16.to_be_bytes());
    ext.push(2u8); // supported_versions vector length is a single byte
    ext.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut msg = Vec::new();
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id placeholder
                                       // RFC 8446 4.1.2: cipher_suites is a vector<uint16>, so its length field
                                       // counts bytes, not suites. Advertise the same three suites, in the same
                                       // order, that Go's crypto/tls (hence the official Xray) sends.
    let offered: Vec<Suite> = match std::env::var("RXRAY_CLIENT_SUITE") {
        Ok(v) => v
            .split(',')
            .filter_map(|s| u16::from_str_radix(s.trim(), 16).ok())
            .filter_map(Suite::from_id)
            .collect(),
        Err(_) => Suite::CLIENT_ORDER.to_vec(),
    };
    msg.extend_from_slice(&((offered.len() * 2) as u16).to_be_bytes());
    for suite in &offered {
        msg.extend_from_slice(&suite.id().to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

fn seal_reality_session_id(
    reality: &RealityClient,
    random: &[u8; 32],
    eph_secret: &StaticSecret,
    hello_zeroed: &[u8],
    session_id: &mut [u8; 32],
) -> io::Result<[u8; 32]> {
    let shared = eph_secret.diffie_hellman(&PublicKey::from(reality.server_pub));
    let hk = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::other("reality: hkdf"))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    session_id[0] = 1;
    session_id[1] = 0;
    session_id[2] = 0;
    session_id[3] = 0;
    session_id[4..8].copy_from_slice(&now.to_be_bytes());
    let sid_len = reality.short_id.len().min(8);
    session_id[8..8 + sid_len].copy_from_slice(&reality.short_id[..sid_len]);

    let cipher = Aes256Gcm::new(GenericArray::from_slice(&auth_key));
    let nonce = GenericArray::from_slice(&random[20..32]);
    let sealed = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &session_id[..16],
                aad: hello_zeroed,
            },
        )
        .map_err(|_| io::Error::other("reality: seal"))?;
    session_id.copy_from_slice(&sealed[..32]);
    Ok(auth_key)
}

/// Authenticate the REALITY server from its camouflage certificate.
///
/// Upstream overwrites the certificate's trailing signature field with
/// `HMAC-SHA512(authKey, ed25519_pubkey)`; recomputing it is the whole point of
/// not needing a CA. Returns the certificate's ed25519 public key.
fn verify_reality_cert(auth_key: &[u8; 32], der: &[u8]) -> io::Result<[u8; 32]> {
    fn bad(msg: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
    }
    if der.len() < 64 + 32 {
        return Err(bad("reality: certificate too short"));
    }
    // SPKI of ed25519: OID 1.3.101.112 (06 03 2b 65 70) then 03 21 00 <32 bytes>.
    let oid: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let mut pubkey = None;
    for i in 0..der.len().saturating_sub(5) {
        if der[i..i + 5] == oid {
            let p = i + 5;
            if der.len() >= p + 37 && der[p..p + 3] == [0x03, 0x21, 0x00] {
                let mut k = [0u8; 32];
                k.copy_from_slice(&der[p + 3..p + 35]);
                pubkey = Some(k);
                break;
            }
        }
    }
    let pubkey = pubkey.ok_or_else(|| bad("reality: no ed25519 key in certificate"))?;

    let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(auth_key).expect("hmac key");
    mac.update(&pubkey);
    let expect = mac.finalize().into_bytes();
    if expect[..] != der[der.len() - 64..] {
        return Err(bad(
            "reality: server certificate is not ours (auth HMAC mismatch)",
        ));
    }
    Ok(pubkey)
}

/// Check the CertificateVerify signature with the REALITY certificate key.
fn verify_certificate_verify(
    pubkey: &[u8; 32],
    body: &[u8],
    transcript_hash: &[u8],
) -> io::Result<()> {
    fn bad(msg: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
    }
    if body.len() < 4 {
        return Err(bad("reality: short certificate verify"));
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if scheme != 0x0807 || body.len() < 4 + sig_len {
        return Err(bad("reality: unexpected certificate verify scheme"));
    }
    let sig = ed25519_dalek::Signature::from_slice(&body[4..4 + sig_len])
        .map_err(|_| bad("reality: bad ed25519 signature"))?;
    // RFC 8446 §4.4.3: Ed25519 signs
    //   64 spaces + "TLS 1.3, server CertificateVerify" + 0x00 + Transcript-Hash
    let mut signed = Vec::with_capacity(64 + 33 + 1 + 32);
    signed.extend_from_slice(&[0x20u8; 64]);
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(transcript_hash);
    let key = ed25519_dalek::VerifyingKey::from_bytes(pubkey)
        .map_err(|_| bad("reality: bad ed25519 pubkey"))?;
    key.verify_strict(&signed, &sig)
        .map_err(|_| bad("reality: certificate verify mismatch"))
}

fn parse_server_hello(body: &[u8]) -> io::Result<(u16, u16, Vec<u8>)> {
    // `body` is a whole handshake message, so skip the 4-byte handshake header
    // (msg_type + uint24 length) before the ServerHello fields.
    let mut off = 4 + 2 + 32;
    let sid_len = body[off] as usize;
    off += 1 + sid_len;
    if off + 2 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls: short server hello",
        ));
    }
    let cipher = u16::from_be_bytes([body[off], body[off + 1]]);
    off += 3;
    if off + 2 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls: sh extensions missing",
        ));
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    let end = (off + ext_total).min(body.len());
    let mut share: Option<(u16, Vec<u8>)> = None;
    while off + 4 <= end {
        let et = u16::from_be_bytes([body[off], body[off + 1]]);
        let el = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + el > end {
            break;
        }
        if et == 51 && el >= 4 && share.is_none() {
            let group = u16::from_be_bytes([body[off], body[off + 1]]);
            let kl = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
            if off + 4 + kl <= end {
                share = Some((group, body[off + 4..off + 4 + kl].to_vec()));
            }
        }
        off += el;
    }
    let (group, data) = share.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "tls: no key share in server hello",
        )
    })?;
    Ok((cipher, group, data))
}

pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, None, false, &[], None).await
}

/// 官方 pcs/vcn 语义（`transport/internet/tls` 的 `verifyPeerCert`）：非空时由
/// `crate::peer_verify` 统一校验，pcs 命中叶证书即放行、命中链上证书当锚点、vcn 逐名验。
pub async fn connect_policy<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, None, false, &alpn, Some(policy)).await
}

/// 带 ALPN 的握手：`alpn` 为空时与 `connect` 完全一致（不下发 extension 16）。
/// masque 的 HTTP/2 出站走这条路径，`alpn = ["h2"]`。
pub async fn connect_with_alpn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    pin: Option<[u8; 32]>,
    insecure: bool,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, pin, insecure, &alpn, None).await
}

/// 带 ALPN 的 policy 版握手：masque 的 h2 出站用 `alpn = ["h2"]`，证书校验走 pcs/vcn。
pub async fn connect_with_alpn_policy<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, None, false, &alpn, Some(policy)).await
}

/// `insecure` skips certificate authentication entirely (official `allowInsecure`,
/// useful for self-signed trojan/tls servers).
pub async fn connect_insecure<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    pin: Option<[u8; 32]>,
    insecure: bool,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, pin, insecure, &[], None).await
}

async fn handshake<S>(
    mut stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    pin: Option<[u8; 32]>,
    insecure: bool,
    alpn: &[String],
    policy: Option<&crate::peer_verify::TlsClientPolicy>,
) -> io::Result<Tls13Stream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut insecure = insecure;
    let mut rng = OsRng;
    let mut reality_auth_key = [0u8; 32];
    let mut reality_cert_key: Option<[u8; 32]> = None;
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let eph_secret = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_secret);
    // ML-KEM768 key share is advertised by default (matches Xray 26.x); set
    // RXRAY_NO_MLKEM=1 to send a plain x25519-only ClientHello for diagnostics.
    let hybrid = std::env::var_os("RXRAY_NO_MLKEM").is_none();
    let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut OsRng);
    let mlkem_ek_bytes = mlkem_ek.as_bytes();

    let mut hello = build_client_hello(
        sni,
        &random,
        eph_pub.as_bytes(),
        if hybrid {
            Some(mlkem_ek_bytes.as_slice())
        } else {
            None
        },
        alpn,
    );
    let mut session_id = [0u8; 32];
    if let Some(ref r) = reality {
        reality_auth_key =
            seal_reality_session_id(r, &random, &eph_secret, &hello, &mut session_id)?;
    } else {
        let mut sid = [0u8; 32];
        rng.fill_bytes(&mut sid);
        hello[39..71].copy_from_slice(&sid);
    }
    if std::env::var_os("RXRAY_DBG").is_some() {
        let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        eprintln!(
            "CDBG ephpub={} sid={}",
            hx(eph_pub.as_bytes()),
            hx(&session_id)
        );
    }
    let mut zeroed = hello.clone();
    if reality.is_some() {
        hello[39..71].copy_from_slice(&session_id);
        zeroed[39..71].copy_from_slice(&[0u8; 32]);
    }

    let mut rec = Vec::with_capacity(hello.len() + 5);
    rec.extend_from_slice(&[
        22u8,
        3,
        1,
        (hello.len() >> 8) as u8,
        (hello.len() & 0xff) as u8,
    ]);
    rec.extend_from_slice(&hello);
    stream.write_all(&rec).await?;
    stream.flush().await?;

    let mut transcript = hello.clone();

    let (typ, _hdr, body) = read_handshake_assembled(&mut stream).await?;
    if typ != 22 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tls: expected server hello",
        ));
    }
    let (cipher_suite, share_group, share_data) = parse_server_hello(&body)?;
    let suite = Suite::from_id(cipher_suite).ok_or_else(|| {
        io::Error::other(format!("tls: cipher {cipher_suite:#06x} not implemented"))
    })?;
    // REALITY note: the REALITY server forwards a ClientHello whose session_id it
    // may have rewritten; the upstream target echoes that rewritten id back. The
    // handshake transcript must use the CH *as the ECDH peer saw it*, so adopt the
    // echoed id when it differs from the one we sent.
    if body.len() > 39 {
        let sid_len = body[38] as usize;
        if sid_len == 32 && body.len() >= 39 + 32 {
            let echoed = &body[39..71];
            if echoed != &hello[39..71] {
                if std::env::var_os("RXRAY_DBG").is_some() {
                    let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
                    eprintln!("CDBG sid sent={} echoed={}", hx(&hello[39..71]), hx(echoed));
                }
                hello[39..71].copy_from_slice(echoed);
            }
        }
    }
    transcript.extend_from_slice(&body);

    // Hybrid key share: X25519MLKEM768 = ML-KEM shared secret || X25519 shared secret
    let shared: Vec<u8> = if share_group == 0x11ec && share_data.len() >= 32 {
        let ct_len = share_data.len() - 32;
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&share_data[..ct_len])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: bad mlkem ciphertext"))?;
        let ss = mlkem_dk
            .decapsulate(&ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: mlkem decapsulate"))?;
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&share_data[ct_len..]);
        let x = eph_secret.diffie_hellman(&PublicKey::from(peer_x));
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&ss[..]);
        out.extend_from_slice(x.as_bytes());
        out
    } else if share_group == 0x001d && share_data.len() == 32 {
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&share_data);
        eph_secret
            .diffie_hellman(&PublicKey::from(peer_x))
            .as_bytes()
            .to_vec()
    } else {
        return Err(io::Error::other(format!(
            "tls: unsupported server key share group {share_group:#06x}"
        )));
    };
    let hl = suite.hash_len();
    let zeros = vec![0u8; hl];
    let early = suite.hkdf_extract(&zeros, &zeros);
    // RFC 8448: "derived" uses the empty-transcript hash as context, not an empty context
    let empty_th = suite.transcript_hash(&[]);
    let derived = suite.expand_label(&early, "derived", &empty_th, hl);
    let hs_secret = suite.hkdf_extract(&derived, &shared);
    let th = suite.transcript_hash(&transcript);
    let client_hs = suite.expand_label(&hs_secret, "c hs traffic", &th, hl);
    let server_hs = suite.expand_label(&hs_secret, "s hs traffic", &th, hl);
    let mut rkeys = TrafficKeys::from_secret(suite, &server_hs);
    let mut wkeys = TrafficKeys::from_secret(suite, &client_hs);

    if std::env::var_os("RXRAY_DBG").is_some() {
        let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        eprintln!(
            "CDBG th={} c_hs={} s_hs={} suite={:?} shared_len={} shared={}",
            hx(&th),
            hx(&client_hs),
            hx(&server_hs),
            suite,
            shared.len(),
            hx(&shared)
        );
    }
    if let Some(path) = std::env::var_os("RXRAY_KEYLOG") {
        let hx = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            use std::io::Write;
            let _ = writeln!(
                f,
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}",
                hx(&random),
                hx(&client_hs)
            );
            let _ = writeln!(
                f,
                "SERVER_HANDSHAKE_TRAFFIC_SECRET {} {}",
                hx(&random),
                hx(&server_hs)
            );
            let _ = writeln!(f, "EPHPRIV {}", hx(eph_secret.as_bytes()));
            let _ = writeln!(f, "SHARED {}", hx(&shared));
            let _ = writeln!(f, "TRANSCRIPT {}", hx(&transcript));
        }
    }
    let server_finished_key = suite.expand_label(&server_hs, "finished", &[], hl);
    let client_finished_key = suite.expand_label(&client_hs, "finished", &[], hl);

    let mut server_finished = false;
    // EncryptedExtensions（消息类型 8）里带回 ALPN 协商结果：RFC 7301 下服务端只会
    // 回一个协议名，客户端据此决定走 h2 还是 HTTP/1.1（官方 `http.Transport`
    // `ForceAttemptHTTP2` 也靠这个结果回落）。
    let mut negotiated_alpn: Option<String> = None;
    // Handshake messages may span several records (the Certificate message is
    // routinely 5 kB+), so accumulate plaintext across records and only consume
    // a message once its full length is present. Parsing per record and
    // `break`-ing on a partial message silently drops those bytes and makes the
    // Finished MAC mismatch.
    let mut hsbuf: Vec<u8> = Vec::new();
    while !server_finished {
        let (ct, plain) = read_record(&mut stream, &mut rkeys).await?;
        if std::env::var_os("RXRAY_DBG").is_some() {
            eprintln!("CDBG recv ct={} len={}", ct, plain.len());
        }
        if ct != 22 {
            continue;
        }
        hsbuf.extend_from_slice(&plain);
        loop {
            if hsbuf.len() < 4 {
                if std::env::var_os("RXRAY_DBG").is_some() {
                    eprintln!(
                        "CDBG hsbuf wait more, have={} left={}",
                        hsbuf.len(),
                        hsbuf.len()
                    );
                }
                break;
            }
            let ml = ((hsbuf[1] as usize) << 16) | ((hsbuf[2] as usize) << 8) | (hsbuf[3] as usize);
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("CDBG hsbuf mt={} ml={} avail={}", hsbuf[0], ml, hsbuf.len());
            }
            if hsbuf.len() < 4 + ml {
                break;
            }
            let mt = hsbuf[0];
            let msg = hsbuf[..4 + ml].to_vec();
            if mt == 20 {
                let th_before = suite.transcript_hash(&transcript);
                let expect = finished_mac(suite, &server_finished_key, &th_before);
                if ml != hl || msg[4..] != expect[..] {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls: server finished mismatch",
                    ));
                }
                transcript.extend_from_slice(&msg);
                server_finished = true;
            } else if mt == 11 {
                // Certificate: context(0) + uint24 list len, entries are
                // uint24 der len, der, uint16 extensions len.
                let body = &msg[4..];
                if body.len() < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality: short certificate",
                    ));
                }
                let list_len =
                    ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | body[3] as usize;
                let end = (4 + list_len).min(body.len());
                let mut off = 4;
                let mut leaf = None;
                let mut chain: Vec<Vec<u8>> = Vec::new();
                while off + 3 <= end {
                    let l = ((body[off] as usize) << 16)
                        | ((body[off + 1] as usize) << 8)
                        | body[off + 2] as usize;
                    off += 3;
                    if off + l > end {
                        break;
                    }
                    if leaf.is_none() {
                        leaf = Some(body[off..off + l].to_vec());
                    } else {
                        chain.push(body[off..off + l].to_vec());
                    }
                    off += l + 2; // entry extensions
                }
                let leaf = leaf.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality: empty certificate list",
                    )
                })?;
                if let Some(pol) = policy.filter(|p| !p.is_empty()) {
                    let leaf_der = rustls::pki_types::CertificateDer::from(leaf.clone());
                    let chain_der: Vec<rustls::pki_types::CertificateDer<'_>> = chain
                        .iter()
                        .cloned()
                        .map(rustls::pki_types::CertificateDer::from)
                        .collect();
                    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
                    let name =
                        rustls::pki_types::ServerName::try_from(sni.to_string()).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidInput, format!("tls: {e}"))
                        })?;
                    pol.verifier(provider)
                        .verify_server_cert(
                            &leaf_der,
                            &chain_der,
                            &name,
                            &[],
                            rustls::pki_types::UnixTime::now(),
                        )
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                crate::tls13::official_tls_error_text(&e.to_string()),
                            )
                        })?;
                    reality_cert_key = Some([0u8; 32]);
                    insecure = true;
                } else if let Some(want) = pin {
                    // pinnedPeerCertSha256: trust the leaf only if its SPKI-less
                    // DER digest matches. No chain validation, same as upstream.
                    use sha2::Digest as _;
                    let got = sha2::Sha256::digest(&leaf);
                    if got[..] != want[..] {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "tls: pinned peer certificate mismatch",
                        ));
                    }
                    reality_cert_key = Some([0u8; 32]);
                    insecure = true;
                } else if insecure {
                    // allowInsecure: accept whatever certificate the peer sent.
                    reality_cert_key = Some([0u8; 32]);
                } else {
                    reality_cert_key = Some(verify_reality_cert(&reality_auth_key, &leaf)?);
                }
                if std::env::var_os("RXRAY_DBG").is_some() {
                    eprintln!("CDBG reality server cert authenticated");
                }
                transcript.extend_from_slice(&msg);
            } else if mt == 8 {
                // EncryptedExtensions: body(2) extensions length + 若干 extension。
                if msg.len() >= 6 {
                    let total = u16::from_be_bytes([msg[4], msg[5]]) as usize;
                    let mut off = 6;
                    let end = (6 + total).min(msg.len());
                    while off + 4 <= end {
                        let kind = u16::from_be_bytes([msg[off], msg[off + 1]]);
                        let len = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
                        off += 4;
                        if off + len > end {
                            break;
                        }
                        // extension 16 = application_layer_protocol_negotiation：
                        // ProtocolNameList(2) + ProtocolName(len u8 + 名字)。
                        if kind == 16 {
                            negotiated_alpn = parse_alpn_extension(&msg[off..off + len]);
                        }
                        off += len;
                    }
                }
                transcript.extend_from_slice(&msg);
            } else if mt == 15 {
                let key = reality_cert_key.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "reality: certificate verify before certificate",
                    )
                })?;
                let th_before = suite.transcript_hash(&transcript);
                if !insecure {
                    verify_certificate_verify(&key, &msg[4..], &th_before)?;
                }
                if std::env::var_os("RXRAY_DBG").is_some() {
                    eprintln!("CDBG reality certificate verify ok");
                }
                transcript.extend_from_slice(&msg);
            } else {
                transcript.extend_from_slice(&msg);
            }
            hsbuf.drain(..4 + ml);
            if server_finished {
                break;
            }
        }
    }

    if reality_cert_key.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reality: server never presented a verifiable certificate",
        ));
    }
    let derived2 = suite.expand_label(&hs_secret, "derived", &empty_th, hl);
    let master = suite.hkdf_extract(&derived2, &zeros);
    let th_app = suite.transcript_hash(&transcript);
    let client_app = suite.expand_label(&master, "c ap traffic", &th_app, hl);
    let server_app = suite.expand_label(&master, "s ap traffic", &th_app, hl);

    let th_client = suite.transcript_hash(&transcript);
    let verify = finished_mac(suite, &client_finished_key, &th_client);
    let mut fin = vec![20u8, 0, 0, hl as u8];
    fin.extend_from_slice(&verify);
    write_record(&mut stream, &mut wkeys, 22, &fin).await?;
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("CDBG client finished sent");
    }

    let mut out = Tls13Stream::from_stream(
        stream,
        TrafficKeys::from_secret(suite, &server_app),
        TrafficKeys::from_secret(suite, &client_app),
    );
    out.alpn = negotiated_alpn;
    Ok(out)
}

// Keep OwnedReadHalf/OwnedWriteHalf referenced for clarity of the split design.
#[allow(dead_code)]
type _Halves = (OwnedReadHalf, OwnedWriteHalf);

/// 解析 ALPN 扩展体（`ProtocolNameList`）：`u16` 列表长度 + 若干 `u8` 长度前缀的协议名。
/// 服务端只会回一个协议名，这里取第一个；未协商（服务端不回该扩展）返回 `None`。
pub(crate) fn parse_alpn_extension(body: &[u8]) -> Option<String> {
    if body.len() < 3 {
        return None;
    }
    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if list_len < 1 || list_len + 2 > body.len() {
        return None;
    }
    let n = body[2] as usize;
    if n == 0 || n + 3 > body.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&body[3..3 + n]).to_string())
}

#[test]
fn encrypted_extensions_alpn_is_parsed() {
    // Node/Rust 服务端常见形态：列表长度 3 + 名字 "h2"。
    assert_eq!(
        parse_alpn_extension(&[0, 3, 2, b'h', b'2']),
        Some("h2".to_string())
    );
    assert_eq!(
        parse_alpn_extension(&[0, 8, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']),
        Some("http/1.1".to_string())
    );
    // 空列表 / 截断 / 没有该扩展。
    assert_eq!(parse_alpn_extension(&[]), None);
    assert_eq!(parse_alpn_extension(&[0, 3, 2, b'h']), None);
    assert_eq!(parse_alpn_extension(&[0, 0]), None);
}

#[cfg(test)]
mod alpn_tests {
    use super::*;

    /// 从 ClientHello 里取出扩展列表（只够测试用：跳过定长头与 SNI 可变部分）。
    fn extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut off = 4 + 2 + 32 + 1 + hello[4 + 2 + 32] as usize; // 头 + random + session id
        let suites = u16::from_be_bytes([hello[off], hello[off + 1]]) as usize;
        off += 2 + suites + 1 + 1; // cipher suites + compression
        let total = u16::from_be_bytes([hello[off], hello[off + 1]]) as usize;
        off += 2;
        let end = off + total;
        let mut out = Vec::new();
        while off + 4 <= end {
            let kind = u16::from_be_bytes([hello[off], hello[off + 1]]);
            let len = u16::from_be_bytes([hello[off + 2], hello[off + 3]]) as usize;
            out.push((kind, hello[off + 4..off + 4 + len].to_vec()));
            off += 4 + len;
        }
        out
    }

    fn hello_with(alpn: &[&str]) -> Vec<u8> {
        let random = [7u8; 32];
        let eph = [9u8; 32];
        build_client_hello(
            "example.com",
            &random,
            &eph,
            None,
            &alpn.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn no_alpn_extension_by_default() {
        let hello = hello_with(&[]);
        assert!(extensions(&hello).iter().all(|(k, _)| *k != 16));
    }

    #[test]
    fn alpn_extension_lists_every_protocol() {
        let hello = hello_with(&["h2", "http/1.1"]);
        let ext = extensions(&hello);
        let body = ext
            .iter()
            .find(|(k, _)| *k == 16)
            .expect("ALPN extension")
            .1
            .clone();
        let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        assert_eq!(list_len, body.len() - 2);
        assert_eq!(body[2], 2);
        assert_eq!(&body[3..5], b"h2");
        assert_eq!(body[5], 8);
        assert_eq!(&body[6..14], b"http/1.1");
    }
}
