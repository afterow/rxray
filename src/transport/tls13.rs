use crate::util::lockok::LockOk;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem1024, MlKem768};
// P-521（0x0019）ring 不支持，使用 RustCrypto p521 crate 的临时 ECDH。
use p521::ecdh::EphemeralSecret as P521EphemeralSecret;
use p521::elliptic_curve::Generate;
use p521::{PublicKey as P521PublicKey, Sec1Point as P521Sec1Point};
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

/// Finished 的 `verify_data = HMAC(finished_key, transcript_hash)`，哈希随套件而定。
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
                // RFC 8446 5.2：明文 = content || type || 补零(padding)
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

/// TLS 1.3 单个记录的明文上限（含 1 字节内层内容类型要占掉 1 字节）。
///
/// 官方（Go `crypto/tls`）写记录时按 `maxPayloadSize` 分片，单个记录明文不超过
/// 16384 字节；超了就会被对端当 `record overflow` 直接断链。直连 relay 一次能写到
/// 32 KiB，所以这里必须自己切片，否则超过 16 KiB 的响应整条发不出去。
const MAX_RECORD_PLAINTEXT: usize = 16 * 1024 - 1;

pub(crate) async fn write_record<W: AsyncWrite + Unpin>(
    w: &mut W,
    keys: &mut TrafficKeys,
    inner: u8,
    payload: &[u8],
) -> io::Result<()> {
    for chunk in payload.chunks(MAX_RECORD_PLAINTEXT) {
        write_one_record(w, keys, inner, chunk).await?;
    }
    w.flush().await
}

async fn write_one_record<W: AsyncWrite + Unpin>(
    w: &mut W,
    keys: &mut TrafficKeys,
    inner: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut plain = Vec::with_capacity(payload.len() + 1);
    plain.extend_from_slice(payload);
    plain.push(inner);
    // TLS 1.3 把 5 字节记录头也作为 AEAD 的附加数据，因此必须先
    // 生成头（其中包含密文长度）。
    let ct_len = plain.len() + 16;
    let mut hdr = [23u8, 3, 3, 0, 0];
    hdr[3] = (ct_len >> 8) as u8;
    hdr[4] = (ct_len & 0xff) as u8;
    let body = keys.encrypt(&plain, &hdr);
    let mut framed = Vec::with_capacity(5 + body.len());
    framed.extend_from_slice(&hdr);
    framed.extend_from_slice(&body);
    w.write_all(&framed).await
}

/// TLS 1.3 流：记录层 IO 由两个后台任务负责，对外
/// 暴露一对通道，因此可以像普通套接字一样被拆分。
pub struct Tls13Stream {
    /// 写入队列；`shutdown` 时置 `None` 让写任务排空后退出。
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// 写任务排空并退出后回一个信号，`poll_shutdown` 等它，
    /// 否则关闭连接时最后一批明文可能还没落盘（fallback 回包偶发丢失）。
    done_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
    /// XTLS Vision `Direct`：置位后读任务停止解密，直接把
    /// 原始 TCP 字节上交（对端已把下行切到裸流）。
    raw_read: Arc<AtomicBool>,
    /// 由 vision 客户端置位，读任务据此能在解密后的载荷里
    /// 发现 `CMD_DIRECT`，然后开始上交裸字节。
    vision_uuid: Arc<std::sync::Mutex<Option<[u8; 16]>>>,
    /// 对端发来的 SNI，仅当该流由服务端握手产生时存在。
    sni: Option<String>,
    /// 对端提供的第一个 ALPN 协议（服务端回显的就是它）。
    alpn: Option<String>,
    /// 服务端证书链（叶证书在前）。只有 `tls ping` 这类诊断入口会用到，
    /// 普通连接留空，不额外占用内存。
    peer_certs: Vec<Vec<u8>>,
    /// 协商出的密钥交换组（IANA codepoint），用于判断是否谈成了 PQ 混合。
    kex_group: Option<u16>,
    /// 主动关闭信号：通知读侧任务放弃 socket（否则读半端会让 TCP 一直 ESTABLISHED）。
    close: Arc<tokio::sync::Notify>,
    /// 底层 TCP 的本端 / 对端地址。官方在 TLS 载波上打「写失败」那一行时用的正是底层
    /// socket 的地址（`write tcp <local>-><peer>`），所以握手前由调用方把地址存进来。
    /// 服务端握手产生的流、以及非 TCP 底层的流都留空。
    carrier: Option<Box<(String, String)>>,
    /// 写任务在底层 socket 上写失败后置位：此后 poll_write 直接报 `BrokenPipe`，
    /// 而不是把数据丢进队列静默丢掉。上层（mux 载波写循环）需要一次真正的写错误。
    write_dead: Arc<AtomicBool>,
}

impl Tls13Stream {
    /// 挂上 VLESS fallbacks 使用的客户端可见握手元数据。
    /// 服务端证书链（叶证书在前）；未捕获时为空。
    pub fn peer_certs(&self) -> &[Vec<u8>] {
        &self.peer_certs
    }

    /// 握手协商出的密钥交换组（IANA codepoint）；未捕获时为 `None`。
    pub fn kex_group(&self) -> Option<u16> {
        self.kex_group
    }

    pub(crate) fn with_handshake_meta(mut self, sni: Option<String>, alpn: Option<String>) -> Self {
        self.sni = sni;
        self.alpn = alpn;
        self
    }

    /// 某个 `CommandPaddingDirect` 块被消费完时回调：此后本连接上
    /// 的所有内容都是裸流。
    pub fn set_vision_uuid(&self, uuid: [u8; 16]) {
        *self.vision_uuid.lock_ok() = Some(uuid);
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
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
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
                    // Vision direct 拷贝：对端不再把内层 TLS 包在
                    // 外层记录层里，因此字节原样透传。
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
                        let uuid = *uuid_flag.lock_ok();
                        if crate::vision::payload_has_direct(&p, uuid.as_ref()) {
                            raw_flag.store(true, Ordering::SeqCst);
                        }
                        if p.is_empty() {
                            // xray 可能发出零长度的应用数据记录，转发它们
                            // 会被读方当成 EOF。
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

        let wf = Arc::new(AtomicBool::new(false));
        let wf_task = Arc::clone(&wf);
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
                    wf_task.store(true, Ordering::Relaxed);
                    break;
                }
            }
            let _ = done_tx.send(());
        });

        Self {
            tx: Some(tx),
            done_rx: Some(done_rx),
            rx,
            pending: Vec::new(),
            raw_read,
            vision_uuid,
            sni: None,
            alpn: None,
            peer_certs: Vec::new(),
            kex_group: None,
            close,
            carrier: None,
            write_dead: wf,
        }
    }

    /// 记下底层 TCP 的本端 / 对端地址（拨号方在握手前调用）。
    pub(crate) fn set_carrier_addrs(&mut self, local: String, peer: String) {
        self.carrier = Some(Box::new((local, peer)));
    }

    /// 取底层 TCP 的本端 / 对端地址；未记录时返回 `None`。
    pub(crate) fn carrier_addrs(&self) -> Option<(String, String)> {
        self.carrier.as_ref().map(|b| (**b).clone())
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
        if self.write_dead.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls: write failed",
            )));
        }
        let Some(tx) = self.tx.as_ref() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls: writer gone",
            )));
        };
        if tx.send(buf.to_vec()).is_err() {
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

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 关掉写队列，写任务把剩余明文加密发完再退出；等它的信号，
        // 免得调用方立刻 drop 连接把最后一批数据丢掉。
        self.tx.take();
        match self.done_rx.as_mut() {
            Some(rx) => match std::future::Future::poll(Pin::new(rx), cx) {
                Poll::Ready(_) => {
                    self.done_rx = None;
                    Poll::Ready(Ok(()))
                }
                Poll::Pending => Poll::Pending,
            },
            None => Poll::Ready(Ok(())),
        }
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
    // 显式曲线偏好（curvePreferences）：(组 ID, key_share 原始字节)。
    // Some 时 supported_groups 与 key_share 严格按它生成，不再用默认
    // X25519MLKEM768+X25519 组合；None 时保持原默认指纹。
    explicit: Option<&[(u16, Vec<u8>)]>,
) -> Vec<u8> {
    let mut ext = Vec::new();
    // RFC 6066 不允许空的 `host_name`：没有 SNI 时整个扩展都不下发，
    // 否则服务端会直接回 `handshake_failure`（`tls ping` 的「无 SNI」轮就靠这条）。
    if !sni.is_empty() {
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
    // supported_groups：显式 curvePreferences 时严格按配置；否则默认
    // x25519，提供混合份额时再加 X25519MLKEM768。
    let groups: Vec<u16> = match explicit {
        Some(shares) => shares.iter().map(|(g, _)| *g).collect(),
        None => {
            let mut g = Vec::new();
            if mlkem_ek.is_some() {
                g.push(0x11ec);
            }
            g.push(29);
            g
        }
    };
    ext.extend_from_slice(&10u16.to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in &groups {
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
    // key_share：显式偏好时每条 `(组, 份额字节)` 原样编码；否则默认
    // x25519 条目 + X25519MLKEM768（mlkem ek || x25519 pub）。
    {
        let mut list = Vec::new();
        if let Some(shares) = explicit {
            for (g, data) in shares {
                list.extend_from_slice(&g.to_be_bytes());
                list.extend_from_slice(&(data.len() as u16).to_be_bytes());
                list.extend_from_slice(data);
            }
        } else {
            // 上游 REALITY 按顺序扫描密钥份额，遇到第一个
            // X25519 条目就停下，所以混合份额必须排在前面。
            if let Some(ek) = mlkem_ek {
                list.extend_from_slice(&0x11ecu16.to_be_bytes());
                list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
                list.extend_from_slice(ek);
                list.extend_from_slice(eph_pub);
            }
            list.extend_from_slice(&29u16.to_be_bytes());
            list.extend_from_slice(&32u16.to_be_bytes());
            list.extend_from_slice(eph_pub);
        }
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
    // supported_versions：TLS 1.3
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
                                       // RFC 8446 4.1.2：cipher_suites 是 vector<uint16>，其长度字段
                                       // 按字节计数而不是套件个数。这里通告与 Go crypto/tls（也就是官方
                                       // Xray）相同的三个套件，顺序也一致。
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

/// GREASE 值按 RFC 8701：`0x?a?a`，a 随机。
fn next_grease(rng: &mut OsRng) -> u16 {
    let mut b = [0u8; 1];
    rng.fill_bytes(&mut b);
    let v = (b[0] & 0x0f) as u16;
    (v << 12) | (v << 4) | 0x0a0a
}

/// 同一条 hello 里的多个 GREASE 要互不相同。
///
/// 官方 uTLS 每个位置独立取一次随机，实测样本里套件/两个 GREASE 扩展/曲线/版本/签名
/// 六处各不相同；纯随机有 1/16 概率撞成同一个值，撞上时扩展集合就和官方样本对不上，
/// 也会让 `outbound_tls_default_hello` 的「两个 GREASE 扩展是不同值」偶发失败。
/// 这里显式去重：取到用过的值就重抽。
fn next_grease_unique(rng: &mut OsRng, used: &mut Vec<u16>) -> u16 {
    loop {
        let v = next_grease(rng);
        if !used.contains(&v) {
            used.push(v);
            return v;
        }
    }
}

fn rand_bytes(rng: &mut OsRng, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rng.fill_bytes(&mut v);
    v
}

/// 官方 `tls ping` 用 `utls.GeneraticUClient` → `utls.UClient(..., HelloChrome_Auto)`。
/// 官方 26.11.9 的二进制里这套 spec 是 Chrome 120 形态，抓包实测的特征是：
/// GREASE 打头的 16 个套件、GREASE 曲线 + X25519MLKEM768、GREASE 版本、
/// 19 个扩展（含假 ECH、ALPS、compress_cert），扩展顺序每次随机。
///
/// 这里按实测样本还原，扩展集合与套件/曲线顺序逐项可比；GREASE 值、ECH 负载
/// 与 session id 走随机，不参与指纹比对（官方同样每次不同）。
fn build_chrome_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    mlkem_ek: Option<&[u8]>,
    alpn: &[String],
) -> Vec<u8> {
    let mut rng = OsRng;
    // 官方每条 hello 的 GREASE **每个位置独立随机**：实测同一条 hello 里套件、头/尾两个
    // GREASE 扩展、supported_groups、supported_versions、signature_algorithms 各不相同
    // （套件 0x3a3a、扩展 0x7a7a 与 0xdada、曲线 0x8a8a、版本 0xeaea、签名 0x4a4a）。
    // 早期这里复用同一个值，等于少一个 GREASE 扩展类型，扩展集合就和官方对不上。
    // 只有 key_share 的 GREASE 必须与 supported_groups 里那个同一个（RFC 8701 要求
    // key_share 的组在 supported_groups 里），所以这两个共用一个值。
    let mut used_grease: Vec<u16> = Vec::new();
    let grease_suite = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_a = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_b = next_grease_unique(&mut rng, &mut used_grease);
    let grease_curve = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ver = next_grease_unique(&mut rng, &mut used_grease);
    let grease_sig = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ks = grease_curve;

    // 与样本一致的套件顺序：GREASE + TLS1.3 三件 + ECDHE + RSA。
    const SUITES: [u16; 15] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    // 占位：头尾两个 GREASE 扩展在乱序里不参与交换。
    exts.push((grease_ext_a, Vec::new()));
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        exts.push((0, body));
    }
    // supported_groups：GREASE + X25519MLKEM768 + X25519 + P256 + P384
    {
        let groups = [grease_curve, 0x11ec, 0x001d, 0x0017, 0x0018];
        let mut b = Vec::with_capacity(groups.len() * 2 + 2);
        b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            b.extend_from_slice(&g.to_be_bytes());
        }
        exts.push((10, b));
    }
    exts.push((11, vec![1, 0]));
    // 签名算法：GREASE + ML-DSA 三件 + ECDSA/RSA 组合（与样本 13 项一致）
    {
        let algs = [
            grease_sig, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501,
            0x0806, 0x0601,
        ];
        let mut b = Vec::with_capacity(algs.len() * 2 + 2);
        b.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            b.extend_from_slice(&a.to_be_bytes());
        }
        exts.push((13, b));
    }
    exts.push((23, Vec::new()));
    exts.push((18, Vec::new()));
    exts.push((35, Vec::new()));
    exts.push((65281, vec![0]));
    exts.push((5, vec![1, 0, 0, 0, 0]));
    // ALPS：官方 spec 自带，ping 也照发（服务端忽略）
    exts.push((0x44cd, vec![0, 3, 2, b'h', b'2']));
    exts.push((27, vec![2, 0, 2]));
    // ALPN：配置为空时按官方默认发 h2 / http/1.1；配置了协议就照配置发。
    //
    // 官方 uTLS 应用 chrome spec 时会把 ALPN 换成 spec 自带的 h2/http1.1（实测
    // `alpn: ["http/1.1"]` 也照发 h2+http/1.1），因为它**会按协商结果切换上层协议**
    // （xhttp/ws 的 h2 与 http/1.1 两条实现都在）。rxray 只有 http/1.1 那条实现，
    // 照抄官方会把 xhttp 协商成 h2 然后按 http/1.1 说话，直接把连接说坏
    // （`xhttp_packet_up_tls` 的 official-server-rxray-client 三跑两挂、卡在 4~5 个
    // 分片）。所以这里按配置发：只有 masque h2 显式传 ["h2","http/1.1"] 以对齐官方。
    let protos: Vec<&[u8]> = if alpn.is_empty() {
        vec![b"h2".as_slice(), b"http/1.1".as_slice()]
    } else {
        alpn.iter().map(|s| s.as_bytes()).collect()
    };
    {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((16, b));
    }
    // supported_versions：GREASE + 1.3 + 1.2
    exts.push((
        43,
        vec![6, (grease_ver >> 8) as u8, grease_ver as u8, 3, 4, 3, 3],
    ));
    // psk_key_exchange_modes
    exts.push((45, vec![1, 1]));
    // 假 ECH（utls 的 BoringGREASEECH）：结构必须合法，否则服务端按 ECH 解析报错。
    // 布局 = 类型(1) + KDF(2) + AEAD(2) + config_id(1) + enc(2+32) + payload(2+n)。
    {
        let choices = [144usize, 176, 208, 240];
        let plen = choices[(rand_bytes(&mut rng, 1)[0] as usize) % choices.len()];
        let mut body = Vec::with_capacity(46 + plen);
        body.push(0); // outer client hello
        body.extend_from_slice(&1u16.to_be_bytes()); // HKDF-SHA256
        body.extend_from_slice(&1u16.to_be_bytes()); // AES-128-GCM
        body.push(rand_bytes(&mut rng, 1)[0]); // config id
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&rand_bytes(&mut rng, 32)); // encapsulated key
        body.extend_from_slice(&(plen as u16).to_be_bytes());
        body.extend_from_slice(&rand_bytes(&mut rng, plen));
        exts.push((0xfe0d, body));
    }
    // 0xca34：官方固定 186 字节的 trust-anchor 形态扩展，同样只影响长度不影响 JA3
    {
        let mut body = rand_bytes(&mut rng, 186);
        body[0] = 0x00;
        body[1] = 0xb8;
        exts.push((0xca34, body));
    }
    // key_share：GREASE 占位（1 字节）+ 混合份额 + 裸 x25519
    {
        let mut list = Vec::new();
        list.extend_from_slice(&grease_ks.to_be_bytes());
        list.extend_from_slice(&1u16.to_be_bytes());
        list.push(0);
        if let Some(ek) = mlkem_ek {
            list.extend_from_slice(&0x11ecu16.to_be_bytes());
            list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            list.extend_from_slice(ek);
            list.extend_from_slice(eph_pub);
        }
        list.extend_from_slice(&0x001du16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((51, b));
    }
    // 尾部 GREASE（1 字节零负载），同样不参与乱序
    exts.push((grease_ext_b, vec![0]));

    // Chrome 的乱序规则：首尾两个 GREASE 之外的全部打乱。
    let inner_len = exts.len() - 2;
    for i in (1..1 + inner_len).rev() {
        let mut b = [0u8; 8];
        rng.fill_bytes(&mut b);
        let j = 1 + (u64::from_be_bytes(b) % (i as u64)) as usize;
        exts.swap(i, j);
    }

    let mut ext_bytes = Vec::new();
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let mut msg = Vec::with_capacity(ext_bytes.len() + 128);
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id：调用方随后覆盖成随机值 / REALITY 加密值
    msg.extend_from_slice(&((SUITES.len() * 2 + 2) as u16).to_be_bytes());
    msg.extend_from_slice(&grease_suite.to_be_bytes());
    for s in SUITES {
        msg.extend_from_slice(&s.to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext_bytes);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

/// Safari（uTLS `HelloSafari_Auto`）形态的 ClientHello。
///
/// 抓包实测官方 26.11.9 `fingerprint: safari`（连抓多次长度恒为 1534，除
/// random/session_id/GREASE/密钥份额外逐字节确定）：
/// - 21 个套件：GREASE + `1302 1303 1301`（1.3 三件的顺序与 Chrome 不同，AES-256 在前）+
///   `c02c c02b cca9 c030 c02f cca8 c00a c009 c014 c013 009d 009c 0035 002f c008 c012 000a`；
/// - 组表 6 项：GREASE + `11ec 001d 0017 0018 0019`（比 Chrome 多出 P-521）；
/// - `key_share` 1263 字节：GREASE 占位 1B + 混合份额 1216B + X25519 32B，
///   **不带 P-256 份额**（尽管组表里有 0x0017，走的是允许不回份额的写法）；
/// - 15 个扩展、顺序固定、**中间 13 项不打乱**：`GREASE, SNI, 0x17, 0xff01, 0x0a, 0x0b,
///   0x10, 0x05, 0x0d, 0x12, 0x33, 0x2d, 0x2b, 0x1b, GREASE`；无假 ECH、无 ALPS、无 0xca34；
/// - 签名算法 10 项，其中 `0805` 连续出现两次（uTLS 的 Safari spec 原样如此，照抄）；
/// - `supported_versions` = GREASE + `0304 0303`；`cert_compression` 三件套；
/// - 有 `extended_master_secret(0x17)`、`ec_point_formats(0x0b = 0100)`、`status_request`。
fn build_safari_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    mlkem_ek: Option<&[u8]>,
    alpn: &[String],
) -> Vec<u8> {
    let mut rng = OsRng;
    let mut used_grease: Vec<u16> = Vec::new();
    let grease_suite = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_a = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_b = next_grease_unique(&mut rng, &mut used_grease);
    let grease_curve = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ver = next_grease_unique(&mut rng, &mut used_grease);
    // key_share 里的 GREASE 必须与 supported_groups 里那个同一个（RFC 8701）。
    let grease_ks = grease_curve;

    const SUITES: [u16; 20] = [
        0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
        0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ];

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    exts.push((grease_ext_a, Vec::new()));
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        exts.push((0, body));
    }
    exts.push((0x17, Vec::new()));
    exts.push((0xff01, vec![0]));
    {
        let groups = [grease_curve, 0x11ec, 0x001d, 0x0017, 0x0018, 0x0019];
        let mut b = Vec::with_capacity(groups.len() * 2 + 2);
        b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            b.extend_from_slice(&g.to_be_bytes());
        }
        exts.push((0x0a, b));
    }
    exts.push((0x0b, vec![1, 0]));
    // ALPN：与 chrome / firefox 形态同一套规则——配置为空发 h2 / http/1.1。
    let protos: Vec<&[u8]> = if alpn.is_empty() {
        vec![b"h2".as_slice(), b"http/1.1".as_slice()]
    } else {
        alpn.iter().map(|s| s.as_bytes()).collect()
    };
    {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x10, b));
    }
    exts.push((0x05, vec![1, 0, 0, 0, 0]));
    {
        // 10 项，含连续两个 0x0805（uTLS Safari spec 的原样）
        let algs: [u16; 10] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        let mut b = Vec::with_capacity(algs.len() * 2 + 2);
        b.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            b.extend_from_slice(&a.to_be_bytes());
        }
        exts.push((0x0d, b));
    }
    exts.push((0x12, Vec::new()));
    {
        let mut list = Vec::new();
        list.extend_from_slice(&grease_ks.to_be_bytes());
        list.extend_from_slice(&1u16.to_be_bytes());
        list.push(0);
        if let Some(ek) = mlkem_ek {
            list.extend_from_slice(&0x11ecu16.to_be_bytes());
            list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            list.extend_from_slice(ek);
            list.extend_from_slice(eph_pub);
        }
        list.extend_from_slice(&0x001du16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x33, b));
    }
    exts.push((0x2d, vec![1, 1]));
    exts.push((
        0x2b,
        vec![6, (grease_ver >> 8) as u8, grease_ver as u8, 3, 4, 3, 3],
    ));
    exts.push((0x1b, vec![2, 0, 1]));
    exts.push((grease_ext_b, vec![0]));

    let mut ext_bytes = Vec::new();
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let mut msg = Vec::with_capacity(ext_bytes.len() + 128);
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id：调用方随后覆盖成随机值 / REALITY 加密值
    msg.extend_from_slice(&((SUITES.len() * 2 + 2) as u16).to_be_bytes());
    msg.extend_from_slice(&grease_suite.to_be_bytes());
    for s in SUITES {
        msg.extend_from_slice(&s.to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext_bytes);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

/// Edge / QQ（uTLS `HelloEdge_Auto` / `HelloQQ_Auto`）共用的形态构造器。
///
/// 两者骨架完全一样（长度都恰好 517），差别只有两处：QQ 多一个 ALPS 扩展
/// `0x4469`（id 与 Chrome 的 `0x44cd` 不同、内容同为 `h2`），且尾部 padding 是 200
/// 字节而不是 209。所以这里把这两个差异做成参数，不复制一份实现。
///
/// 抓包实测官方 26.11.9 `fingerprint: edge`：长度恒为 **517**（比其它形态短很多，因为
/// 组表里没有 X25519MLKEM768，`key_share` 只有 43 字节），除随机/GREASE 外逐字节确定：
/// - 16 个套件：GREASE + `1301 1302 1303 c02b c02f c02c c030 cca9 cca8 c013 c014
///   009c 009d 002f 0035`（与 Chrome 同序，只是少了 GREASE 之外无差异）；
/// - 组表 4 项：GREASE + `001d 0017 0018`（**没有 11ec 混合组**）；
/// - `key_share` 43 字节：GREASE 1B + X25519 32B；
/// - 扩展顺序固定：`GREASE, SNI, 0x17, 0xff01, 0x0a, 0x0b, 0x23, 0x10, 0x05, 0x0d,
///   0x12, 0x33, 0x2d, 0x2b, 0x1b`（QQ 在这里多一个 `0x4469` ALPS）, `GREASE, 0x15`；
/// - 签名算法 8 项：`0403 0804 0401 0503 0805 0501 0806 0601`；
/// - `supported_versions` 11 字节：GREASE + `0304 0303 0302 0301`；
/// - `cert_compression` = `020002`（zlib + brotli），尾部全零 padding 0x15（Edge 209、QQ 200）。
fn build_edge_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    alpn: &[String],
    alps: Option<(u16, Vec<u8>)>,
    padding: usize,
) -> Vec<u8> {
    let mut rng = OsRng;
    let mut used_grease: Vec<u16> = Vec::new();
    let grease_suite = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_a = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_b = next_grease_unique(&mut rng, &mut used_grease);
    let grease_curve = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ver = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ks = grease_curve;

    const SUITES: [u16; 15] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    exts.push((grease_ext_a, Vec::new()));
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        exts.push((0, body));
    }
    exts.push((0x17, Vec::new()));
    exts.push((0xff01, vec![0]));
    {
        let groups = [grease_curve, 0x001d, 0x0017, 0x0018];
        let mut b = Vec::with_capacity(groups.len() * 2 + 2);
        b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            b.extend_from_slice(&g.to_be_bytes());
        }
        exts.push((0x0a, b));
    }
    exts.push((0x0b, vec![1, 0]));
    exts.push((0x23, Vec::new()));
    // ALPN：与其它指纹形态同一套规则——配置为空发 h2 / http/1.1。
    let protos: Vec<&[u8]> = if alpn.is_empty() {
        vec![b"h2".as_slice(), b"http/1.1".as_slice()]
    } else {
        alpn.iter().map(|s| s.as_bytes()).collect()
    };
    {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x10, b));
    }
    exts.push((0x05, vec![1, 0, 0, 0, 0]));
    {
        let algs: [u16; 8] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let mut b = Vec::with_capacity(algs.len() * 2 + 2);
        b.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            b.extend_from_slice(&a.to_be_bytes());
        }
        exts.push((0x0d, b));
    }
    exts.push((0x12, Vec::new()));
    {
        let mut list = Vec::new();
        list.extend_from_slice(&grease_ks.to_be_bytes());
        list.extend_from_slice(&1u16.to_be_bytes());
        list.push(0);
        list.extend_from_slice(&0x001du16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x33, b));
    }
    exts.push((0x2d, vec![1, 1]));
    exts.push((
        0x2b,
        vec![
            10,
            (grease_ver >> 8) as u8,
            grease_ver as u8,
            3,
            4,
            3,
            3,
            3,
            2,
            3,
            1,
        ],
    ));
    exts.push((0x1b, vec![2, 0, 2]));
    // QQ 独有：ALPS（0x4469，内容 h2）。Edge 没有这个扩展。
    if let Some((id, body)) = alps {
        exts.push((id, body));
    }
    exts.push((grease_ext_b, vec![0]));
    // 尾部全零 padding（RFC 7685，扩展体就是 padding 本身）：Edge 209、QQ 200
    exts.push((0x15, vec![0u8; padding]));

    let mut ext_bytes = Vec::new();
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let mut msg = Vec::with_capacity(ext_bytes.len() + 128);
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id：调用方随后覆盖成随机值 / REALITY 加密值
    msg.extend_from_slice(&((SUITES.len() * 2 + 2) as u16).to_be_bytes());
    msg.extend_from_slice(&grease_suite.to_be_bytes());
    for s in SUITES {
        msg.extend_from_slice(&s.to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext_bytes);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

/// iOS（uTLS `HelloIOS_Auto` / `HelloIOS_14`）形态的 ClientHello。
///
/// 抓包实测官方 26.11.9 `fingerprint: ios`：长度恒为 **517**（和 Edge/QQ 撞长度纯属巧合，
/// 组成完全不同），除随机/GREASE 外逐字节确定：
/// - 27 个套件：GREASE + `1301 1302 1303 c02c c02b cca9 c030 c02f cca8 c024 c023 c00a
///   c009 c028 c027 c014 c013 009d 009c 003d 003c 0035 002f c008 c012 000a`（Safari 的
///   20 项再加 ECDHE-ECDSA/RSA 的 SHA384 一套；比 Chrome 多，1.3 三件后紧跟 c02c c02b）；
/// - 组表 6 项：GREASE + `001d 0017 0018 0019`（有 P-521，**没有 11ec 混合组**）；
/// - `key_share` 43 字节：GREASE 1B + X25519 32B；
/// - 15 个扩展、顺序固定：`GREASE, SNI, 0x17, 0xff01, 0x0a, 0x0b, 0x10, 0x05, 0x0d,
///   0x12, 0x33, 0x2d, 0x2b, GREASE, 0x15`；**没有** `0x23`、`0x1b`(cert_compression)、
///   ALPS、假 ECH；
/// - 签名算法 11 项，`0805` 同样连续出现两次（uTLS 的 iOS spec 也这么写）；
/// - `supported_versions` 11 字节：GREASE + `0304 0303 0302 0301`；
/// - 尾部 **190 字节**全零 padding（Edge 209、QQ 200，三家各不相同）。
fn build_ios_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    alpn: &[String],
) -> Vec<u8> {
    let mut rng = OsRng;
    let mut used_grease: Vec<u16> = Vec::new();
    let grease_suite = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_a = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ext_b = next_grease_unique(&mut rng, &mut used_grease);
    let grease_curve = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ver = next_grease_unique(&mut rng, &mut used_grease);
    let grease_ks = grease_curve;

    const SUITES: [u16; 26] = [
        0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023,
        0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035,
        0x002f, 0xc008, 0xc012, 0x000a,
    ];

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    exts.push((grease_ext_a, Vec::new()));
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        exts.push((0, body));
    }
    exts.push((0x17, Vec::new()));
    exts.push((0xff01, vec![0]));
    {
        let groups = [grease_curve, 0x001d, 0x0017, 0x0018, 0x0019];
        let mut b = Vec::with_capacity(groups.len() * 2 + 2);
        b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            b.extend_from_slice(&g.to_be_bytes());
        }
        exts.push((0x0a, b));
    }
    exts.push((0x0b, vec![1, 0]));
    // ALPN：与其它指纹形态同一套规则——配置为空发 h2 / http/1.1。
    let protos: Vec<&[u8]> = if alpn.is_empty() {
        vec![b"h2".as_slice(), b"http/1.1".as_slice()]
    } else {
        alpn.iter().map(|s| s.as_bytes()).collect()
    };
    {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x10, b));
    }
    exts.push((0x05, vec![1, 0, 0, 0, 0]));
    {
        // 11 项，含连续两个 0x0805（uTLS iOS spec 原样）
        let algs: [u16; 11] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        let mut b = Vec::with_capacity(algs.len() * 2 + 2);
        b.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            b.extend_from_slice(&a.to_be_bytes());
        }
        exts.push((0x0d, b));
    }
    exts.push((0x12, Vec::new()));
    {
        let mut list = Vec::new();
        list.extend_from_slice(&grease_ks.to_be_bytes());
        list.extend_from_slice(&1u16.to_be_bytes());
        list.push(0);
        list.extend_from_slice(&0x001du16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x33, b));
    }
    exts.push((0x2d, vec![1, 1]));
    exts.push((
        0x2b,
        vec![
            10,
            (grease_ver >> 8) as u8,
            grease_ver as u8,
            3,
            4,
            3,
            3,
            3,
            2,
            3,
            1,
        ],
    ));
    exts.push((grease_ext_b, vec![0]));
    // 尾部固定 190 字节全零 padding（RFC 7685，扩展体就是 padding 本身）
    exts.push((0x15, vec![0u8; 190]));

    let mut ext_bytes = Vec::new();
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let mut msg = Vec::with_capacity(ext_bytes.len() + 128);
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id：调用方随后覆盖成随机值 / REALITY 加密值
    msg.extend_from_slice(&((SUITES.len() * 2 + 2) as u16).to_be_bytes());
    msg.extend_from_slice(&grease_suite.to_be_bytes());
    for s in SUITES {
        msg.extend_from_slice(&s.to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext_bytes);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

/// `fingerprint: hellogolang`：Go `crypto/tls` 原生 ClientHello。
///
/// 抓包实测官方 26.11.9 的 `hellogolang` 长度恒为 **1533**，**完全没有 GREASE**、
/// 没有 padding、扩展顺序完全按 Go 源码（`crypto/tls/handshake_client.go` 的
/// `makeClientHello`）拼：SNI → ec_point_formats → renegotiation_info →
/// extended_master_secret → SCT → status_request → supported_curves →
/// signature_algorithms → signature_algorithms_cert → ALPN → supported_versions →
/// key_share。
///
/// - 13 个套件：`c02b c02f c02c c030 cca9 cca8 c009 c013 c00a c014 1301 1302 1303`
///   （Go 的 `cipherSuites()` 顺序，TLS 1.3 三件排在最后）；压缩方式 `00`；
/// - 组表 7 项：`11ec 11eb 11ed 001d 0017 0018 0019`（三个混合组齐全，**无个性化**）；
/// - `key_share` 1258 字节：混合份额 1216B + X25519 32B（Go 只为前两组预发份额）；
/// - 签名算法 13 项，另带 `signature_algorithms_cert(0x32)` 15 项；
/// - `supported_versions` 只有 `0304 0303`；`session_id` 32 字节。
fn build_golang_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    mlkem_ek: Option<&[u8]>,
    alpn: &[String],
) -> Vec<u8> {
    const SUITES: [u16; 13] = [
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1301,
        0x1302, 0x1303,
    ];
    const SIG_ALGS: [u16; 13] = [
        0x0904, 0x0905, 0x0906, 0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
        0x0503, 0x0603,
    ];
    const SIG_ALGS_CERT: [u16; 15] = [
        0x0904, 0x0905, 0x0906, 0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
        0x0503, 0x0603, 0x0201, 0x0203,
    ];

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        exts.push((0, body));
    }
    exts.push((0x0b, vec![1, 0]));
    exts.push((0xff01, vec![0]));
    exts.push((0x17, Vec::new()));
    exts.push((0x12, Vec::new()));
    exts.push((0x05, vec![1, 0, 0, 0, 0]));
    {
        let groups: [u16; 7] = [0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019];
        let mut b = Vec::with_capacity(groups.len() * 2 + 2);
        b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            b.extend_from_slice(&g.to_be_bytes());
        }
        exts.push((0x0a, b));
    }
    for (id, algs) in [(0x0du16, &SIG_ALGS[..]), (0x32, &SIG_ALGS_CERT[..])] {
        let mut b = Vec::with_capacity(algs.len() * 2 + 2);
        b.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            b.extend_from_slice(&a.to_be_bytes());
        }
        exts.push((id, b));
    }
    // ALPN：与其它指纹形态同一套规则——配置为空发 h2 / http/1.1。
    let protos: Vec<&[u8]> = if alpn.is_empty() {
        vec![b"h2".as_slice(), b"http/1.1".as_slice()]
    } else {
        alpn.iter().map(|s| s.as_bytes()).collect()
    };
    {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x10, b));
    }
    exts.push((0x2b, vec![4, 3, 4, 3, 3]));
    {
        let mut list = Vec::new();
        if let Some(ek) = mlkem_ek {
            list.extend_from_slice(&0x11ecu16.to_be_bytes());
            list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            list.extend_from_slice(ek);
            list.extend_from_slice(eph_pub);
        }
        list.extend_from_slice(&0x001du16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((0x33, b));
    }

    let mut ext_bytes = Vec::new();
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let mut msg = Vec::with_capacity(ext_bytes.len() + 128);
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id：调用方随后覆盖成随机值 / REALITY 加密值
    msg.extend_from_slice(&((SUITES.len() * 2) as u16).to_be_bytes());
    for s in SUITES {
        msg.extend_from_slice(&s.to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext_bytes);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

/// Firefox（uTLS `HelloFirefox_Auto`）形态的 ClientHello。
///
/// 抓包实测官方 26.11.9 `fingerprint: firefox` 的固定形状（多次抓取逐字节可比，
/// 除 random/session_id/密钥份额与假 ECH 的随机负载外无随机成分）：
/// - 17 个套件、**无 GREASE**、顺序固定（`1301 1303 1302 c02b c02f cca9 cca8 c02c
///   c030 c00a c009 c013 c014 9c 9d 2f 35`）；
/// - 组表 7 项：`11ec 001d 0017 0018 0019 0100 0101`（比 Chrome 多出 P-521 与
///   两个 FFDHE 组）；
/// - `key_share` **三段且带 P-256**：混合份额 1216B + X25519 32B + P-256 未压缩点 65B，
///   总长 1327B；
/// - 15 个扩展、顺序固定、**不打乱**，比 Chrome 少 `psk_key_exchange_modes`/`0xca34`
///   之类的 GREASE 味道扩展，多 `delegated_credentials(0x0022)` 与
///   `record_size_limit(0x001c = 16385)`；
/// - `supported_versions` 只有 `0304 0303`（无 GREASE）；
/// - 假 ECH 固定 281 字节（Chrome 那套是 186/218/250/282 随机四选一）。
///
/// `p256_pub` 是调用方提前生成的 P-256 临时公钥（未压缩点 65B），私钥留在
/// `nist_privs` 里等 ServerHello 选中 0x0017 时做 ECDH。
fn build_firefox_client_hello(
    sni: &str,
    random: &[u8; 32],
    eph_pub: &[u8; 32],
    mlkem_ek: Option<&[u8]>,
    p256_pub: &[u8],
    alpn: &[String],
) -> Vec<u8> {
    let mut rng = OsRng;
    const SUITES: [u16; 17] = [
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];

    let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        exts.push((0, body));
    }
    exts.push((0x0017, Vec::new())); // extended_master_secret
    exts.push((0xff01, vec![0])); // renegotiation_info
                                  // supported_groups：11ec 001d 0017 0018 0019 0100 0101（无 GREASE）
    {
        let groups = [0x11ecu16, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
        let mut b = Vec::with_capacity(groups.len() * 2 + 2);
        b.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            b.extend_from_slice(&g.to_be_bytes());
        }
        exts.push((10, b));
    }
    exts.push((11, vec![1, 0])); // ec_point_formats: uncompressed
                                 // ALPN：与 chrome 形态同一套规则——配置为空发 h2 / http/1.1，配置了照配置发。
    let protos: Vec<&[u8]> = if alpn.is_empty() {
        vec![b"h2".as_slice(), b"http/1.1".as_slice()]
    } else {
        alpn.iter().map(|s| s.as_bytes()).collect()
    };
    {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((16, b));
    }
    exts.push((5, vec![1, 0, 0, 0, 0])); // status_request
    exts.push((0x0022, vec![0, 8, 4, 3, 5, 3, 6, 3, 2, 3])); // delegated_credentials
    exts.push((0x0012, Vec::new())); // signed_certificate_timestamp
                                     // key_share：混合（1216B）+ X25519（32B）+ P-256（65B）
    {
        let mut list = Vec::new();
        if let Some(ek) = mlkem_ek {
            list.extend_from_slice(&0x11ecu16.to_be_bytes());
            list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            list.extend_from_slice(ek);
            list.extend_from_slice(eph_pub);
        }
        list.extend_from_slice(&0x001du16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        list.extend_from_slice(&0x0017u16.to_be_bytes());
        list.extend_from_slice(&(p256_pub.len() as u16).to_be_bytes());
        list.extend_from_slice(p256_pub);
        let mut b = Vec::with_capacity(list.len() + 2);
        b.extend_from_slice(&(list.len() as u16).to_be_bytes());
        b.extend_from_slice(&list);
        exts.push((51, b));
    }
    exts.push((43, vec![4, 3, 4, 3, 3])); // supported_versions: TLS1.3 + TLS1.2
    exts.push((
        13,
        vec![
            0x00, 0x16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
            0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01,
        ],
    )); // signature_algorithms
    exts.push((0x001c, vec![0x40, 0x01])); // record_size_limit 16385
    exts.push((0x001b, vec![6, 0, 1, 0, 2, 0, 3])); // compress_certificate
                                                    // 假 ECH：Firefox 形态固定 281 字节（46 + 235 payload）。
    {
        let mut body = Vec::with_capacity(281);
        body.push(0); // outer client hello
        body.extend_from_slice(&1u16.to_be_bytes()); // HKDF-SHA256
        body.extend_from_slice(&1u16.to_be_bytes()); // AES-128-GCM
        body.push(rand_bytes(&mut rng, 1)[0]); // config id
        body.extend_from_slice(&32u16.to_be_bytes());
        body.extend_from_slice(&rand_bytes(&mut rng, 32));
        // 前缀 42 字节（1+2+2+1+2+32+2），payload 239 → 扩展体共 281 字节。
        let plen = 239usize;
        body.extend_from_slice(&(plen as u16).to_be_bytes());
        body.extend_from_slice(&rand_bytes(&mut rng, plen));
        exts.push((0xfe0d, body));
    }

    let mut ext_bytes = Vec::new();
    for (id, body) in &exts {
        ext_bytes.extend_from_slice(&id.to_be_bytes());
        ext_bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(body);
    }

    let mut msg = Vec::with_capacity(ext_bytes.len() + 128);
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id：调用方随后覆盖
    msg.extend_from_slice(&((SUITES.len() * 2) as u16).to_be_bytes());
    for s in SUITES {
        msg.extend_from_slice(&s.to_be_bytes());
    }
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext_bytes);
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

/// 用伪装证书认证 REALITY 服务端。
///
/// 上游会把证书末尾的签名字段覆盖为
/// `HMAC-SHA512(authKey, ed25519_pubkey)`；重算这个值正是不依赖
/// CA 的关键。返回证书里的 ed25519 公钥。
fn verify_reality_cert(auth_key: &[u8; 32], der: &[u8]) -> io::Result<[u8; 32]> {
    fn bad(msg: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
    }
    if der.len() < 64 + 32 {
        return Err(bad("reality: certificate too short"));
    }
    // ed25519 的 SPKI：先 OID 1.3.101.112（06 03 2b 65 70），再 03 21 00 <32 字节>。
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

/// 用 REALITY 证书公钥校验 CertificateVerify 签名。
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
    // RFC 8446 §4.4.3：Ed25519 的签名内容是
    //   64 个空格 + "TLS 1.3, server CertificateVerify" + 0x00 + Transcript-Hash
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
    // `body` 是完整的握手消息，因此先跳过 4 字节握手头
    // （msg_type + uint24 长度），再读 ServerHello 各字段。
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

/// 客户端证书材料（masque 的 `warp`）：自签证书 + 对应私钥。
pub struct ClientAuth<'a> {
    pub cert_der: &'a [u8],
    pub key: &'a ring::signature::EcdsaKeyPair,
    /// 非空时按 SPKI 原始字节钉对端（WARP），否则按 `policy` 走。
    pub spki: Option<&'a [u8]>,
}

pub async fn connect<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, None, false, &[], None, false, None).await
}

/// 官方 pcs/vcn 语义（`transport/internet/tls` 的 `verifyPeerCert`）：非空时由
/// `crate::peer_verify` 统一校验，pcs 命中叶证书即放行、命中链上证书当锚点、vcn 逐名验。
/// 官方**所有** TLS 出站都走 uTLS 的 `HelloChrome_Auto`（抓包实测：不配 fingerprint、
/// 不配 curvePreferences、pin 与否都一样，supported_groups = GREASE + X25519MLKEM768 +
/// X25519 + P-256 + P-384，key_share 三段）。因此这条主路径也用 Chrome 指纹，
/// 与官方默认形态一致；`connect_policy_plain` 保留标准 hello 给需要严格按
/// `curvePreferences` 收窄组的场景。
pub async fn connect_policy<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        true,
        None,
    )
    .await
}

/// 标准 ClientHello（无 GREASE、组表随 `curvePreferences` 收窄）。
pub async fn connect_policy_plain<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        false,
        None,
    )
    .await
}

/// 同 [`connect_policy`]，但 ClientHello 用 Chrome（uTLS `HelloChrome_Auto`）指纹。
/// 官方 `app/dns` 的 DoH 走 uTLS，抓下来的 hello 带 GREASE 套件/扩展与 Chrome 曲线顺序；
/// 这里给 DoH 拨号用，免得它在 TLS 层留下「非浏览器」的特征。
pub async fn connect_policy_chrome<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        true,
        None,
    )
    .await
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
    handshake(
        stream, sni, reality, pin, insecure, &alpn, None, false, None,
    )
    .await
}

/// 带 ALPN 的 policy 版握手：masque 的 h2 出站用 `alpn = ["h2"]`，证书校验走 pcs/vcn。
pub async fn connect_with_alpn_policy<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        false,
        None,
    )
    .await
}

/// 带 ALPN + pcs/vcn + 客户端证书的 handshake（masque h2 的 WARP）。
pub async fn connect_with_alpn_policy_auth<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
    auth: ClientAuth<'_>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        false,
        Some(auth),
    )
    .await
}

/// 同 [`connect_with_alpn`]，但 ClientHello 用 Chrome（uTLS `HelloChrome_Auto`）指纹。
/// 官方 masque 的 h2 出站（`transport/internet/masque/dialer.go` 的 `dialHTTP2`）抓包实测
/// 发的就是 Chrome 形态：19 个扩展、GREASE 套件与曲线、组表含 0x11ec/0x1d/0x17/0x18，
/// 且 ALPN 扩展里是 Chrome 自带的 `h2` + `http/1.1`（配置里的 `alpn` 被指纹覆盖，
/// 官方也一样）。
pub async fn connect_with_alpn_chrome<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    pin: Option<[u8; 32]>,
    insecure: bool,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, pin, insecure, &alpn, None, true, None).await
}

/// 同 [`connect_with_alpn_policy`] 的 Chrome 指纹版（masque h2 主路径）。
pub async fn connect_with_alpn_policy_chrome<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        true,
        None,
    )
    .await
}

/// 同 [`connect_with_alpn_policy_auth`] 的 Chrome 指纹版（masque h2 + WARP 客户端认证）。
pub async fn connect_with_alpn_policy_auth_chrome<
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    policy: &crate::peer_verify::TlsClientPolicy,
    alpn: Vec<String>,
    auth: ClientAuth<'_>,
) -> io::Result<Tls13Stream> {
    handshake(
        stream,
        sni,
        reality,
        None,
        false,
        &alpn,
        Some(policy),
        true,
        Some(auth),
    )
    .await
}

/// `insecure` 完全跳过证书认证（对应官方 `allowInsecure`，
/// 对自签的 trojan/tls 服务端有用）。
pub async fn connect_insecure<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    pin: Option<[u8; 32]>,
    insecure: bool,
) -> io::Result<Tls13Stream> {
    handshake(stream, sni, reality, pin, insecure, &[], None, true, None).await
}

async fn handshake<S>(
    mut stream: S,
    sni: &str,
    reality: Option<RealityClient>,
    pin: Option<[u8; 32]>,
    insecure: bool,
    alpn: &[String],
    policy: Option<&crate::peer_verify::TlsClientPolicy>,
    chrome_fingerprint: bool,
    client_auth: Option<ClientAuth<'_>>,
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
    // 默认通告 ML-KEM768 密钥份额（与 Xray 26.x 一致）；设
    // RXRAY_NO_MLKEM=1 可发只含 x25519 的 ClientHello 用于诊断。
    let hybrid = std::env::var_os("RXRAY_NO_MLKEM").is_none();
    let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut OsRng);
    let mlkem_ek_bytes = mlkem_ek.as_bytes();

    let mlkem_for_hello = if hybrid {
        Some(mlkem_ek_bytes.as_slice())
    } else {
        None
    };
    // 显式 curvePreferences：按配置组生成匹配的 key_share。P-256 用 ring 临时密钥，
    // 私钥留到 ServerHello 选中 0x0017 时做 ECDH；X25519/混合组复用上面的密钥。
    let curve_groups: &[u16] = policy.map(|p| p.curve_groups.as_slice()).unwrap_or(&[]);
    // 显式偏好里每个 NIST 组（P-256/P-384）各留一把临时私钥，ServerHello 选中后
    // 按组取出做 ECDH；X25519/混合组复用上面的静态 eph_secret。
    let mut nist_privs: Vec<(u16, ring::agreement::EphemeralPrivateKey)> = Vec::new();
    // SecP384r1MLKEM1024（0x11ed）使用独立的 ML-KEM1024 密钥对（与默认 ML-KEM768 参数集不同），
    // 在 key_share 分支内按需生成，解封装私钥留到 ServerHello 选中 0x11ed 后使用。
    let mut mlkem1024_dk: Option<<MlKem1024 as KemCore>::DecapsulationKey> = None;
    // P-521（0x0019）ring 不支持，使用 p521 crate 的临时 ECDH 私钥；公钥份额在 key_share
    // 分支内生成，私钥留到 ServerHello 选中 0x0019 后用于 diffie_hellman。
    let mut p521_priv: Option<P521EphemeralSecret> = None;
    let explicit_shares: Option<Vec<(u16, Vec<u8>)>> = if curve_groups.is_empty() {
        None
    } else {
        let mut shares = Vec::with_capacity(curve_groups.len());
        for g in curve_groups {
            let data = match *g {
                0x0017 | 0x0018 => {
                    let alg = if *g == 0x0017 {
                        &ring::agreement::ECDH_P256
                    } else {
                        &ring::agreement::ECDH_P384
                    };
                    let label = if *g == 0x0017 { "p-256" } else { "p-384" };
                    let rng = ring::rand::SystemRandom::new();
                    let priv_key = ring::agreement::EphemeralPrivateKey::generate(alg, &rng)
                        .map_err(|_| {
                            io::Error::other(format!("tls: generate {label} key failed"))
                        })?;
                    let pub_key = priv_key
                        .compute_public_key()
                        .map_err(|_| io::Error::other(format!("tls: {label} public key failed")))?;
                    let bytes = pub_key.as_ref().to_vec();
                    nist_privs.push((*g, priv_key));
                    bytes
                }
                0x001d => eph_pub.as_bytes().to_vec(),
                0x11ec => {
                    let mut v = Vec::with_capacity(mlkem_ek_bytes.len() + 32);
                    v.extend_from_slice(mlkem_ek_bytes.as_slice());
                    v.extend_from_slice(eph_pub.as_bytes());
                    v
                }
                0x11eb => {
                    // SecP256r1MLKEM768：ML-KEM768 封装公钥 || P-256 临时公钥（65B）；
                    // P-256 私钥留到 ServerHello 选中 0x11eb 时做 ECDH。
                    let rng = ring::rand::SystemRandom::new();
                    let priv_key = ring::agreement::EphemeralPrivateKey::generate(
                        &ring::agreement::ECDH_P256,
                        &rng,
                    )
                    .map_err(|_| io::Error::other("tls: generate p-256 key failed"))?;
                    let pub_key = priv_key
                        .compute_public_key()
                        .map_err(|_| io::Error::other("tls: p-256 public key failed"))?;
                    let mut v = Vec::with_capacity(mlkem_ek_bytes.len() + 65);
                    v.extend_from_slice(mlkem_ek_bytes.as_slice());
                    v.extend_from_slice(pub_key.as_ref());
                    nist_privs.push((0x11eb, priv_key));
                    v
                }
                0x11ed => {
                    // SecP384r1MLKEM1024：ML-KEM1024 封装公钥（1568B）|| P-384 临时公钥（97B）；
                    // ML-KEM1024 解封装私钥与 P-384 私钥都留到 ServerHello 选中 0x11ed 时使用。
                    let (dk1024, ek1024) = MlKem1024::generate(&mut OsRng);
                    mlkem1024_dk = Some(dk1024);
                    let rng = ring::rand::SystemRandom::new();
                    let priv_key = ring::agreement::EphemeralPrivateKey::generate(
                        &ring::agreement::ECDH_P384,
                        &rng,
                    )
                    .map_err(|_| io::Error::other("tls: generate p-384 key failed"))?;
                    let pub_key = priv_key
                        .compute_public_key()
                        .map_err(|_| io::Error::other("tls: p-384 public key failed"))?;
                    let ek1024_bytes = ek1024.as_bytes();
                    let mut v = Vec::with_capacity(ek1024_bytes.len() + 97);
                    v.extend_from_slice(ek1024_bytes.as_slice());
                    v.extend_from_slice(pub_key.as_ref());
                    nist_privs.push((0x11ed, priv_key));
                    v
                }
                0x0019 => {
                    // P-521 未压缩点 133B（0x04 + X 66B + Y 66B）；p521 crate 生成临时密钥。
                    let secret = P521EphemeralSecret::generate();
                    let point = P521Sec1Point::from(secret.public_key());
                    let bytes = point.as_ref();
                    p521_priv = Some(secret);
                    bytes.to_vec()
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("tls: unsupported configured curve group {g:#06x}"),
                    ));
                }
            };
            shares.push((*g, data));
        }
        Some(shares)
    };
    // Chrome 指纹形态只在默认组合下使用；显式曲线偏好时回退标准 ClientHello，
    // 避免指纹构造器里写死的 GREASE/组与配置不一致。
    // `fingerprint: firefox` 切 Firefox 形态（官方会切组表/key_share，见
    // `build_firefox_client_hello` 的注释）；同样只在默认组合下生效。
    let firefox_pub: Option<Vec<u8>> = if explicit_shares.is_none()
        && policy.and_then(|p| p.fingerprint.as_deref()) == Some("firefox")
    {
        let rng = ring::rand::SystemRandom::new();
        let priv_key =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
                .map_err(|_| io::Error::other("tls: generate p-256 key failed"))?;
        let pub_key = priv_key
            .compute_public_key()
            .map_err(|_| io::Error::other("tls: p-256 public key failed"))?;
        let bytes = pub_key.as_ref().to_vec();
        nist_privs.push((0x0017, priv_key));
        Some(bytes)
    } else {
        None
    };
    let mut hello = if let Some(ref p256_pub) = firefox_pub {
        build_firefox_client_hello(
            sni,
            &random,
            eph_pub.as_bytes(),
            mlkem_for_hello,
            p256_pub,
            alpn,
        )
    } else if policy.and_then(|p| p.fingerprint.as_deref()) == Some("safari")
        && explicit_shares.is_none()
    {
        build_safari_client_hello(sni, &random, eph_pub.as_bytes(), mlkem_for_hello, alpn)
    } else if policy.and_then(|p| p.fingerprint.as_deref()) == Some("edge")
        && explicit_shares.is_none()
    {
        // edge 形态没有 11ec 混合组，`mlkem_for_hello` 在这里用不上
        build_edge_client_hello(sni, &random, eph_pub.as_bytes(), alpn, None, 209)
    } else if policy.and_then(|p| p.fingerprint.as_deref()) == Some("hellogolang")
        && explicit_shares.is_none()
    {
        build_golang_client_hello(sni, &random, eph_pub.as_bytes(), mlkem_for_hello, alpn)
    } else if policy.and_then(|p| p.fingerprint.as_deref()) == Some("ios")
        && explicit_shares.is_none()
    {
        // ios 形态组表里也没有 11ec，`mlkem_for_hello` 用不上
        build_ios_client_hello(sni, &random, eph_pub.as_bytes(), alpn)
    } else if policy.and_then(|p| p.fingerprint.as_deref()) == Some("qq")
        && explicit_shares.is_none()
    {
        build_edge_client_hello(
            sni,
            &random,
            eph_pub.as_bytes(),
            alpn,
            Some((0x4469, vec![0, 3, 2, b'h', b'2'])),
            200,
        )
    } else if chrome_fingerprint && explicit_shares.is_none() {
        build_chrome_client_hello(sni, &random, eph_pub.as_bytes(), mlkem_for_hello, alpn)
    } else {
        build_client_hello(
            sni,
            &random,
            eph_pub.as_bytes(),
            mlkem_for_hello,
            alpn,
            explicit_shares.as_deref(),
        )
    };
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
    // `tls ping` 要报告实际谈成的密钥交换组（x25519 / X25519MLKEM768）。
    let kex_group: Option<u16> = Some(share_group);
    let suite = Suite::from_id(cipher_suite).ok_or_else(|| {
        io::Error::other(format!("tls: cipher {cipher_suite:#06x} not implemented"))
    })?;
    // REALITY 注意：REALITY 服务端转发 ClientHello 时可能改写过 session_id，
    // 上游目标会把改写后的 id 回显。握手 transcript 必须使用
    // ECDH 对端看到的那个 CH，因此当回显 id 与我们发出的
    // 不同时，采用回显的那个。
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

    // 混合密钥份额：X25519MLKEM768 = ML-KEM 共享密钥 || X25519 共享密钥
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
    } else if share_group == 0x11eb && share_data.len() >= 65 {
        // SecP256r1MLKEM768：ML-KEM 密文（前 len-65 字节）解封装 + 尾部服务端 P-256 点 ECDH。
        let ct_len = share_data.len() - 65;
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&share_data[..ct_len])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: bad mlkem ciphertext"))?;
        let ss = mlkem_dk
            .decapsulate(&ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: mlkem decapsulate"))?;
        let idx = nist_privs
            .iter()
            .position(|(g, _)| *g == 0x11eb)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "tls: p-256 private key missing")
            })?;
        let priv_key = nist_privs.remove(idx).1;
        let peer_pub = ring::agreement::UnparsedPublicKey::new(
            &ring::agreement::ECDH_P256,
            share_data[ct_len..].to_vec(),
        );
        let p256_shared =
            ring::agreement::agree_ephemeral(priv_key, &peer_pub, |secret| secret.to_vec())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls: p-256 ECDH agreement failed",
                    )
                })?;
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&ss[..]);
        out.extend_from_slice(&p256_shared);
        out
    } else if share_group == 0x11ed && share_data.len() >= 97 {
        // SecP384r1MLKEM1024：ML-KEM1024 密文（前 len-97 字节，1568B）解封装 + 尾部服务端 P-384 点 ECDH。
        let ct_len = share_data.len() - 97;
        let ct =
            ml_kem::Ciphertext::<MlKem1024>::try_from(&share_data[..ct_len]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "tls: bad mlkem1024 ciphertext")
            })?;
        let dk1024 = mlkem1024_dk.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "tls: mlkem1024 private key missing",
            )
        })?;
        let ss = dk1024.decapsulate(&ct).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "tls: mlkem1024 decapsulate")
        })?;
        let idx = nist_privs
            .iter()
            .position(|(g, _)| *g == 0x11ed)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "tls: p-384 private key missing")
            })?;
        let priv_key = nist_privs.remove(idx).1;
        let peer_pub = ring::agreement::UnparsedPublicKey::new(
            &ring::agreement::ECDH_P384,
            share_data[ct_len..].to_vec(),
        );
        let p384_shared =
            ring::agreement::agree_ephemeral(priv_key, &peer_pub, |secret| secret.to_vec())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "tls: p-384 ECDH agreement failed",
                    )
                })?;
        let mut out = Vec::with_capacity(80);
        out.extend_from_slice(&ss[..]);
        out.extend_from_slice(&p384_shared);
        out
    } else if share_group == 0x0019 && share_data.len() == 133 {
        // P-521 纯曲线：服务端 133B 未压缩点，p521 crate ECDH 输出 66B x 坐标，直接作 HKDF 输入。
        let peer_pub = P521PublicKey::from_sec1_bytes(&share_data)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: bad p-521 public key"))?;
        let secret = p521_priv.take().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "tls: p-521 private key missing")
        })?;
        let shared = secret.diffie_hellman(&peer_pub);
        shared.raw_secret_bytes().to_vec()
    } else if share_group == 0x001d && share_data.len() == 32 {
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&share_data);
        eph_secret
            .diffie_hellman(&PublicKey::from(peer_x))
            .as_bytes()
            .to_vec()
    } else if (share_group == 0x0017 && share_data.len() == 65)
        || (share_group == 0x0018 && share_data.len() == 97)
    {
        // NIST 未压缩点（P-256 65B / P-384 97B，均 0x04 开头），ring 做 ECDH；
        // P-256 输出 32B、P-384 输出 48B，均直接作为 HKDF 输入。
        let alg = if share_group == 0x0017 {
            &ring::agreement::ECDH_P256
        } else {
            &ring::agreement::ECDH_P384
        };
        let label = if share_group == 0x0017 {
            "p-256"
        } else {
            "p-384"
        };
        let idx = nist_privs
            .iter()
            .position(|(g, _)| *g == share_group)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tls: {label} private key missing"),
                )
            })?;
        let priv_key = nist_privs.remove(idx).1;
        let peer_pub = ring::agreement::UnparsedPublicKey::new(alg, share_data.to_vec());
        ring::agreement::agree_ephemeral(priv_key, &peer_pub, |secret| secret.to_vec()).map_err(
            |_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tls: {label} ECDH agreement failed"),
                )
            },
        )?
    } else {
        return Err(io::Error::other(format!(
            "tls: unsupported server key share group {share_group:#06x}"
        )));
    };
    let hl = suite.hash_len();
    let zeros = vec![0u8; hl];
    let early = suite.hkdf_extract(&zeros, &zeros);
    // RFC 8448："derived" 的 context 取空 transcript 的哈希，而不是空 context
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
    // 服务端是否发了 CertificateRequest（WARP 的 mTLS 会发）。
    let mut cert_requested = false;
    // EncryptedExtensions（消息类型 8）里带回 ALPN 协商结果：RFC 7301 下服务端只会
    // 回一个协议名，客户端据此决定走 h2 还是 HTTP/1.1（官方 `http.Transport`
    // `ForceAttemptHTTP2` 也靠这个结果回落）。
    let mut negotiated_alpn: Option<String> = None;
    // 诊断用：保留服务端证书链（叶证书在前），握手结束挂到流上。
    let mut peer_certs: Vec<Vec<u8>> = Vec::new();
    // 握手消息可能跨多条记录（Certificate 消息通常就有 5 kB 以上），
    // 因此要跨记录累积明文，只有整条消息的长度都到齐后
    // 才消费它。按记录逐条解析、遇到不完整消息就
    // `break`，会静默丢字节并导致 Finished MAC 校验失败。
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
                // Certificate：context(0) + uint24 列表长度，条目为
                // uint24 der 长度、der、uint16 扩展长度。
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
                peer_certs.clear();
                peer_certs.push(leaf.clone());
                peer_certs.extend(chain.iter().cloned());
                if let Some(spki) = client_auth.as_ref().and_then(|a| a.spki) {
                    // 官方 warp：跳过链校验，只比对叶证书的 RawSubjectPublicKeyInfo。
                    if !crate::transport::masque_warp::leaf_spki_matches(&leaf, spki) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the WARP endpoint's key doesn't match \"publicKey\"",
                        ));
                    }
                    reality_cert_key = Some([0u8; 32]);
                    insecure = true;
                } else if let Some(pol) = policy.filter(|p| !p.is_empty()) {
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
                    // pinnedPeerCertSha256：仅当叶子证书不带 SPKI 的
                    // DER 摘要匹配时才信任。不做链校验，与上游一致。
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
                    // allowInsecure：对端给什么证书都接受。
                    reality_cert_key = Some([0u8; 32]);
                } else {
                    reality_cert_key = Some(verify_reality_cert(&reality_auth_key, &leaf)?);
                }
                if std::env::var_os("RXRAY_DBG").is_some() {
                    eprintln!("CDBG reality server cert authenticated");
                }
                transcript.extend_from_slice(&msg);
            } else if mt == 13 {
                // CertificateRequest：官方 WARP 服务端必发。记下「要客户端证书」，
                // 自身消息照常进 transcript（后面 CertificateVerify 的签名覆盖它）。
                cert_requested = true;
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
                        // 扩展 16 = application_layer_protocol_negotiation（ALPN）：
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

    if cert_requested {
        let Some(auth) = client_auth.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tls: the server asked for a client certificate but none is configured",
            ));
        };
        // Certificate（空 context + 一条自签证书）：
        // `uint24 列表长度` 内是 `uint24 der 长度 + der + uint16 扩展长度`。
        let mut cert_body = vec![0u8]; // certificate_request_context 为空，长度 0
        let entry_len = 3 + auth.cert_der.len() + 2;
        cert_body.push(((entry_len >> 16) & 0xff) as u8);
        cert_body.push(((entry_len >> 8) & 0xff) as u8);
        cert_body.push((entry_len & 0xff) as u8);
        cert_body.push(((auth.cert_der.len() >> 16) & 0xff) as u8);
        cert_body.push(((auth.cert_der.len() >> 8) & 0xff) as u8);
        cert_body.push((auth.cert_der.len() & 0xff) as u8);
        cert_body.extend_from_slice(auth.cert_der);
        cert_body.extend_from_slice(&[0, 0]); // 无扩展
        let mut cert_msg = vec![11u8];
        cert_msg.push(((cert_body.len() >> 16) & 0xff) as u8);
        cert_msg.push(((cert_body.len() >> 8) & 0xff) as u8);
        cert_msg.push((cert_body.len() & 0xff) as u8);
        cert_msg.extend_from_slice(&cert_body);
        transcript.extend_from_slice(&cert_msg);
        write_record(&mut stream, &mut wkeys, 22, &cert_msg).await?;

        // CertificateVerify：RFC 8446 §4.4.3 的签名输入。
        let th_cert = suite.transcript_hash(&transcript);
        let mut signed = vec![0x20u8; 64];
        signed.extend_from_slice(b"TLS 1.3, client CertificateVerify");
        signed.push(0x00);
        signed.extend_from_slice(&th_cert);
        let sig = auth
            .key
            .sign(&ring::rand::SystemRandom::new(), &signed)
            .map_err(|_| io::Error::other("tls: client certificate sign"))?;
        let sig = sig.as_ref();
        let mut cv_body = vec![0x04, 0x03]; // ecdsa_secp256r1_sha256
        cv_body.push(((sig.len() >> 8) & 0xff) as u8);
        cv_body.push((sig.len() & 0xff) as u8);
        cv_body.extend_from_slice(sig);
        let mut cv_msg = vec![15u8];
        cv_msg.push(((cv_body.len() >> 16) & 0xff) as u8);
        cv_msg.push(((cv_body.len() >> 8) & 0xff) as u8);
        cv_msg.push((cv_body.len() & 0xff) as u8);
        cv_msg.extend_from_slice(&cv_body);
        transcript.extend_from_slice(&cv_msg);
        write_record(&mut stream, &mut wkeys, 22, &cv_msg).await?;
    }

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
    out.peer_certs = peer_certs;
    out.kex_group = kex_group;
    Ok(out)
}

// 保留 OwnedReadHalf/OwnedWriteHalf 的引用，便于看清拆分设计。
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
            None,
        )
    }

    #[test]
    fn explicit_curve_preferences_drive_groups_and_shares() {
        let random = [7u8; 32];
        let eph = [9u8; 32];
        // 只配置 P-256：supported_groups 与 key_share 都应只有 0x0017，份额 65 字节。
        let shares = vec![(0x0017u16, vec![0x04u8; 65])];
        let hello = build_client_hello("example.com", &random, &eph, None, &[], Some(&shares));
        let exts = extensions(&hello);
        // extension 10 = supported_groups
        let sg = exts
            .iter()
            .find(|(k, _)| *k == 10)
            .expect("supported_groups 扩展");
        let sg_body = &sg.1;
        let sg_len = u16::from_be_bytes([sg_body[0], sg_body[1]]) as usize;
        assert_eq!(sg_len, 2);
        assert_eq!(&sg_body[2..4], &[0x00, 0x17]);
        // extension 51 = key_share
        let ks = exts.iter().find(|(k, _)| *k == 51).expect("key_share 扩展");
        let ks_body = &ks.1;
        // 外层 list 长度(2) + 条目：group(2)+len(2)+65
        assert_eq!(u16::from_be_bytes([ks_body[2], ks_body[3]]), 0x0017);
        assert_eq!(u16::from_be_bytes([ks_body[4], ks_body[5]]), 65);
    }

    #[test]
    fn explicit_curve_preferences_drive_p384_share() {
        let random = [7u8; 32];
        let eph = [9u8; 32];
        // 只配置 P-384：supported_groups 与 key_share 都应只有 0x0018，份额 97 字节。
        let shares = vec![(0x0018u16, vec![0x04u8; 97])];
        let hello = build_client_hello("example.com", &random, &eph, None, &[], Some(&shares));
        let exts = extensions(&hello);
        let sg = exts
            .iter()
            .find(|(k, _)| *k == 10)
            .expect("supported_groups 扩展");
        assert_eq!(&sg.1[2..4], &[0x00, 0x18]);
        let ks = exts.iter().find(|(k, _)| *k == 51).expect("key_share 扩展");
        let ks_body = &ks.1;
        assert_eq!(u16::from_be_bytes([ks_body[2], ks_body[3]]), 0x0018);
        assert_eq!(u16::from_be_bytes([ks_body[4], ks_body[5]]), 97);
    }

    #[test]
    fn explicit_curve_preferences_drive_p521_share() {
        let random = [7u8; 32];
        let eph = [9u8; 32];
        // 只配置 P-521：supported_groups 与 key_share 都应只有 0x0019，份额 133 字节。
        let shares = vec![(0x0019u16, vec![0x04u8; 133])];
        let hello = build_client_hello("example.com", &random, &eph, None, &[], Some(&shares));
        let exts = extensions(&hello);
        let sg = exts
            .iter()
            .find(|(k, _)| *k == 10)
            .expect("supported_groups 扩展");
        assert_eq!(&sg.1[2..4], &[0x00, 0x19]);
        let ks = exts.iter().find(|(k, _)| *k == 51).expect("key_share 扩展");
        let ks_body = &ks.1;
        assert_eq!(u16::from_be_bytes([ks_body[2], ks_body[3]]), 0x0019);
        assert_eq!(u16::from_be_bytes([ks_body[4], ks_body[5]]), 133);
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

#[cfg(test)]
mod chrome_fingerprint_tests {
    use super::*;

    fn extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut off = 4 + 2 + 32 + 1 + hello[4 + 2 + 32] as usize;
        let suites = u16::from_be_bytes([hello[off], hello[off + 1]]) as usize;
        off += 2 + suites + 1 + 1;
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

    fn is_grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a
    }

    fn chrome_hello() -> Vec<u8> {
        build_chrome_client_hello(
            "example.com",
            &[1u8; 32],
            &[9u8; 32],
            Some(&vec![7u8; 1184]),
            &[],
        )
    }

    /// 套件顺序、session id、扩展集合与官方 26.11.9 二进制的实测样本一致。
    #[test]
    fn chrome_hello_layout_matches_official_binary() {
        let h = chrome_hello();
        assert_eq!(h[0], 1, "handshake type = client_hello");
        assert_eq!(&h[4..6], &[0x03, 0x03]);
        assert_eq!(h[4 + 2 + 32], 32, "官方发 32 字节 session id");
        let off = 4 + 2 + 32 + 1 + 32;
        let clen = u16::from_be_bytes([h[off], h[off + 1]]) as usize;
        let suites: Vec<u16> = h[off + 2..off + 2 + clen]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(suites.len(), 16);
        assert!(
            is_grease(suites[0]),
            "首项必须是 GREASE: {:#06x}",
            suites[0]
        );
        assert_eq!(
            &suites[1..],
            &[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                0xc014, 0x009c, 0x009d, 0x002f, 0x0035
            ]
        );

        let mut kinds: Vec<u16> = extensions(&h).iter().map(|(k, _)| *k).collect();
        let grease_count = kinds.iter().filter(|k| is_grease(**k)).count();
        assert_eq!(grease_count, 2, "官方首尾各一个 GREASE 扩展");
        kinds.retain(|k| !is_grease(*k));
        kinds.sort_unstable();
        assert_eq!(
            kinds,
            vec![0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 51764, 65037, 65281]
        );
    }

    /// 曲线、签名算法、版本、密钥份额要逐项与样本相等（GREASE 项只校验模式）。
    #[test]
    fn chrome_hello_extension_bodies_match_official_binary() {
        let h = chrome_hello();
        let ext = extensions(&h);
        let get = |id: u16| ext.iter().find(|(k, _)| *k == id).map(|(_, b)| b.clone());

        let groups = get(10).unwrap();
        let g: Vec<u16> = groups[2..]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(g.len(), 5);
        assert!(is_grease(g[0]), "曲线表首项是 GREASE");
        assert_eq!(&g[1..], &[0x11ec, 0x001d, 0x0017, 0x0018]);

        let sig = get(13).unwrap();
        let algs: Vec<u16> = sig[2..]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(algs.len(), 12);
        assert!(is_grease(algs[0]));
        assert_eq!(
            &algs[1..],
            &[
                0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
                0x0601
            ]
        );

        let ver = get(43).unwrap();
        assert_eq!(ver.len(), 7);
        assert_eq!(ver[0], 6);
        assert!(is_grease(u16::from_be_bytes([ver[1], ver[2]])));
        assert_eq!(&ver[3..], &[0x03, 0x04, 0x03, 0x03]);

        // key_share：GREASE 占位（1 字节）+ 11ec(1184+32) + 001d(32)
        let ks = get(51).unwrap();
        assert_eq!(u16::from_be_bytes([ks[0], ks[1]]) as usize, ks.len() - 2);
        assert!(is_grease(u16::from_be_bytes([ks[2], ks[3]])));
        assert_eq!(u16::from_be_bytes([ks[4], ks[5]]), 1);
        assert_eq!(&ks[7..9], &[0x11, 0xec]);
        assert_eq!(u16::from_be_bytes([ks[9], ks[10]]) as usize, 1184 + 32);

        // ALPN 固定 h2 / http/1.1（官方 spec 自带，不随 ping 参数变化）
        assert_eq!(
            get(16).unwrap(),
            vec![0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']
        );
        // 假 ECH 与 trust-anchor 形态扩展只要求长度落在官方区间
        assert!([186usize, 218, 250, 282].contains(&get(65037).unwrap().len()));
        assert_eq!(get(51764).unwrap().len(), 186);
    }

    /// Chrome 的乱序规则：GREASE 之外每次顺序不同。
    #[test]
    fn chrome_hello_shuffles_extensions() {
        let strip = |h: &[u8]| -> Vec<u16> {
            extensions(h)
                .iter()
                .map(|(k, _)| *k)
                .filter(|k| !is_grease(*k))
                .collect()
        };
        let first = strip(&chrome_hello());
        let mut differs = false;
        for _ in 0..32 {
            if strip(&chrome_hello()) != first {
                differs = true;
                break;
            }
        }
        assert!(differs, "扩展顺序应当随机化（与 Chrome 一致）");
    }
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use std::io::Cursor;

    /// 构造一条 TLS record：5 字节头（type/version/大端长度）+ payload。
    fn record(typ: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![typ, 3, 3, (payload.len() >> 8) as u8, payload.len() as u8];
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn read_raw_record_parses_valid_record_and_returns_header() {
        let payload = [0xAA; 10];
        let data = record(23, &payload);
        let mut cur = Cursor::new(data);
        let (typ, hdr, body) = read_raw_record(&mut cur).await.unwrap();
        assert_eq!(typ, 23);
        assert_eq!(hdr, [23, 3, 3, 0, 10]);
        assert_eq!(body, payload);
    }

    #[tokio::test]
    async fn read_raw_record_rejects_non_tls_first_byte() {
        // 明文 HTTP 首字节 'H'（0x48）不在 20..=23。
        let mut cur = Cursor::new(b"HTTP/1.1 200 OK\r\n".to_vec());
        let err = read_raw_record(&mut cur).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err
            .to_string()
            .contains("first record does not look like a TLS handshake"));
    }

    #[tokio::test]
    async fn read_raw_record_rejects_oversized_length() {
        // 声明长度超过 MAX_PLAIN + 512，在读 body 前拒绝。
        let huge = MAX_PLAIN + 513;
        let mut data = record(23, &[]);
        data[3] = (huge >> 8) as u8;
        data[4] = huge as u8;
        let mut cur = Cursor::new(data);
        let err = read_raw_record(&mut cur).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("record too large"));
    }

    #[tokio::test]
    async fn read_raw_record_short_header_maps_eof() {
        let mut cur = Cursor::new(vec![23u8, 3, 3]); // 不足 5 字节头
        let err = read_raw_record(&mut cur).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(err.to_string(), "EOF");
    }

    #[tokio::test]
    async fn read_handshake_assembled_returns_non_handshake_directly() {
        // typ=23 application data：不参与拼装，直接返回。
        let payload = [1u8, 2, 3];
        let data = record(23, &payload);
        let mut cur = Cursor::new(data);
        let (typ, _hdr, body) = read_handshake_assembled(&mut cur).await.unwrap();
        assert_eq!(typ, 23);
        assert_eq!(body, payload);
    }

    #[tokio::test]
    async fn read_handshake_assembled_single_record_truncates_to_message_len() {
        // handshake 头 4 字节 [22,0,0,3] 声明 3 字节体，尾部多余字节应被截断。
        let hs = vec![22u8, 0, 0, 3, 0x11, 0x22, 0x33, 0x99, 0x88];
        let data = record(22, &hs);
        let mut cur = Cursor::new(data);
        let (typ, _hdr, body) = read_handshake_assembled(&mut cur).await.unwrap();
        assert_eq!(typ, 22);
        assert_eq!(body, hs[..7]);
    }

    #[tokio::test]
    async fn read_handshake_assembled_joins_two_records() {
        // 第一条只含头 + 1 字节（need=7），第二条补齐剩余 2 字节。
        let part1 = vec![22u8, 0, 0, 3, 0x11];
        let part2 = vec![0x22, 0x33];
        let mut data = record(22, &part1);
        data.extend_from_slice(&record(22, &part2));
        let mut cur = Cursor::new(data);
        let (typ, _hdr, body) = read_handshake_assembled(&mut cur).await.unwrap();
        assert_eq!(typ, 22);
        assert_eq!(body, [22, 0, 0, 3, 0x11, 0x22, 0x33]);
    }

    #[tokio::test]
    async fn read_handshake_assembled_rejects_interleaved_non_handshake() {
        // 第一条 22 不完整，第二条却是 23 application data：交错报错。
        let part1 = vec![22u8, 0, 0, 3, 0x11];
        let mut data = record(22, &part1);
        data.extend_from_slice(&record(23, &[0xAA]));
        let mut cur = Cursor::new(data);
        let err = read_handshake_assembled(&mut cur).await.unwrap_err();
        assert!(err.to_string().contains("interleaved"));
    }
}

#[cfg(test)]
mod server_hello_tests {
    use super::*;

    /// 构造最小合法 TLS1.3 ServerHello 握手体（含 4 字节握手头）。
    fn server_hello_body(ext_total: u16, key_share: Option<(u16, &[u8])>) -> Vec<u8> {
        let mut body = Vec::new();
        // 握手头：msg_type=ServerHello(2) + uint24 长度（占位 0）。
        body.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]);
        // legacy_version + random。
        body.extend_from_slice(&[0x03, 0x04]);
        body.extend_from_slice(&[0x11u8; 32]);
        // session_id 长度 0。
        body.push(0x00);
        // cipher_suite + compression_method。
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        // extensions_total。
        body.extend_from_slice(&ext_total.to_be_bytes());
        if let Some((group, key)) = key_share {
            // key_share 扩展：type=51、len=4+kl、group、kl、key_exchange。
            let ext_len = 4 + key.len();
            body.extend_from_slice(&[0x00, 0x33]);
            body.extend_from_slice(&(ext_len as u16).to_be_bytes());
            body.extend_from_slice(&group.to_be_bytes());
            body.extend_from_slice(&(key.len() as u16).to_be_bytes());
            body.extend_from_slice(key);
        }
        body
    }

    #[test]
    fn parse_server_hello_extracts_cipher_group_and_key_share() {
        let key = [0xAAu8; 4];
        let body = server_hello_body(12, Some((0x0017, &key)));
        let (cipher, group, share) = parse_server_hello(&body).expect("合法 ServerHello");
        assert_eq!(cipher, 0x1301);
        assert_eq!(group, 0x0017);
        assert_eq!(share, key.to_vec());
    }

    #[test]
    fn parse_server_hello_rejects_short_and_missing_extensions() {
        // session_id 后 cipher 不足。
        let short = vec![0u8; 4 + 2 + 32 + 1];
        assert!(parse_server_hello(&short).is_err());
        // cipher/compression 后缺 extensions_total。
        let no_ext_total = vec![0u8; 4 + 2 + 32 + 1 + 2 + 1];
        assert!(parse_server_hello(&no_ext_total).is_err());
        // 扩展总长为 0：没有 key_share。
        let no_share = server_hello_body(0, None);
        assert!(parse_server_hello(&no_share).is_err());
    }

    #[test]
    fn official_tls_error_text_strips_unexpected_prefix() {
        assert_eq!(
            official_tls_error_text("unexpected error: boom"),
            "transport/internet/tls: boom"
        );
        assert_eq!(
            official_tls_error_text("boom"),
            "transport/internet/tls: boom"
        );
    }
}
